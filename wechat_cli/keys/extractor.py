"""密钥提取主流程 —— Config.Cipher 优先，明文扫描兜底。

两条路：

1. **Config.Cipher 路**（微信 4.1.11+ / 4.1.15.x）
   定位 ``com.Tencent.WCDB.Config.Cipher`` 对象 → 取出 QByteArray →
   反 XOR 混淆 → 得到 ``x'<key><salt>'`` → 用 salt 跟数据库文件配对 → AES 校验。

2. **明文扫描路**（微信 4.1.8 及更早）
   全内存搜 ASCII 的 ``x'<96 hex>'``。

先跑第 1 条：4.1.15 的内存里根本没有明文密钥，跑了也不会命中；
第 2 条作为兜底，保证老版本用户依然可用。
"""

import os
import re
import time

from .cipher_config import decode_blobs, find_cipher_blobs
from .common import (
    collect_db_files, cross_verify_keys, save_results, scan_memory_for_keys,
    verify_enc_key_any,
)
from .mem_reader import open_reader

# 明文密钥字面量（老版本）
HEX_RE = re.compile(rb"x'([0-9a-fA-F]{64,192})'")


def extract_via_cipher(reader, regions, salt_to_dbs, page1_by_salt, pid,
                       platform_name, verbose=True):
    """走 Config.Cipher 路提取密钥。

    Args:
        page1_by_salt: {salt_hex: [page1_bytes, ...]}，用于密钥校验

    Returns:
        dict: salt_hex -> enc_key_hex
    """
    if verbose:
        print("[*] 查找 com.Tencent.WCDB.Config.Cipher 对象...")
    blobs = find_cipher_blobs(reader, regions)
    if verbose:
        print(f"    找到 {len(blobs)} 个候选 QByteArray")

    if not blobs:
        return {}

    known_salts = set(salt_to_dbs.keys())
    candidates = decode_blobs(
        blobs, known_salts, pid=pid, platform_name=platform_name, verbose=verbose
    )
    if verbose:
        print(f"    解出 {len(candidates)} 个密钥候选")

    key_map = {}
    for (enc_key_hex, salt_hex), source in candidates.items():
        if salt_hex not in salt_to_dbs:
            continue
        enc_key = bytes.fromhex(enc_key_hex)
        for page1 in page1_by_salt.get(salt_hex, ()):
            if verify_enc_key_any(enc_key, page1):
                key_map[salt_hex] = enc_key_hex
                if verbose:
                    dbs = salt_to_dbs[salt_hex]
                    print(f"  [FOUND] salt={salt_hex} ({source})")
                    print(f"    enc_key={enc_key_hex}")
                    print(f"    数据库: {', '.join(dbs)}")
                break
    return key_map


def extract_keys(db_dir, output_path, pid=None, platform_name=None,
                 verbose=True):
    """提取微信数据库密钥。

    Args:
        db_dir: 微信数据库目录（db_storage）
        output_path: all_keys.json 输出路径
        pid: 可选，指定微信进程 PID
        platform_name: 可选，覆盖平台判定
        verbose: 是否打印进度

    Returns:
        dict: salt_hex -> enc_key_hex 映射
    """
    if platform_name is None:
        import platform as _platform
        platform_name = _platform.system().lower()

    print("=" * 60)
    print("  提取所有微信数据库密钥")
    print("=" * 60)

    db_files, salt_to_dbs = collect_db_files(db_dir)
    if not db_files:
        raise RuntimeError(f"在 {db_dir} 未找到可解密的 .db 文件")

    print(f"\n找到 {len(db_files)} 个数据库, {len(salt_to_dbs)} 个不同的 salt")
    for salt_hex, dbs in sorted(salt_to_dbs.items(), key=lambda x: len(x[1]), reverse=True):
        print(f"  salt {salt_hex}: {', '.join(dbs)}")

    # 缓存每个 salt 对应的首页，供密钥校验使用
    page1_by_salt = {}
    for _rel, _path, _size, salt_hex, page1 in db_files:
        page1_by_salt.setdefault(salt_hex, []).append(page1)

    pids = _find_pids(pid, platform_name)
    key_map = {}
    remaining_salts = set(salt_to_dbs.keys())
    t0 = time.time()

    for pid_val in pids:
        if not remaining_salts:
            break
        print(f"\n[*] 扫描 PID={pid_val}")
        try:
            reader = open_reader(pid_val, platform_name)
        except RuntimeError as exc:
            print(f"[WARN] 打开进程失败: {exc}")
            continue

        try:
            regions = reader.regions()
            total_mb = sum(s for _, s in regions) / 1024 / 1024
            print(f"    {total_mb:.0f}MB, {len(regions)} 个可读区域")

            # 1) Config.Cipher 路（4.1.11+）
            found = extract_via_cipher(
                reader, regions, salt_to_dbs, page1_by_salt, pid_val,
                platform_name, verbose,
            )
            for salt_hex, enc_key_hex in found.items():
                if salt_hex not in key_map:
                    key_map[salt_hex] = enc_key_hex
                    remaining_salts.discard(salt_hex)

            # 2) 明文扫描路（4.1.8 及更早）兜底
            if remaining_salts:
                print("    继续明文扫描（兼容 4.1.8 及更早版本）...")
                hex_re = re.compile(rb"x'([0-9a-fA-F]{64,192})'")
                key_map.update(scan_memory_for_keys(
                    _all_region_data(reader, regions), hex_re, db_files, salt_to_dbs,
                    key_map, remaining_salts, 0, pid_val, print,
                ))
        finally:
            reader.close()

    elapsed = time.time() - t0
    print(f"\n扫描完成: {elapsed:.1f}s, {len(pids)} 个进程, 命中 {len(key_map)} 个 salt")

    cross_verify_keys(db_files, salt_to_dbs, key_map, print)
    return save_results(db_files, salt_to_dbs, key_map, output_path, print)


def _all_region_data(reader, regions):
    """把可读区域拼成一个大 bytes（明文扫描用）。"""
    parts = []
    for base, size in regions:
        data = reader.read(base, size)
        if data:
            parts.append(data)
    return b"".join(parts)


def _find_pids(pid, platform_name):
    """找出微信进程 PID 列表。"""
    if pid is not None:
        return [pid]
    if platform_name == "windows":
        return _windows_pids()
    if platform_name == "darwin":
        return _macos_pids()
    return _linux_pids()


def _windows_pids():
    import subprocess
    result = subprocess.run(
        ["tasklist", "/FI", "IMAGENAME eq Weixin.exe", "/FO", "CSV", "/NH"],
        capture_output=True, text=True, errors="replace",
    )
    pids = []
    for line in result.stdout.strip().splitlines():
        parts = line.strip('"').split('","')
        if len(parts) >= 2:
            try:
                pids.append(int(parts[1]))
            except ValueError:
                pass
    if not pids:
        raise RuntimeError("Weixin.exe 未运行，请先启动并登录微信")
    return pids


def _macos_pids():
    import subprocess
    result = subprocess.run(
        ["pgrep", "-x", "WeChat"], capture_output=True, text=True, errors="replace",
    )
    pids = [int(x) for x in result.stdout.split() if x.strip().isdigit()]
    if not pids:
        raise RuntimeError("WeChat 未运行，请先启动并登录微信")
    return pids


def _linux_pids():
    pids = []
    for pid_str in os.listdir("/proc"):
        if not pid_str.isdigit():
            continue
        pid = int(pid_str)
        try:
            with open(f"/proc/{pid}/comm") as f:
                comm = f.read().strip().lower()
        except (OSError, PermissionError):
            continue
        if comm in {"wechat", "weixin", "wechatappex"}:
            pids.append(pid)
    if not pids:
        raise RuntimeError("未检测到微信进程")
    return pids
