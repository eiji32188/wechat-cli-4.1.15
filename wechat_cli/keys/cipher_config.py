"""微信 4.1.11+ 密钥提取 —— Config.Cipher 对象解析。

背景
----
微信 4.1.8 及更早版本把 SQLCipher 密钥以**明文**形式放在进程内存里，格式是
``x'<64 hex key><32 hex salt>'``，扫内存搜这个字符串就能拿到密钥。

从 4.1.11 起，微信把这段字符串 XOR 混淆之后，存进一个 Qt/C++ 对象里：

    com.Tencent.WCDB.Config.Cipher
        └── QByteArray  →  x'<64 hex key><32 hex salt>'  （已 XOR 混淆）

于是老办法直接失效（内存里搜 ASCII 的 ``x'`` 会 0 命中），必须改成：
找到 Config.Cipher 对象 → 取出 QByteArray → 反混淆 → 再做 salt 配对。

本模块只做「怎么找到并解开」，不含平台相关的进程访问（见 mem_reader.py）。

XOR 掩码
--------
掩码是一段**二进制代码片段**，不同平台 / 架构不一样。

关键性质：掩码长度是 **32 字节**（注：方法文档里写的「40 字节」是笔误，
按其给出的 64 个 hex 字符实际只有 32 字节）。长度为 32 时，密钥字面量里
32 个 salt 字符（位置 66..97）恰好覆盖掩码的全部 32 个字节，所以
**掩码不需要预先知道**，可以直接从「密文 + 已知 salt」反推出来：

    mask[r] = blob[i] ^ plaintext[i]      (i ≡ r mod 32)

这样一来，掩码与平台 / 架构无关，Windows、macOS、Linux 通用。
万一某个版本的掩码不是 32 字节（反推不全），还有两条兜底：
用已知掩码表直接解，或者去微信二进制里搜索缺失的那几个字节。

只要最终解出来的密钥能通过 AES 首页校验（见 common.verify_enc_key_by_header），
就说明掩码解对了 —— 所有路径都用校验结果做最终裁判，不靠猜。
"""

import os
import re
import struct

from .mem_reader import (
    iter_matches, looks_like_pointer, read_u64, read_window,
)

# Config.Cipher 的类名字符串
CIPHER_NAME = b"com.Tencent.WCDB.Config.Cipher"
CIPHER_NAME_LEN = len(CIPHER_NAME)  # 29

# 密钥字面量：x' + 64 hex(key) + 32 hex(salt) + '
KEY_LITERAL_LEN = 2 + 64 + 32 + 1      # 99
KEY_HEX_LEN = 64
SALT_HEX_LEN = 32

KEY_LITERAL_RE = re.compile(rb"x'([0-9a-fA-F]{96})'")

# Windows x86_64（微信 4.1.11+）已知的固定掩码，长度 32 字节
KNOWN_MASKS = {
    "win-x64-4.1.11+": bytes.fromhex(
        "d2c7442458020000004889442450488b"
        "450048844c2448488944254048584c24"
    ),
}

# 掩码长度候选。32 是实测值（反推能完全覆盖），其它长度用于兼容不同构建。
MASK_LENGTH_CANDIDATES = (16, 20, 24, 28, 32, 36, 40, 44, 48, 56, 64)

# Config.Cipher 对象布局（微信 4.1.x，x86_64 / arm64 通用）
#   node + 0x10 : 指向类名字符串的指针（自引用，用来确认对象对上了）
#   node + 0x18 : 类名长度（29）
#   node + 0x28 : 指向 Config 对象的指针
NODE_SELF_PTR_OFF = 0x10
NODE_LEN_OFF = 0x18
NODE_CONFIG_PTR_OFF = 0x28
NODE_SIZE = 0x50

# QByteArray 在 Qt 里的布局：d 指针在 +0x8，长度在 +0x10
QBYTEARRAY_DATA_OFF = 0x8
QBYTEARRAY_LEN_OFF = 0x10

# 在 Config 对象附近扫描 QByteArray 指针的范围
CONFIG_SCAN_SPAN = 0x400
MAX_BLOB_LEN = 1024


# ---------------------------------------------------------------- XOR 基础
def xor_decode(data, mask):
    """用掩码循环 XOR 解码数据。"""
    if not mask:
        return data
    mlen = len(mask)
    return bytes(b ^ mask[i % mlen] for i, b in enumerate(data))


def _is_hex_char(ch):
    return ch in b"0123456789abcdefABCDEF"


def parse_key_literals(data):
    """从（已解码的）数据里解析出所有 (enc_key_hex, salt_hex)。"""
    out = []
    for m in KEY_LITERAL_RE.finditer(data):
        run = m.group(1).decode("ascii").lower()
        out.append((run[:KEY_HEX_LEN], run[KEY_HEX_LEN:KEY_HEX_LEN + SALT_HEX_LEN]))
    return out


# ---------------------------------------------------------------- 掩码推导
def derive_mask_from_salt(blob, salt_hex, mask_len):
    """用已知明文反推掩码。

    明文布局（99 字节）：
        [0]      'x'
        [1]      '\''
        [2:66]   64 个 hex（key）
        [66:98]  32 个 hex（salt）   ← 已知
        [98]     '\''

    返回 (mask, complete)：complete 表示掩码每一字节都确定了。
    """
    if len(blob) < KEY_LITERAL_LEN:
        return None, False

    known = {0: ord("x"), 1: ord("'")}
    for i, ch in enumerate(salt_hex):
        known[2 + KEY_HEX_LEN + i] = ord(ch)
    known[KEY_LITERAL_LEN - 1] = ord("'")

    mask = bytearray(mask_len)
    filled = [False] * mask_len
    for idx, ch in known.items():
        if idx >= len(blob):
            return None, False
        r = idx % mask_len
        val = blob[idx] ^ ch
        if filled[r] and mask[r] != val:
            return None, False          # 自相矛盾：这个 salt 不对
        mask[r] = val
        filled[r] = True
    return bytes(mask), all(filled)


def _longest_filled_run(filled):
    """返回最长的连续已填区间 (start, length)。"""
    best_start, best_len = -1, 0
    cur_start, cur_len = -1, 0
    for i, ok in enumerate(filled):
        if ok:
            if cur_len == 0:
                cur_start = i
            cur_len += 1
            if cur_len > best_len:
                best_start, best_len = cur_start, cur_len
        else:
            cur_len = 0
    return best_start, best_len


def find_mask_in_binary(binary, mask, filled, mask_len):
    """在二进制文件里搜索与已知掩码片段一致的窗口，返回候选掩码列表。

    已知片段在掩码里通常是连续的一段（例如 mask_len=40 时已知的
    0..18 共 19 字节是连续的），可以直接拿它当特征串在二进制里定位，
    比逐字节比较快几个数量级。
    """
    start, length = _longest_filled_run(filled)
    if length < 6:
        return []

    needle = bytes(mask[start:start + length])
    results = []
    pos = binary.find(needle)
    while pos >= 0:
        offset = pos - start
        if offset >= 0 and offset + mask_len <= len(binary):
            candidate = bytearray(binary[offset:offset + mask_len])
            ok = True
            for r in range(mask_len):
                if filled[r] and candidate[r] != mask[r]:
                    ok = False
                    break
            if ok:
                results.append(bytes(candidate))
        pos = binary.find(needle, pos + 1)
    return results


def _candidate_binaries(pid=None, platform_name=None):
    """列出可能含有 XOR 掩码的二进制文件（只保留 Mach-O / ELF / PE）。"""
    if platform_name is None:
        import platform as _platform
        platform_name = _platform.system().lower()

    paths = []
    if platform_name == "darwin":
        roots = [
            "/Applications/WeChat.app",
            os.path.expanduser("~/Applications/WeChat.app"),
        ]
        for root in roots:
            if not os.path.isdir(root):
                continue
            for dirpath, _dirs, files in os.walk(root):
                for name in files:
                    p = os.path.join(dirpath, name)
                    try:
                        if os.path.getsize(p) < 4096:
                            continue
                    except OSError:
                        continue
                    if _is_binary_file(p):
                        paths.append(p)
    elif platform_name == "windows":
        if pid:
            exe = os.path.join(os.environ.get("WINDIR", "C:\\Windows"), "System32")
            del exe
        paths.extend(_windows_module_binaries(pid))
    else:  # linux
        if pid:
            try:
                paths.append(os.path.realpath(f"/proc/{pid}/exe"))
            except OSError:
                pass
    return paths


def _is_binary_file(path):
    """粗略判断是否是可执行文件格式（Mach-O / ELF / PE）。"""
    try:
        with open(path, "rb") as f:
            head = f.read(4)
    except OSError:
        return False
    return head in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe",  # Mach-O 64
                    b"\xca\xfe\xba\xbe",                        # Mach-O fat
                    b"\x7fELF",                                 # ELF
                    b"MZ")                                      # PE


def _windows_module_binaries(pid):
    """Windows：收集 Weixin.exe 所在目录下的可执行文件。"""
    out = []
    try:
        import subprocess
        result = subprocess.run(
            ["wmic", "process", "where", f"ProcessId={pid}", "get", "ExecutablePath"],
            capture_output=True, text=True, timeout=15,
        )
        path = result.stdout.strip().splitlines()[-1].strip()
        if path:
            out.append(path)
            folder = os.path.dirname(path)
            for name in os.listdir(folder):
                full = os.path.join(folder, name)
                if os.path.isfile(full) and _is_binary_file(full):
                    out.append(full)
    except Exception:
        pass
    return out


# ---------------------------------------------------------------- 对象定位
def find_cipher_blobs(reader, regions, config_scan_span=CONFIG_SCAN_SPAN,
                      max_blobs=512):
    """在进程内存里找出 Config.Cipher 对象中 QByteArray 的内容。

    流程：
      1. 搜类名字符串 ``com.Tencent.WCDB.Config.Cipher`` 的所有地址
      2. 搜 (指针, 长度) 二元组，命中处往前退 0x10 得到对象节点
      3. 校验节点自引用，拿到 Config 对象指针
      4. 在 Config 对象附近扫一遍，找出所有「像 QByteArray」的字段并读出内容

    第 4 步不写死 +0x88 / +0x8 / +0x10 这些偏移，而是把候选指针都读一遍，
    由上层用「解出来是不是合法密钥」来判断 —— 版本或架构变了也不会全军覆没。
    """
    needles = iter_matches(reader, regions, CIPHER_NAME)
    if not needles:
        return []

    needle_set = set(needles)
    pattern_len = CIPHER_NAME_LEN
    blobs = []

    for needle_addr in needles:
        pair = struct.pack("<Q", needle_addr) + struct.pack("<Q", pattern_len)
        for hit_addr, _data in iter_pairs(reader, regions, pair):
            node_addr = hit_addr - NODE_SELF_PTR_OFF
            node = reader.read(node_addr, NODE_SIZE)
            if len(node) < NODE_SIZE:
                continue
            if (read_u64(node, NODE_SELF_PTR_OFF) not in needle_set
                    or read_u64(node, NODE_LEN_OFF) != pattern_len):
                continue
            config_ptr = read_u64(node, NODE_CONFIG_PTR_OFF)
            if not looks_like_pointer(config_ptr):
                continue
            blobs.extend(_collect_qbytearray_blobs(
                reader, config_ptr, config_scan_span, max_blobs
            ))
            if len(blobs) >= max_blobs:
                break
        if len(blobs) >= max_blobs:
            break
    return blobs


def iter_pairs(reader, regions, pair, chunk_size=8 * 1024 * 1024):
    """在内存里查找固定字节串，产出 (绝对地址, 命中所在数据)。"""
    overlap = len(pair) - 1
    for base, size in regions:
        off = 0
        tail = b""
        tail_addr = base
        while off < size:
            want = min(chunk_size, size - off)
            data = reader.read(base + off, want)
            if not data:
                break
            buf = tail + data
            buf_addr = tail_addr
            start = 0
            while True:
                idx = buf.find(pair, start)
                if idx < 0:
                    break
                yield buf_addr + idx, buf
                start = idx + 1
            keep = min(len(buf), overlap)
            tail = buf[len(buf) - keep:] if keep else b""
            tail_addr = buf_addr + len(buf) - keep
            off += len(data)
            if len(data) < want:
                break


def _collect_qbytearray_blobs(reader, config_ptr, span, max_blobs):
    """在 Config 对象附近扫描 QByteArray 字段，读出其内容。"""
    blobs = []
    seen = set()
    window = read_window(reader, config_ptr, span)
    if len(window) < 0x20:
        return blobs
    for off in range(0, len(window) - 0x18, 8):
        data_ptr = read_u64(window, off + QBYTEARRAY_DATA_OFF)
        data_len = read_u64(window, off + QBYTEARRAY_LEN_OFF)
        if not (0 < data_len <= MAX_BLOB_LEN):
            continue
        if not looks_like_pointer(data_ptr):
            continue
        if (data_ptr, data_len) in seen:
            continue
        seen.add((data_ptr, data_len))
        blob = reader.read(data_ptr, int(data_len))
        if len(blob) == data_len and blob:
            blobs.append(blob)
            if len(blobs) >= max_blobs:
                break
    return blobs


# ---------------------------------------------------------------- 解码入口
def decode_blobs(blobs, known_salts, pid=None, platform_name=None,
                 verbose=False):
    """把候选 blob 解成 (enc_key_hex, salt_hex) 列表。

    依次尝试：
      1. 明文（掩码不存在或掩码长度为 0 的构建）
      2. 已知掩码表
      3. 用已知 salt 反推掩码（掩码长度能被 salt 完全覆盖时）
      4. 在微信二进制里搜索缺失的掩码字节
    """
    found = {}

    for blob in blobs:
        # 1) 明文
        for enc_key, salt in parse_key_literals(blob):
            found[(enc_key, salt)] = "plaintext"

        # 2) 已知掩码
        for name, mask in KNOWN_MASKS.items():
            decoded = xor_decode(blob, mask)
            for enc_key, salt in parse_key_literals(decoded):
                found.setdefault((enc_key, salt), f"mask:{name}")

        # 3) 用 salt 反推
        for salt in known_salts:
            for mask_len in MASK_LENGTH_CANDIDATES:
                mask, complete = derive_mask_from_salt(blob, salt, mask_len)
                if not complete or mask is None:
                    continue
                decoded = xor_decode(blob, mask)
                for enc_key, decoded_salt in parse_key_literals(decoded):
                    found.setdefault((enc_key, decoded_salt), f"derived:{mask_len}")
                break

    if found:
        return found

    # 4) 二进制搜索补齐缺失的掩码字节
    return _decode_with_binary_search(blobs, known_salts, pid, platform_name, verbose)


def _decode_with_binary_search(blobs, known_salts, pid, platform_name, verbose):
    """掩码长度无法被 salt 完全覆盖时，去微信二进制里找缺失的那几个字节。"""
    found = {}
    binaries = _candidate_binaries(pid, platform_name)
    if verbose:
        print(f"    需要在 {len(binaries)} 个二进制文件中搜索 XOR 掩码")

    for path in binaries:
        try:
            with open(path, "rb") as f:
                binary = f.read()
        except OSError:
            continue

        for blob in blobs:
            for salt in known_salts:
                for mask_len in MASK_LENGTH_CANDIDATES:
                    mask, complete = derive_mask_from_salt(blob, salt, mask_len)
                    if mask is None or complete:
                        continue
                    filled = _filled_map(mask_len, blob, salt)
                    for candidate in find_mask_in_binary(binary, mask, filled, mask_len):
                        decoded = xor_decode(blob, candidate)
                        for enc_key, decoded_salt in parse_key_literals(decoded):
                            found.setdefault((enc_key, decoded_salt), f"binary:{mask_len}")
        if found:
            break
    return found


def _filled_map(mask_len, blob, salt_hex):
    """返回哪些掩码字节是已知的（与 derive_mask_from_salt 保持一致）。"""
    known = {0, 1}
    for i in range(SALT_HEX_LEN):
        known.add(2 + KEY_HEX_LEN + i)
    known.add(KEY_LITERAL_LEN - 1)
    filled = [False] * mask_len
    for idx in known:
        if idx < len(blob):
            filled[idx % mask_len] = True
    return filled
