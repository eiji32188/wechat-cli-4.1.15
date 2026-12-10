"""Linux 密钥提取 — 通过 /proc/<pid>/mem 读取微信进程内存。

微信 4.1.11+ 的密钥被 XOR 混淆后存放在 ``com.Tencent.WCDB.Config.Cipher`` 对象的
QByteArray 里，明文扫描拿不到；具体算法见 :mod:`wechat_cli.keys.cipher_config`。

读取 /proc/<pid>/mem 需要 root 或 CAP_SYS_PTRACE。
"""

import os

from .extractor import extract_keys as _extract


def _check_permissions():
    """检查是否有读取进程内存的权限。"""
    if os.geteuid() == 0:
        return
    try:
        with open("/proc/self/status") as f:
            for line in f:
                if line.startswith("CapEff:"):
                    cap_eff = int(line.split(":")[1].strip(), 16)
                    CAP_SYS_PTRACE = 1 << 19
                    if cap_eff & CAP_SYS_PTRACE:
                        return
                    break
    except (OSError, ValueError):
        pass
    raise RuntimeError(
        "需要 root 权限或 CAP_SYS_PTRACE 才能读取进程内存\n"
        "请使用: sudo wechat-cli init\n"
        "或授予 capability: sudo setcap cap_sys_ptrace=ep $(which python3)"
    )


def extract_keys(db_dir, output_path, pid=None):
    """提取 Linux 微信数据库密钥。

    Args:
        db_dir: 微信数据库目录（db_storage）
        output_path: all_keys.json 输出路径
        pid: 可选，指定 PID（默认自动检测）

    Returns:
        dict: salt_hex -> enc_key_hex 映射
    """
    _check_permissions()
    return _extract(db_dir, output_path, pid=pid, platform_name="linux")
