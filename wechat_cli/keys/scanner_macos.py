"""macOS 密钥提取 — 纯 Python 实现，通过 mach_vm_read 读取微信进程内存。

微信 4.1.11+ 的密钥被 XOR 混淆后存放在 ``com.Tencent.WCDB.Config.Cipher`` 对象的
QByteArray 里，明文扫描拿不到；具体算法见 :mod:`wechat_cli.keys.cipher_config`。

早期版本这里用的是随包分发的 C 二进制；新版本改成纯 Python 后不再需要
按架构分发二进制文件，Apple Silicon / Intel 通用。
"""

from .extractor import extract_keys as _extract
from .resign import manual_resign_instructions, resign_wechat


def extract_keys(db_dir, output_path, pid=None):
    """提取 macOS 微信数据库密钥。

    Args:
        db_dir: 微信数据库目录（db_storage）
        output_path: all_keys.json 输出路径
        pid: 可选，指定微信进程 PID（默认自动检测）

    Returns:
        dict: salt_hex -> enc_key_hex 映射
    """
    try:
        return _extract(db_dir, output_path, pid=pid, platform_name="darwin")
    except RuntimeError as exc:
        message = str(exc)
        if "task_for_pid" not in message:
            raise
        print("\n[!] task_for_pid 失败：macOS 安全策略阻止了进程内存访问。")
        print("[!] 需要对微信重新签名以允许调试访问（不影响微信正常功能）。")
        ok, err = resign_wechat()
        if ok:
            raise RuntimeError(
                "已对微信重新签名（保留原有权限）。请执行以下步骤后重试:\n"
                "  1. 退出微信（完全退出，不是最小化）\n"
                "  2. 重新打开微信并登录\n"
                "  3. 再次执行: sudo wechat-cli init"
            )
        raise RuntimeError(
            f"自动签名失败: {err}\n{manual_resign_instructions()}"
        )
