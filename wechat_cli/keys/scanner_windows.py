"""Windows 密钥提取 — 通过 ReadProcessMemory 扫描 Weixin.exe 进程内存。

微信 4.1.11+ 的密钥被 XOR 混淆后存放在 ``com.Tencent.WCDB.Config.Cipher`` 对象的
QByteArray 里，明文扫描拿不到；具体算法见 :mod:`wechat_cli.keys.cipher_config`。
"""

from .extractor import extract_keys as _extract


def extract_keys(db_dir, output_path, pid=None):
    """提取 Windows 微信数据库密钥。

    Args:
        db_dir: 微信数据库目录（db_storage）
        output_path: all_keys.json 输出路径
        pid: 可选，指定 PID（默认自动检测所有 Weixin.exe）

    Returns:
        dict: salt_hex -> enc_key_hex 映射
    """
    return _extract(db_dir, output_path, pid=pid, platform_name="windows")
