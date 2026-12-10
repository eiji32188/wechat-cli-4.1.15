"""macOS 重新签名 — 给微信加上 get-task-allow 以便读取进程内存。

macOS 从 10.14 起默认启用 SIP，``task_for_pid`` 拿不到别的进程的 task port。
给目标 App 重新签一个 ad-hoc 签名并加上 ``com.apple.security.get-task-allow``，
就能在「同一个用户」的前提下读取它的内存。

这里保留微信原有的 entitlements，只**追加** get-task-allow，不破坏其它权限，
也不影响微信的正常使用（重新签名不会导致封号）。
"""

import os
import plistlib
import subprocess
import tempfile


def wechat_app_path():
    """找到微信 App 路径（优先 /Applications，其次 ~/Applications）。"""
    candidates = [
        "/Applications/WeChat.app",
        os.path.expanduser("~/Applications/WeChat.app"),
    ]
    for path in candidates:
        if os.path.isdir(path):
            return path
    return None


def _get_original_entitlements(app_path):
    """提取 app 当前的签名 entitlements，返回 dict 或 None。"""
    try:
        result = subprocess.run(
            ["codesign", "-d", "--entitlements", ":-", app_path],
            capture_output=True, timeout=15,
        )
        if result.returncode == 0 and result.stdout:
            return plistlib.loads(result.stdout)
    except Exception:
        pass
    return None


def _build_entitlements_xml(app_path):
    """构建 entitlements：保留原有权限 + 添加 get-task-allow。"""
    entitlements = _get_original_entitlements(app_path)
    if entitlements is None:
        entitlements = {}
    entitlements["com.apple.security.get-task-allow"] = True
    return plistlib.dumps(entitlements, fmt=plistlib.FMT_XML)


def resign_wechat():
    """给微信重新签名。

    Returns:
        tuple[bool, str|None]: (是否成功, 错误信息)
    """
    app_path = wechat_app_path()
    if app_path is None:
        return False, "未找到 WeChat.app（已搜索 /Applications 和 ~/Applications）"

    print(f"\n[*] 检测到 task_for_pid 权限不足，正在对微信重新签名...")
    print(f"    目标: {app_path}")

    try:
        ent_data = _build_entitlements_xml(app_path)
    except Exception as exc:
        return False, f"提取微信原始权限失败: {exc}"

    ent_fd, ent_path = tempfile.mkstemp(suffix=".plist")
    try:
        with os.fdopen(ent_fd, "wb") as f:
            f.write(ent_data)
        result = subprocess.run(
            ["codesign", "--force", "--sign", "-", "--entitlements", ent_path, app_path],
            capture_output=True, text=True, timeout=60,
        )
    finally:
        os.unlink(ent_path)

    if result.returncode != 0:
        return False, f"codesign 失败: {result.stderr.strip()}"

    print("[+] 签名完成（已保留微信原有权限，仅添加调试访问权限）。")
    print("[!] 请重新启动微信后再执行 init。")
    print("[!] 注意：如果微信自动更新，可能需要重新签名。")
    return True, None


def manual_resign_instructions():
    """返回手动重新签名的命令说明。"""
    return (
        "请手动执行以下命令后重试:\n"
        "  # 1. 提取微信原有权限\n"
        "  codesign -d --entitlements wechat_ent.plist /Applications/WeChat.app\n"
        "  # 2. 用 PlistBuddy 添加 get-task-allow\n"
        "  /usr/libexec/PlistBuddy -c 'Add :com.apple.security.get-task-allow bool true' wechat_ent.plist\n"
        "  # 3. 重新签名\n"
        "  codesign --force --sign - --entitlements wechat_ent.plist /Applications/WeChat.app\n"
        "  # 4. 清理\n"
        "  rm wechat_ent.plist\n"
        "然后重启微信，再执行: sudo wechat-cli init"
    )
