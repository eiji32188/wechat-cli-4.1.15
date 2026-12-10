"""跨平台进程内存读取 — Windows / macOS / Linux。

微信 4.1.11 起，数据库密钥不再以明文形式存在于内存里，而是被 XOR 混淆后
存放在 ``com.Tencent.WCDB.Config.Cipher`` 对象的 QByteArray 中。要拿到密钥，
必须能够按地址读取目标进程内存，因此这里把三种平台的读取方式统一成同一接口：

    with open_reader(pid) as reader:
        for base, size in reader.regions():
            data = reader.read(base, size)

Windows  : ReadProcessMemory + VirtualQueryEx
Linux    : /proc/<pid>/mem + /proc/<pid>/maps
macOS    : mach_vm_read + mach_vm_region（需要 root 或给微信加 get-task-allow）
"""

import ctypes
import os
import struct

# 单个区域的上限：微信主进程有上百 MB 的匿名映射，但个别区域会更大，
# 超过此值直接跳过，避免一次读进过多内存。
MAX_REGION_SIZE = 512 * 1024 * 1024

# 读取时的分块大小
CHUNK_SIZE = 8 * 1024 * 1024


class MemoryReader:
    """进程内存读取接口。"""

    def regions(self):
        """返回可读区域列表 [(base_addr, size), ...]。"""
        raise NotImplementedError

    def read(self, addr, size):
        """读取指定地址的内存，返回 bytes（失败返回 b''）。"""
        raise NotImplementedError

    def close(self):
        """释放资源。"""

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


# ---------------------------------------------------------------- Windows
class WindowsReader(MemoryReader):
    """通过 ReadProcessMemory 读取 Weixin.exe。"""

    def __init__(self, pid):
        if not hasattr(ctypes, "windll"):
            raise RuntimeError("WindowsReader 只能在 Windows 上使用")
        self.pid = pid
        self.kernel32 = ctypes.windll.kernel32
        self.kernel32.OpenProcess.restype = ctypes.c_void_p
        self.kernel32.ReadProcessMemory.argtypes = [
            ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p,
            ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
        ]
        self.kernel32.VirtualQueryEx.argtypes = [
            ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_size_t,
        ]
        self.handle = self.kernel32.OpenProcess(0x0010 | 0x0400, False, pid)
        if not self.handle:
            raise RuntimeError(
                f"无法打开进程 PID={pid}（权限不足？试试以管理员身份运行）"
            )

    class _MBI(ctypes.Structure):
        _fields_ = [
            ("BaseAddress", ctypes.c_uint64),
            ("AllocationBase", ctypes.c_uint64),
            ("AllocationProtect", ctypes.c_uint32),
            ("_pad1", ctypes.c_uint32),
            ("RegionSize", ctypes.c_uint64),
            ("State", ctypes.c_uint32),
            ("Protect", ctypes.c_uint32),
            ("Type", ctypes.c_uint32),
            ("_pad2", ctypes.c_uint32),
        ]

    _READABLE = {0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80}

    def regions(self):
        regs = []
        addr = 0
        mbi = self._MBI()
        while addr < 0x7FFFFFFFFFFF:
            if self.kernel32.VirtualQueryEx(
                self.handle, ctypes.c_uint64(addr), ctypes.byref(mbi),
                ctypes.sizeof(mbi),
            ) == 0:
                break
            size = int(mbi.RegionSize)
            if (mbi.State == 0x1000 and mbi.Protect in self._READABLE
                    and 0 < size <= MAX_REGION_SIZE):
                regs.append((int(mbi.BaseAddress), size))
            nxt = int(mbi.BaseAddress) + size
            if nxt <= addr:
                break
            addr = nxt
        return regs

    def read(self, addr, size):
        if size <= 0:
            return b""
        buf = ctypes.create_string_buffer(size)
        got = ctypes.c_size_t(0)
        ok = self.kernel32.ReadProcessMemory(
            self.handle, ctypes.c_uint64(addr), buf, size, ctypes.byref(got)
        )
        return buf.raw[: got.value] if ok else b""

    def close(self):
        if getattr(self, "handle", None):
            self.kernel32.CloseHandle(self.handle)
            self.handle = None


# ---------------------------------------------------------------- Linux
class LinuxReader(MemoryReader):
    """通过 /proc/<pid>/mem 读取微信进程内存。"""

    def __init__(self, pid):
        self.pid = pid
        self.mem = open(f"/proc/{pid}/mem", "rb")
        self._regions = None

    def regions(self):
        if self._regions is not None:
            return self._regions
        regs = []
        skip_mappings = {"[vdso]", "[vsyscall]", "[vvar]"}
        with open(f"/proc/{self.pid}/maps", encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 2 or "r" not in parts[1]:
                    continue
                start_s, end_s = parts[0].split("-")
                start = int(start_s, 16)
                size = int(end_s, 16) - start
                if not (0 < size <= MAX_REGION_SIZE):
                    continue
                if len(parts) >= 6:
                    name = parts[5]
                    low = name.lower()
                    if name in skip_mappings:
                        continue
                    if name.startswith(("/usr/lib/", "/lib/", "/usr/share/")) and not any(
                        k in low for k in ("wcdb", "wechat", "weixin")
                    ):
                        continue
                regs.append((start, size))
        self._regions = regs
        return regs

    def read(self, addr, size):
        if size <= 0:
            return b""
        try:
            self.mem.seek(addr)
            return self.mem.read(size)
        except (OSError, ValueError):
            return b""

    def close(self):
        if getattr(self, "mem", None):
            try:
                self.mem.close()
            finally:
                self.mem = None


# ---------------------------------------------------------------- macOS
class MacOSReader(MemoryReader):
    """通过 mach_vm_read 读取微信进程内存。

    需要 root 权限，或给微信重新签名加上 get-task-allow entitlement。
    """

    VM_REGION_BASIC_INFO_64 = 3
    VM_PROT_READ = 0x01

    class _RegionInfo(ctypes.Structure):
        _fields_ = [
            ("protection", ctypes.c_int32),
            ("_pad", ctypes.c_int32),
            ("offset", ctypes.c_uint64),
            ("size", ctypes.c_uint64),
            ("user_wired_count", ctypes.c_uint32),
            ("user_shared_count", ctypes.c_uint32),
            ("shadow_offset", ctypes.c_uint64),
            ("shared", ctypes.c_int32),
            ("reserved", ctypes.c_int32),
        ]

    def __init__(self, pid):
        self.pid = pid
        self.lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)

        self.lib.mach_task_self.restype = ctypes.c_uint
        self.lib.task_for_pid.argtypes = [
            ctypes.c_uint, ctypes.c_int, ctypes.POINTER(ctypes.c_uint),
        ]
        self.lib.task_for_pid.restype = ctypes.c_int
        self.lib.mach_vm_read.argtypes = [
            ctypes.c_uint, ctypes.c_uint64, ctypes.c_uint64,
            ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_uint),
        ]
        self.lib.mach_vm_read.restype = ctypes.c_int
        self.lib.mach_vm_region.argtypes = [
            ctypes.c_uint, ctypes.POINTER(ctypes.c_uint64),
            ctypes.POINTER(ctypes.c_uint64), ctypes.c_int, ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(ctypes.c_uint),
        ]
        self.lib.mach_vm_region.restype = ctypes.c_int
        self.lib.mach_vm_deallocate.argtypes = [
            ctypes.c_uint, ctypes.c_uint64, ctypes.c_uint64,
        ]
        self.lib.mach_vm_deallocate.restype = ctypes.c_int

        self.task = ctypes.c_uint(0)
        kr = self.lib.task_for_pid(
            self.lib.mach_task_self(), pid, ctypes.byref(self.task)
        )
        if kr != 0:
            raise RuntimeError(
                f"task_for_pid 失败 (kern_return={kr})。\n"
                "需要 root 权限，或给微信重新签名加上 get-task-allow：\n"
                "  sudo wechat-cli init   # 工具会自动尝试重新签名"
            )

    def regions(self):
        regs = []
        addr = ctypes.c_uint64(0)
        info = self._RegionInfo()
        count = ctypes.c_uint(32)
        obj_name = ctypes.c_uint(0)
        while True:
            size = ctypes.c_uint64(0)
            count.value = 32
            kr = self.lib.mach_vm_region(
                self.task, ctypes.byref(addr), ctypes.byref(size),
                self.VM_REGION_BASIC_INFO_64, ctypes.byref(info),
                ctypes.byref(count), ctypes.byref(obj_name),
            )
            if kr != 0:
                break
            if size.value == 0:
                addr.value += 1
                continue
            # 只要求可读：Config.Cipher 的字符串常量在 __TEXT（r-x）段里，
            # 如果按 r|w 过滤反而会漏掉。
            if info.protection & self.VM_PROT_READ:
                if size.value <= MAX_REGION_SIZE:
                    regs.append((int(addr.value), int(size.value)))
            addr.value += size.value
        return regs

    def read(self, addr, size):
        if size <= 0:
            return b""
        data = ctypes.c_uint64(0)
        out_size = ctypes.c_uint(0)
        kr = self.lib.mach_vm_read(
            self.task, ctypes.c_uint64(addr), ctypes.c_uint64(size),
            ctypes.byref(data), ctypes.byref(out_size),
        )
        if kr != 0 or not out_size.value:
            return b""
        try:
            return ctypes.string_at(data.value, out_size.value)
        finally:
            self.lib.mach_vm_deallocate(
                self.lib.mach_task_self(), data, ctypes.c_uint64(out_size.value)
            )

    def close(self):
        self.task = None


# ---------------------------------------------------------------- 入口
def open_reader(pid, platform_name=None):
    """按当前平台打开内存读取器。"""
    if platform_name is None:
        import platform as _platform
        platform_name = _platform.system().lower()
    if platform_name == "windows":
        return WindowsReader(pid)
    if platform_name == "darwin":
        return MacOSReader(pid)
    if platform_name == "linux":
        return LinuxReader(pid)
    raise RuntimeError(f"不支持的平台: {platform_name}")


# ---------------------------------------------------------------- 扫描工具
def iter_matches(reader, regions, needle, chunk_size=CHUNK_SIZE):
    """在所有可读区域中查找 needle，返回命中绝对地址列表。

    分块读取时保留 len(needle)-1 字节的重叠，避免跨块匹配的 needle 被漏掉。
    """
    hits = []
    overlap = max(0, len(needle) - 1)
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
                idx = buf.find(needle, start)
                if idx < 0:
                    break
                hits.append(buf_addr + idx)
                start = idx + 1
            keep = min(len(buf), overlap)
            tail = buf[len(buf) - keep:] if keep else b""
            tail_addr = buf_addr + len(buf) - keep
            off += len(data)
            if len(data) < want:
                break
    return hits


def read_window(reader, addr, size, min_chunk=64):
    """尽力读取一段内存。

    一次读整段可能因为跨越区域边界而整体失败（ReadProcessMemory /
    mach_vm_read 都是「要么整块成功要么整块失败」），所以失败时按一半
    继续缩，直到读到 min_chunk 或者完全读不出来。
    """
    want = size
    while want >= min_chunk:
        data = reader.read(addr, want)
        if data:
            return data
        want //= 2
    return reader.read(addr, min_chunk) if want else b""


def read_u64(data, offset):
    """从 bytes 的 offset 处读取小端 uint64。"""
    if offset < 0 or offset + 8 > len(data):
        return 0
    return struct.unpack_from("<Q", data, offset)[0]


def looks_like_pointer(value):
    """粗略判断一个整数是否像用户态指针。"""
    return 0x10000 <= value < 0x0000_8000_0000_0000


def module_path(pid):
    """返回进程主可执行文件路径（找不到返回 None）。"""
    for candidate in (f"/proc/{pid}/exe",):
        try:
            return os.path.realpath(candidate)
        except OSError:
            continue
    return None
