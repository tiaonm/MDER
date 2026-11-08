# 固定Windows Job ABI及封闭profile；这里只管理进程域，不证明Docker容器或业务事务已经结束。
"""Named Windows Jobs with closed profiles; scanners still deny children."""
import ctypes
from ctypes import wintypes as w
import os


class Basic(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong), ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", w.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", w.DWORD),
                ("Affinity", ctypes.c_size_t), ("PriorityClass", w.DWORD), ("SchedulingClass", w.DWORD)]


class IO(ctypes.Structure):
    _fields_ = [(name, ctypes.c_ulonglong) for name in ("ReadOperationCount", "WriteOperationCount",
                "OtherOperationCount", "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class Extended(ctypes.Structure):
    _fields_ = [("BasicLimitInformation", Basic), ("IoInfo", IO), ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t)]


class Accounting(ctypes.Structure):
    _fields_ = [(name, ctypes.c_longlong) for name in ("TotalUserTime", "TotalKernelTime", "ThisPeriodTotalUserTime", "ThisPeriodTotalKernelTime")] + [
        (name, w.DWORD) for name in ("TotalPageFaultCount", "TotalProcesses", "ActiveProcesses", "TotalTerminatedProcesses")]


SCANNER_PROFILE = "scanner-single-process/v1"
DOCKER_PROFILE = "docker-management/v2"
AI_PROFILE = "ai-local-provider/v1"


# 纯函数返回登记profile限额，未知profile拒绝，读取不接触Windows。
def profile_limits(profile=SCANNER_PROFILE):
    """Pure limits, also usable by optional checks without touching Windows."""
    if profile not in {SCANNER_PROFILE, DOCKER_PROFILE, AI_PROFILE}:
        raise ValueError("WINDOWS_JOB_PROFILE_NOT_REGISTERED")
    return {"active_process_limit": 4 if profile in {DOCKER_PROFILE,AI_PROFILE} else 1,
            "memory_bytes": (1024 if profile == AI_PROFILE else 768) * 1024 * 1024, "kill_on_close": True}


class WindowsJob:
    # 新建Job核重名并设置kill-on-close／进程数／内存；existing模式只打开原Job，不重配限额。
    def __init__(self, name, *, existing=False, profile=SCANNER_PROFILE):
        limits = profile_limits(profile)
        if os.name != "nt":
            raise RuntimeError("WINDOWS_REQUIRED")
        self.api = ctypes.WinDLL("kernel32", use_last_error=True)
        self.api.CreateJobObjectW.argtypes = [ctypes.c_void_p, w.LPCWSTR]
        self.api.CreateJobObjectW.restype = w.HANDLE
        self.api.OpenJobObjectW.argtypes = [w.DWORD, w.BOOL, w.LPCWSTR]
        self.api.OpenJobObjectW.restype = w.HANDLE
        self.api.SetInformationJobObject.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD]
        self.api.QueryInformationJobObject.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD, ctypes.c_void_p]
        self.api.AssignProcessToJobObject.argtypes = [w.HANDLE, w.HANDLE]
        self.api.TerminateJobObject.argtypes = [w.HANDLE, w.UINT]
        self.api.CloseHandle.argtypes = [w.HANDLE]
        self.handle = None
        if existing:
            self.handle = self.api.OpenJobObjectW(0x0004 | 0x0008, False, name)
            if not self.handle and ctypes.get_last_error() == 2:
                return
        else:
            ctypes.set_last_error(0)
            self.handle = self.api.CreateJobObjectW(None, name)
            if self.handle and ctypes.get_last_error() == 183:
                self.close()
                raise RuntimeError("JOB_NAME_ALREADY_EXISTS")
        if not self.handle:
            raise ctypes.WinError(ctypes.get_last_error())
        if not existing:
            info = Extended()
            info.BasicLimitInformation.LimitFlags = 0x2000 | 0x8 | 0x200
            info.BasicLimitInformation.ActiveProcessLimit = limits["active_process_limit"]
            info.JobMemoryLimit = limits["memory_bytes"]
            if not self.api.SetInformationJobObject(self.handle, 9, ctypes.byref(info), ctypes.sizeof(info)):
                error = ctypes.WinError(ctypes.get_last_error())
                self.close()
                raise error

    # 绑定实际Popen句柄，失败上抛，不以PPID猜成员或默认为已隔离。
    def assign(self, process):
        if not self.api.AssignProcessToJobObject(self.handle, w.HANDLE(int(process._handle))):
            raise ctypes.WinError(ctypes.get_last_error())

    # 无持有句柄时返回0（包括未找到原Job或本对象已关闭）；实际查询错误上抛，不把查询失败当空集。
    def active(self):
        if not self.handle:
            return 0
        info = Accounting()
        if not self.api.QueryInformationJobObject(self.handle, 1, ctypes.byref(info), ctypes.sizeof(info), None):
            raise ctypes.WinError(ctypes.get_last_error())
        return info.ActiveProcesses

    # 只终止当前持有句柄的Job域，发出终止请求后仍须上层观察真实退出。
    def terminate(self):
        if self.handle and not self.api.TerminateJobObject(self.handle, 3):
            raise ctypes.WinError(ctypes.get_last_error())

    # 关闭自有句柄；新建Job的kill-on-close行为不替代原PID／Job最终核对。
    def close(self):
        if self.handle:
            if not self.api.CloseHandle(self.handle):
                raise ctypes.WinError(ctypes.get_last_error())
            self.handle = None
