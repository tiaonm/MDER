"""Single D71 batch. Native Windows Job ownership, suspended attach, fail-stop."""

from pathlib import Path
from datetime import datetime, timezone
import ctypes as C
from ctypes import wintypes as W
import hashlib
import json
import msvcrt
import os
import subprocess
import sys
import time
import traceback

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS.parents[1]))
from verification.d69_acceptance_v2.process_policy import load_runtime_context
RUN, PLAN, ROOT = load_runtime_context(sys.argv[1], workspace=TOOLS.parents[1])
K = C.WinDLL("kernel32", use_last_error=True)


class IO(C.Structure):
    _fields_ = [(x, C.c_ulonglong) for x in ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount", "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class BASIC_LIMIT(C.Structure):
    _fields_ = [("PerProcessUserTimeLimit", C.c_longlong), ("PerJobUserTimeLimit", C.c_longlong),
                ("LimitFlags", W.DWORD), ("MinimumWorkingSetSize", C.c_size_t),
                ("MaximumWorkingSetSize", C.c_size_t), ("ActiveProcessLimit", W.DWORD),
                ("Affinity", C.c_size_t), ("PriorityClass", W.DWORD), ("SchedulingClass", W.DWORD)]


class EXT_LIMIT(C.Structure):
    _fields_ = [("BasicLimitInformation", BASIC_LIMIT), ("IoInfo", IO),
                ("ProcessMemoryLimit", C.c_size_t), ("JobMemoryLimit", C.c_size_t),
                ("PeakProcessMemoryUsed", C.c_size_t), ("PeakJobMemoryUsed", C.c_size_t)]


class ACCOUNT(C.Structure):
    _fields_ = [("TotalUserTime", C.c_longlong), ("TotalKernelTime", C.c_longlong),
                ("ThisPeriodTotalUserTime", C.c_longlong), ("ThisPeriodTotalKernelTime", C.c_longlong),
                ("TotalPageFaultCount", W.DWORD), ("TotalProcesses", W.DWORD),
                ("ActiveProcesses", W.DWORD), ("TotalTerminatedProcesses", W.DWORD)]


class STARTUP(C.Structure):
    _fields_ = [("cb", W.DWORD), ("lpReserved", W.LPWSTR), ("lpDesktop", W.LPWSTR), ("lpTitle", W.LPWSTR),
                ("dwX", W.DWORD), ("dwY", W.DWORD), ("dwXSize", W.DWORD), ("dwYSize", W.DWORD),
                ("dwXCountChars", W.DWORD), ("dwYCountChars", W.DWORD), ("dwFillAttribute", W.DWORD),
                ("dwFlags", W.DWORD), ("wShowWindow", W.WORD), ("cbReserved2", W.WORD),
                ("lpReserved2", C.POINTER(W.BYTE)), ("hStdInput", W.HANDLE),
                ("hStdOutput", W.HANDLE), ("hStdError", W.HANDLE)]


class PROCESS(C.Structure):
    _fields_ = [("hProcess", W.HANDLE), ("hThread", W.HANDLE), ("dwProcessId", W.DWORD), ("dwThreadId", W.DWORD)]


K.CreateJobObjectW.argtypes = [C.c_void_p, W.LPCWSTR]
K.CreateJobObjectW.restype = W.HANDLE
K.SetInformationJobObject.argtypes = [W.HANDLE, C.c_int, C.c_void_p, W.DWORD]
K.SetInformationJobObject.restype = W.BOOL
K.QueryInformationJobObject.argtypes = [W.HANDLE, C.c_int, C.c_void_p, W.DWORD, C.POINTER(W.DWORD)]
K.QueryInformationJobObject.restype = W.BOOL
K.AssignProcessToJobObject.argtypes = [W.HANDLE, W.HANDLE]
K.AssignProcessToJobObject.restype = W.BOOL
K.CreateProcessW.argtypes = [W.LPCWSTR, W.LPWSTR, C.c_void_p, C.c_void_p, W.BOOL, W.DWORD, C.c_void_p, W.LPCWSTR, C.POINTER(STARTUP), C.POINTER(PROCESS)]
K.CreateProcessW.restype = W.BOOL
K.ResumeThread.argtypes = [W.HANDLE]
K.ResumeThread.restype = W.DWORD
K.WaitForSingleObject.argtypes = [W.HANDLE, W.DWORD]
K.WaitForSingleObject.restype = W.DWORD
K.GetExitCodeProcess.argtypes = [W.HANDLE, C.POINTER(W.DWORD)]
K.GetExitCodeProcess.restype = W.BOOL
K.TerminateJobObject.argtypes = [W.HANDLE, W.UINT]
K.TerminateJobObject.restype = W.BOOL
K.TerminateProcess.argtypes = [W.HANDLE, W.UINT]
K.TerminateProcess.restype = W.BOOL
K.CloseHandle.argtypes = [W.HANDLE]
K.CloseHandle.restype = W.BOOL


def utc():
    return datetime.now(timezone.utc).isoformat()


def put(path, value):
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, ensure_ascii=False, sort_keys=True, indent=2)
        stream.write("\n")


def check(ok, action):
    if not ok:
        raise OSError(C.get_last_error(), action + ": " + C.FormatError(C.get_last_error()))


def info(job):
    a, m = ACCOUNT(), EXT_LIMIT()
    check(K.QueryInformationJobObject(job, 1, C.byref(a), C.sizeof(a), None), "Query job account")
    check(K.QueryInformationJobObject(job, 9, C.byref(m), C.sizeof(m), None), "Query job limits")
    return {"total_processes": a.TotalProcesses, "active_processes": a.ActiveProcesses,
            "terminated_processes": a.TotalTerminatedProcesses, "peak_job_memory_bytes": m.PeakJobMemoryUsed,
            "peak_process_memory_bytes": m.PeakProcessMemoryUsed,
            "cpu_user_100ns": a.TotalUserTime, "cpu_kernel_100ns": a.TotalKernelTime}


def identity(row):
    path = ROOT / row["path"]
    data = path.read_bytes()
    return len(data) == row["bytes"] and hashlib.sha256(data).hexdigest() == row["sha256"]


def run_stage(spec, batch_start, native_remaining):
    name = spec["id"]
    log = RUN / "processes" / name
    log.mkdir(parents=True, exist_ok=False)
    command = [str(ROOT / "env/d2/Scripts/python.exe"), "-I", "-X", "utf8", "-B", str(TOOLS / "stage_runner.py"), str(RUN), name]
    receipt = {"stage": name, "command": command, "started_at": utc(), "resumed": False,
               "job_attached_before_resume": False, "exit_code": None, "status": "failed", "stop_reason": None}
    put(log / "launch.json", receipt)
    job = None
    pi = PROCESS()
    started = time.monotonic()
    native_limit = min(spec["native_total_stop_threshold"], native_remaining)
    receipt["native_total_stop_threshold"] = native_limit
    last_counts = None
    try:
        if native_limit < 1:
            raise RuntimeError("D71 native cumulative threshold exhausted")
        job = K.CreateJobObjectW(None, None)
        check(job, "Create owned anonymous Job")
        limits = EXT_LIMIT()
        limits.BasicLimitInformation.LimitFlags = 0x00002000 | 0x00000200 | 0x00000008
        limits.BasicLimitInformation.ActiveProcessLimit = PLAN["budget"]["stage_tree_active_process_limit"]
        limits.JobMemoryLimit = PLAN["budget"]["stage_tree_memory_bytes"]
        check(K.SetInformationJobObject(job, 9, C.byref(limits), C.sizeof(limits)), "Set owned Job limits")
        receipt["configured_memory_bytes"] = limits.JobMemoryLimit
        receipt["configured_active_process_limit"] = limits.BasicLimitInformation.ActiveProcessLimit
        with (log / "stdout.bin").open("xb") as out, (log / "stderr.bin").open("xb") as err, open(os.devnull, "rb") as inp:
            streams = [inp, out, err]
            for stream in streams:
                os.set_handle_inheritable(msvcrt.get_osfhandle(stream.fileno()), True)
            si = STARTUP()
            si.cb = C.sizeof(si)
            si.dwFlags = 0x100
            si.hStdInput = msvcrt.get_osfhandle(inp.fileno())
            si.hStdOutput = msvcrt.get_osfhandle(out.fileno())
            si.hStdError = msvcrt.get_osfhandle(err.fileno())
            cmd = C.create_unicode_buffer(subprocess.list2cmdline(command))
            check(K.CreateProcessW(command[0], cmd, None, None, True, 0x00000004 | 0x08000000,
                                   None, str(ROOT), C.byref(si), C.byref(pi)), "Create suspended stage")
            receipt["pid"] = pi.dwProcessId
            receipt["thread_id"] = pi.dwThreadId
            check(K.AssignProcessToJobObject(job, pi.hProcess), "Attach suspended stage to owned Job")
            receipt["job_attached_before_resume"] = True
            if K.ResumeThread(pi.hThread) == 0xFFFFFFFF:
                check(False, "Resume stage")
            receipt["resumed"] = True
            K.CloseHandle(pi.hThread)
            pi.hThread = None
            deadline = min(started + spec["timeout_seconds"], batch_start + PLAN["budget"]["overall_wall_seconds"])
            while K.WaitForSingleObject(pi.hProcess, 0) == 258:
                stdout_stderr = sum(p.stat().st_size for p in RUN.rglob("*.bin"))
                current = info(job)
                counts = (current["total_processes"], current["active_processes"])
                if counts != last_counts:
                    with (log / "process-count-events.jsonl").open("a", encoding="utf-8", newline="\n") as events:
                        events.write(json.dumps({"at": utc(), "observed": current}) + "\n")
                    last_counts = counts
                if current["total_processes"] > native_limit:
                    receipt["stop_reason"] = "native_total_threshold_exceeded"
                    check(K.TerminateJobObject(job, 128), "Stop native-total overflow owned Job")
                    break
                if time.monotonic() >= deadline:
                    receipt["stop_reason"] = "wall_deadline"
                    check(K.TerminateJobObject(job, 124), "Terminate timed-out owned Job")
                    break
                if stdout_stderr > PLAN["budget"]["stdout_stderr_total_stop_threshold_bytes"]:
                    receipt["stop_reason"] = "log_threshold_exceeded"
                    check(K.TerminateJobObject(job, 125), "Terminate log-overflow owned Job")
                    break
                time.sleep(PLAN["budget"]["log_poll_seconds"])
            check(K.WaitForSingleObject(pi.hProcess, 5000) == 0, "Observe owned root exit")
            code = W.DWORD()
            check(K.GetExitCodeProcess(pi.hProcess, C.byref(code)), "Read owned root exit code")
            receipt["exit_code"] = code.value
            receipt["root_exit_observed"] = True
            observation = info(job)
            if observation["total_processes"] > native_limit:
                receipt["stop_reason"] = receipt["stop_reason"] or "native_total_threshold_exceeded"
            if observation["active_processes"]:
                receipt["stop_reason"] = receipt["stop_reason"] or "owned_descendant_survived_root"
                check(K.TerminateJobObject(job, 126), "Stop surviving owned descendants")
                cleanup_deadline = time.monotonic() + PLAN["budget"]["owned_process_cleanup_seconds"]
                while observation["active_processes"] and time.monotonic() < cleanup_deadline:
                    time.sleep(0.1)
                    observation = info(job)
            receipt["job_observation"] = observation
            receipt["owned_tree_empty_observed"] = observation["active_processes"] == 0
            for stream in streams:
                os.set_handle_inheritable(msvcrt.get_osfhandle(stream.fileno()), False)
        path = RUN / name / "result.json"
        result = json.loads(path.read_bytes()) if path.exists() else None
        receipt["stage_result"] = result
        receipt["status"] = "passed" if (code.value == 0 and receipt["stop_reason"] is None
                and receipt["owned_tree_empty_observed"] and result is not None and result["status"] == "passed") else "failed"
    except BaseException as error:
        receipt["stop_reason"] = receipt["stop_reason"] or "supervision_or_setup_failure"
        receipt["original_exception"] = {"type": type(error).__name__, "traceback": traceback.format_exc()}
        if job:
            K.TerminateJobObject(job, 127)
        if pi.hProcess:
            K.TerminateProcess(pi.hProcess, 127)
            receipt["exception_root_exit_observed"] = K.WaitForSingleObject(pi.hProcess, 5000) == 0
            code = W.DWORD()
            if K.GetExitCodeProcess(pi.hProcess, C.byref(code)):
                receipt["exit_code"] = code.value
        if job:
            try:
                receipt["job_observation_after_exception"] = info(job)
                receipt["owned_tree_empty_observed"] = receipt["job_observation_after_exception"]["active_processes"] == 0
            except OSError as cleanup_error:
                receipt["cleanup_unknown"] = str(cleanup_error)
    finally:
        if pi.hThread:
            K.CloseHandle(pi.hThread)
        if pi.hProcess:
            K.CloseHandle(pi.hProcess)
        if job:
            receipt["job_handle_closed"] = bool(K.CloseHandle(job))
        receipt["seconds"] = time.monotonic() - started
        receipt["ended_at"] = utc()
        put(log / "process-receipt.json", receipt)
    return receipt


def main():
    begin = time.monotonic()
    put(RUN / "supervisor-start.json", {"pid": os.getpid(), "started_at": utc(), "retries": 0})
    result = {"schema": "d71-supervised-results/1", "status": "failed", "stages": [], "retries": 0}
    try:
        inputs = json.loads((RUN / "d69-input-identities.json").read_bytes())["members"]
        refs = inputs + json.loads((RUN / "runner-identities.json").read_bytes())["members"]
        refs += [PLAN["python_executable"], PLAN["case_plan"], PLAN["contract_plan"]]
        changed = [row["path"] for row in refs if not identity(row)]
        if changed:
            raise AssertionError("frozen input/tool identity changed: " + repr(changed))
        for spec in PLAN["stages"]:
            print("START " + spec["id"], flush=True)
            used_native = sum(r.get("job_observation", r.get("job_observation_after_exception", {})).get("total_processes", 0) for r in result["stages"])
            receipt = run_stage(spec, begin, PLAN["budget"]["native_total_stop_threshold"] - used_native)
            result["stages"].append(receipt)
            print(spec["id"] + " " + receipt["status"] + " exit=" + str(receipt["exit_code"]), flush=True)
            if receipt["status"] != "passed":
                result["stop_stage"] = spec["id"]
                break
        result["status"] = "passed" if len(result["stages"]) == 4 and all(x["status"] == "passed" for x in result["stages"]) else "failed"
    except BaseException as error:
        result["original_exception"] = {"type": type(error).__name__, "traceback": traceback.format_exc()}
    finally:
        observed = {r["stage"] for r in result["stages"]}
        result["not_run_stages"] = [r["id"] for r in PLAN["stages"] if r["id"] not in observed]
        result["seconds"] = time.monotonic() - begin
        result["ended_at"] = utc()
        put(RUN / "supervisor-result.json", result)
    return 0 if result["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
