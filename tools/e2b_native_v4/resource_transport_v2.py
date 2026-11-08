"""Owned Windows stages and serial pinned containers. Import is inert."""

from dataclasses import dataclass, asdict
from pathlib import Path
import json
import os
import subprocess
import time

from verification.e2b_acceptance_v2.policy import Denied, DockerPolicy, inside


@dataclass(frozen=True)
class ExitObservation:
    exit_code: int | None
    root_exited: bool
    tree_empty: bool
    handles_closed: bool
    stop_reason: str | None = None


def staging_eligible(event_complete, evidence_verified, observation):
    return bool(event_complete and evidence_verified and observation.root_exited
                and observation.tree_empty and observation.handles_closed
                and observation.exit_code == 0 and observation.stop_reason is None)


def resource_gate(observe, save, thresholds):
    actual = observe()
    save(dict(actual))                 # Evidence precedes a possibly failing gate.
    for name, minimum in thresholds.items():
        value = actual.get(name)
        if type(value) is not int or value < minimum:
            raise Denied("resource unavailable/insufficient: " + name)
    return actual


def directory_size(root):
    paths = [p for p in Path(root).rglob("*") if p.is_file()]
    return sum(p.stat().st_size for p in paths), len(paths)


def windows_host_resources(path):
    import ctypes as C
    import shutil
    class MEMORY(C.Structure):
        _fields_ = [("length", C.c_ulong), ("load", C.c_ulong)] + [
            (x, C.c_ulonglong) for x in ("total", "available", "page_total", "page_available",
                                       "virtual_total", "virtual_available", "extended")]
    kernel = C.WinDLL("kernel32", use_last_error=True)
    kernel.GlobalMemoryStatusEx.argtypes = [C.POINTER(MEMORY)]
    kernel.GlobalMemoryStatusEx.restype = C.c_int
    item = MEMORY(); item.length = C.sizeof(item)
    if not kernel.GlobalMemoryStatusEx(C.byref(item)):
        raise OSError(C.get_last_error(), "GlobalMemoryStatusEx failed")
    return {"windows_available_bytes": item.available, "volume_free_bytes": shutil.disk_usage(path).free}


def _windows_api():
    # Explicit future execution only; neither DLL loading nor native calls at import.
    import ctypes as C
    from ctypes import wintypes as W
    K = C.WinDLL("kernel32", use_last_error=True)

    class IO(C.Structure):
        _fields_ = [(x, C.c_ulonglong) for x in ("r", "w", "o", "rb", "wb", "ob")]

    class BASIC(C.Structure):
        _fields_ = [("user", C.c_longlong), ("jobuser", C.c_longlong), ("flags", W.DWORD),
                    ("minset", C.c_size_t), ("maxset", C.c_size_t), ("active", W.DWORD),
                    ("affinity", C.c_size_t), ("priority", W.DWORD), ("scheduling", W.DWORD)]

    class LIMITS(C.Structure):
        _fields_ = [("basic", BASIC), ("io", IO), ("process_memory", C.c_size_t),
                    ("job_memory", C.c_size_t), ("peak_process", C.c_size_t), ("peak_job", C.c_size_t)]

    class ACCOUNT(C.Structure):
        _fields_ = [("ut", C.c_longlong), ("kt", C.c_longlong), ("put", C.c_longlong),
                    ("pkt", C.c_longlong), ("faults", W.DWORD), ("total", W.DWORD),
                    ("active", W.DWORD), ("terminated", W.DWORD)]

    class STARTUP(C.Structure):
        _fields_ = [("cb", W.DWORD), ("reserved", W.LPWSTR), ("desktop", W.LPWSTR), ("title", W.LPWSTR),
                    ("x", W.DWORD), ("y", W.DWORD), ("xs", W.DWORD), ("ys", W.DWORD),
                    ("xc", W.DWORD), ("yc", W.DWORD), ("fill", W.DWORD), ("flags", W.DWORD),
                    ("show", W.WORD), ("cb2", W.WORD), ("res2", C.POINTER(W.BYTE)),
                    ("stdin", W.HANDLE), ("stdout", W.HANDLE), ("stderr", W.HANDLE)]

    class PROCESS(C.Structure):
        _fields_ = [("process", W.HANDLE), ("thread", W.HANDLE), ("pid", W.DWORD), ("tid", W.DWORD)]

    types = {
        "CreateJobObjectW": ([C.c_void_p, W.LPCWSTR], W.HANDLE),
        "SetInformationJobObject": ([W.HANDLE, C.c_int, C.c_void_p, W.DWORD], W.BOOL),
        "QueryInformationJobObject": ([W.HANDLE, C.c_int, C.c_void_p, W.DWORD, C.POINTER(W.DWORD)], W.BOOL),
        "AssignProcessToJobObject": ([W.HANDLE, W.HANDLE], W.BOOL),
        "CreateProcessW": ([W.LPCWSTR, W.LPWSTR, C.c_void_p, C.c_void_p, W.BOOL, W.DWORD,
                            C.c_void_p, W.LPCWSTR, C.POINTER(STARTUP), C.POINTER(PROCESS)], W.BOOL),
        "ResumeThread": ([W.HANDLE], W.DWORD), "WaitForSingleObject": ([W.HANDLE, W.DWORD], W.DWORD),
        "GetExitCodeProcess": ([W.HANDLE, C.POINTER(W.DWORD)], W.BOOL),
        "TerminateProcess": ([W.HANDLE, W.UINT], W.BOOL),
        "TerminateJobObject": ([W.HANDLE, W.UINT], W.BOOL), "CloseHandle": ([W.HANDLE], W.BOOL)}
    for name, (args, result) in types.items():
        getattr(K, name).argtypes, getattr(K, name).restype = args, result
    return C, W, K, LIMITS, ACCOUNT, STARTUP, PROCESS


class WindowsJob:
    def __init__(self, run, save, *, clock=time.monotonic):
        self.run, self.save, self.clock = Path(run).resolve(), save, clock

    def execute(self, key, argv, *, timeout, memory=536870912, active=4,
                native_total=4, env=None, on_tick=None, log_root=None):
        if os.name != "nt":
            raise Denied("Windows stage environment required; no substitute")
        import msvcrt
        C, W, K, LIMITS, ACCOUNT, STARTUP, PROCESS = _windows_api()
        log = inside(self.run / "processes" / key, self.run)
        log.mkdir(parents=True, exist_ok=False)
        root_log = Path(log_root or self.run)
        def check(value, action):
            if not value:
                raise OSError(C.get_last_error(), action + ": " + C.FormatError(C.get_last_error()))
        def info(job):
            a, limits = ACCOUNT(), LIMITS()
            check(K.QueryInformationJobObject(job, 1, C.byref(a), C.sizeof(a), None), "read account")
            check(K.QueryInformationJobObject(job, 9, C.byref(limits), C.sizeof(limits), None), "read limits")
            return {"total_processes": a.total, "active_processes": a.active,
                    "peak_job_memory_bytes": limits.peak_job, "terminated_processes": a.terminated}
        receipt = {"argv": list(argv), "pid": None, "exit_code": None, "root_exited": False,
                   "tree_empty": False, "handles_closed": False, "stop_reason": None,
                   "memory_hard_limit": memory, "active_hard_limit": active,
                   "native_sampled_stop_threshold": native_total}
        self.save(log / "launch.json", receipt)
        job, pi, begin = None, PROCESS(), self.clock()
        attached = False
        try:
            job = K.CreateJobObjectW(None, None)
            check(job, "create owned Job")
            limits = LIMITS()
            limits.basic.flags = 0x2000   # KILL_ON_JOB_CLOSE always, even for a transport-only Job.
            if memory is not None:
                limits.basic.flags |= 0x200
                limits.job_memory = memory
            if active is not None:
                limits.basic.flags |= 8
                limits.basic.active = active
            check(K.SetInformationJobObject(job, 9, C.byref(limits), C.sizeof(limits)), "set Job limits")
            with (log / "stdout.bin").open("xb") as out, (log / "stderr.bin").open("xb") as err, open(os.devnull, "rb") as inp:
                streams = (inp, out, err)
                try:
                    for f in streams:
                        os.set_handle_inheritable(msvcrt.get_osfhandle(f.fileno()), True)
                    si = STARTUP(); si.cb = C.sizeof(si); si.flags = 0x100
                    si.stdin, si.stdout, si.stderr = [msvcrt.get_osfhandle(f.fileno()) for f in streams]
                    command = C.create_unicode_buffer(subprocess.list2cmdline(list(argv)))
                    block = None
                    if env is not None:
                        if any(type(k) is not str or type(v) is not str or "\x00" in k + v or "=" in k for k, v in env.items()):
                            raise Denied("invalid child environment")
                        block = C.create_unicode_buffer("\x00".join(k + "=" + v for k, v in sorted(env.items())) + "\x00\x00")
                    check(K.CreateProcessW(argv[0], command, None, None, True, 0x08000404,
                          block, str(self.run), C.byref(si), C.byref(pi)), "create suspended owned process")
                    receipt["pid"] = pi.pid
                    check(K.AssignProcessToJobObject(job, pi.process), "attach before resume")
                    attached = True
                finally:
                    for f in streams:
                        os.set_handle_inheritable(msvcrt.get_osfhandle(f.fileno()), False)
                check(K.ResumeThread(pi.thread) != 0xFFFFFFFF, "resume stage")
                receipt["attached_before_resume"] = True
                last = None
                while K.WaitForSingleObject(pi.process, 0) == 258:
                    observed = info(job)
                    counts = (observed["total_processes"], observed["active_processes"])
                    if counts != last:
                        with (log / "counts.jsonl").open("a", encoding="utf-8") as f:
                            f.write(json.dumps({"elapsed": self.clock() - begin, **observed}) + "\n")
                        last = counts
                    if native_total is not None and observed["total_processes"] > native_total:
                        receipt["stop_reason"] = "native_total_threshold"
                    if self.clock() - begin >= timeout:
                        receipt["stop_reason"] = "deadline"
                    bins = sum(p.stat().st_size for p in root_log.rglob("*.bin")
                               if p.name in ("stdout.bin", "stderr.bin", "worker-stdout.bin", "worker-stderr.bin"))
                    if bins > 16777216:
                        receipt["stop_reason"] = "stdout_stderr_threshold"
                    if on_tick is not None:
                        on_tick()
                    if receipt["stop_reason"]:
                        check(K.TerminateJobObject(job, 124), "terminate owned Job")
                        break
                    time.sleep(0.1)
                cleanup_end = self.clock() + 5
                check(K.WaitForSingleObject(pi.process, 5000) == 0, "observe root exit")
                code = W.DWORD(); check(K.GetExitCodeProcess(pi.process, C.byref(code)), "read root exit")
                receipt.update(exit_code=code.value, root_exited=True)
                final_logs = sum(p.stat().st_size for p in root_log.rglob("*.bin")
                                 if p.name in ("stdout.bin", "stderr.bin", "worker-stdout.bin", "worker-stderr.bin"))
                receipt["stdout_stderr_bytes_observed"] = final_logs
                if final_logs > 16777216:
                    receipt["stop_reason"] = receipt["stop_reason"] or "final_stdout_stderr_threshold"
                observed = info(job)
                if native_total is not None and observed["total_processes"] > native_total:
                    receipt["stop_reason"] = receipt["stop_reason"] or "native_total_threshold"
                if observed["active_processes"]:
                    receipt["stop_reason"] = receipt["stop_reason"] or "owned_descendant_survived"
                    check(K.TerminateJobObject(job, 125), "stop descendants")
                    while observed["active_processes"] and self.clock() < cleanup_end:
                        time.sleep(.1); observed = info(job)
                receipt.update(tree_empty=observed["active_processes"] == 0, job=observed)
        except BaseException as error:
            import traceback
            receipt["stop_reason"] = receipt["stop_reason"] or "supervision_failure"
            receipt["original_error"] = {"type": type(error).__name__, "traceback": traceback.format_exc()}
            # Assignment can fail after creation. That exact suspended process
            # is ours but is not yet in the Job; never leave it behind or resume it.
            if pi.process and not attached:
                receipt["unassigned_root_terminate_sent"] = bool(K.TerminateProcess(pi.process, 126))
            if job:
                K.TerminateJobObject(job, 126)
                if pi.process:
                    receipt["root_exited"] = K.WaitForSingleObject(pi.process, 5000) == 0
                try:
                    receipt["job"] = info(job)
                    receipt["tree_empty"] = receipt["job"]["active_processes"] == 0
                except OSError:
                    receipt["tree_empty"] = False
        finally:
            closed = []
            for handle in (pi.thread, pi.process, job):
                if handle:
                    closed.append(bool(K.CloseHandle(handle)))
            receipt["handles_closed"] = bool(closed) and all(closed)
            receipt["seconds"] = self.clock() - begin
            self.save(log / "receipt.json", receipt)
        return receipt


class DockerSession:
    def __init__(self, run, spec, ledger, save):
        self.run, self.spec, self.ledger, self.save = Path(run).resolve(), spec, ledger, save
        self.policy = DockerPolicy(spec["docker_executable"], spec["owner"])
        self.transport = WindowsJob(self.run, save)
        self.case_deadline = None
        self.cleanup_deadline = None

    def call(self, key, argv, *, seconds=15, cleanup=False, tick=None):
        self.ledger.reserve(key, "docker", argv, cleanup=cleanup)
        if not cleanup:
            seconds = min(seconds, self.ledger.wall - (self.ledger.clock() - self.ledger.started))
            if self.case_deadline is not None:
                seconds = min(seconds, self.case_deadline - time.monotonic())
            if seconds <= 0:
                raise Denied("native case/batch deadline exhausted; reservation remains consumed")
        else:
            seconds = min(seconds, 5)
            if self.cleanup_deadline is not None:
                seconds = min(seconds, self.cleanup_deadline - time.monotonic())
            if seconds <= 0:
                raise Denied("bounded cleanup observation expired; retain responsibility")
        receipt = self.transport.execute(key, argv, timeout=seconds, memory=None, active=None,
                                         native_total=None, on_tick=tick)
        raw = (self.run / "processes" / key / "stdout.bin").read_bytes()
        if receipt["exit_code"] != 0 or receipt["stop_reason"] or not receipt["tree_empty"]:
            raise Denied("Docker command failed; retain original: " + key)
        return raw

    def preflight(self):
        claim_path = self.run / "native-preflight.json"
        from verification.e2b_acceptance_v2.policy import claim
        claim(self.run, "native-preflight-claim", {"owner": self.policy.owner})
        resource_gate(lambda: windows_host_resources(self.run),
            lambda x: self.save(self.run / "native-host-resources.json", x),
            {"windows_available_bytes": 4294967296, "volume_free_bytes": 4294967296})
        observed = {}
        for name in ("version", "info", "context", "image"):
            raw = self.call("preflight-" + name, self.policy.preflight(name, image=self.spec["image"]))
            observed[name] = json.loads(raw)
        image = observed["image"][0]
        if image["Id"] != self.spec["image"] or image["Architecture"] != "amd64" or image["Os"] != "linux":
            raise Denied("actual image/platform mismatch")
        endpoint = observed["context"][0]["Endpoints"]["docker"]["Host"]
        if endpoint != "npipe:////./pipe/dockerDesktopLinuxEngine":
            raise Denied("unexpected engine endpoint")
        if observed["info"].get("OSType") != "linux":
            raise Denied("Linux engine required; no automatic engine switch/start")
        self.save(claim_path, observed)
        return observed

    def inspect_owner(self, case, value):
        data = value[0]
        config, host = data["Config"], data["HostConfig"]
        labels = config["Labels"]
        if labels.get("e2b.owner") != self.policy.owner or labels.get("e2b.case") != case:
            raise Denied("container owner mismatch")
        if (data["Image"] != self.spec["image"] or config["User"] != "10001:10001"
                or host["NetworkMode"] != "none" or host["Memory"] != 1073741824
                or host["PidsLimit"] != 64 or host["NanoCpus"] != 2000000000
                or host["ReadonlyRootfs"] is not True):
            raise Denied("actual container hard limits differ")
        return data

    def run_case(self, case, inputs, bootstrap_sha, *, seconds, cancel_bytes=None, fault=None):
        from verification.e2b_acceptance_v2.policy import claim
        claim(self.run, "case-" + case, {"case": case, "owner": self.policy.owner})
        output = inside(self.run / "native" / case / "output", self.run)
        output.mkdir(parents=True, exist_ok=False)
        collected = inside(self.run / "native" / case / "collected", self.run)
        collected.mkdir(exist_ok=False)
        result = {"case": case, "status": "failed", "owner": self.policy.owner,
                  "exit_observed": False, "removed": False, "staging_eligible": False,
                  "commit_authorized": False, "cancel_sent": False, "forced_stop": False}
        created = False
        begin = time.monotonic()
        self.case_deadline = begin + seconds
        try:
            argv = self.policy.create(case, image=self.spec["image"], inputs=inputs,
                                      output=output, bootstrap_sha=bootstrap_sha)
            cid = self.call(case + "-create", argv).decode("ascii").strip()
            if len(cid) != 64 or any(x not in "0123456789abcdef" for x in cid):
                raise Denied("invalid container identity")
            created = True; result["container_id"] = cid
            self.policy.bind(case, cid)
            initial = self.inspect_owner(case, json.loads(self.call(case + "-inspect-created", self.policy.action("inspect", case))))
            if initial["Id"] != cid:
                raise Denied("created container identity differs")
            result["owner_verified_before_start"] = True
            self.call(case + "-start", self.policy.action("start", case))
            # Physical cgroup data comes from the fixed M bootstrap BEFORE E
            # import, not a guessed docker-info free-memory number.
            startup_end = min(self.case_deadline, time.monotonic() + 10)
            resource_path = output / "kernel-resources.json"
            while not resource_path.exists() and time.monotonic() < startup_end:
                time.sleep(.02)
            if not resource_path.exists():
                raise Denied("M bootstrap kernel observation unavailable")
            observed_resource, startup_raw = read_complete_startup(resource_path, startup_end)
            with (output.parent / "resource-startup-original.bin").open("xb") as captured:
                captured.write(startup_raw)
            result["kernel_resources"] = observed_resource
            # Persist the observation before applying its threshold.
            self.save(output.parent / "resource-observation.json", observed_resource)
            if type(observed_resource.get("linux_mem_available_bytes")) is not int or observed_resource["linux_mem_available_bytes"] < 2147483648:
                raise Denied("actual Linux MemAvailable insufficient/unknown")
            cpu = str(observed_resource.get("cpu.max", "")).split()
            if (observed_resource.get("memory.max") != "1073741824" or observed_resource.get("pids.max") != "64"
                    or len(cpu) != 2 or not all(x.isdigit() for x in cpu)
                    or int(cpu[1]) == 0 or int(cpu[0]) != 2 * int(cpu[1])):
                raise Denied("actual cgroup v2 hard limits unavailable/different; do not infer from Docker config alone")
            with (output / "release.signal").open("xb") as f:
                f.write(b"M released after real startup observation\n")
            sent = None
            stopped = False
            def tick():
                nonlocal sent, stopped
                size, members = directory_size(self.run / "native")
                if size > 536870912 or members > 4096:
                    raise Denied("actual collected evidence threshold")
                stderr = sum(p.stat().st_size for p in (self.run / "native").rglob("worker-stderr.bin"))
                controls = sum(p.stat().st_size for p in output.glob("control.jsonl"))
                if stderr > 1048576 or controls > 8388608:
                    raise Denied("actual stderr/control stream threshold")
                ready = (output / "first-processing-poll.json").exists() if case == "BM010" else True
                if fault is not None and sent is None and ready and time.monotonic() - begin >= .3:
                    if cancel_bytes is not None:
                        with (output / "cancel.request").open("xb") as f:
                            f.write(cancel_bytes)
                    sent = time.monotonic(); result["cancel_sent"] = cancel_bytes is not None
                if sent is not None and not stopped and time.monotonic() - sent >= 2:
                    self.call(case + "-stop", self.policy.action("stop", case), seconds=3, cleanup=True)
                    stopped = True; result["forced_stop"] = True
            raw = self.call(case + "-wait", self.policy.action("wait", case), seconds=seconds, tick=tick)
            size, members = directory_size(self.run / "native")
            if (size > 536870912 or members > 4096
                    or sum(p.stat().st_size for p in (self.run / "native").rglob("worker-stderr.bin")) > 1048576
                    or sum(p.stat().st_size for p in output.glob("control.jsonl")) > 8388608):
                raise Denied("final actual output threshold exceeded")
            result["exit_code"] = int(raw.strip())
            data = self.inspect_owner(case, json.loads(self.call(case + "-inspect", self.policy.action("inspect", case))))
            result["inspection"] = data
            kernel_exit = output / "kernel-exit.json"
            result["kernel_exit"] = json.loads(kernel_exit.read_bytes()) if kernel_exit.exists() else None
            result["peak_metric_state"] = "M_closeout_observed" if kernel_exit.exists() else "unknown_after_forced_or_abrupt_exit"
            result["exit_observed"] = (data["State"]["Running"] is False and data["State"]["Pid"] == 0
                                       and data["State"]["ExitCode"] == result["exit_code"])
            if not result["exit_observed"]:
                raise Denied("original worker exit unknown")
            self.call(case + "-collect", self.policy.action("collect", case, destination=collected))
            self.call(case + "-remove", self.policy.action("remove", case), cleanup=True)
            result["removed"] = True
            result["status"] = "observed"   # Verdict needs actual method/output checks, never just exit0.
        except BaseException:
            import traceback
            result["original_error"] = traceback.format_exc()
            if created and not result["removed"]:
                self.cleanup_deadline = time.monotonic() + 10
                try:
                    if result.get("owner_verified_before_start") and result.get("cancel_sent"):
                        try:
                            self.call(case + "-hard-cleanup-kill", self.policy.action("kill", case), seconds=5, cleanup=True)
                        except Denied as signal_error:
                            result["kill_receipt_error"] = str(signal_error)
                            raise
                    data = self.inspect_owner(case, json.loads(self.call(case + "-cleanup-owner", self.policy.action("inspect", case), cleanup=True)))
                    if data["Id"] != result["container_id"]:
                        raise Denied("original container ID no longer matches")
                    if data["State"]["Running"]:
                        self.call(case + "-cleanup-kill", self.policy.action("kill", case), seconds=5, cleanup=True)
                        data = self.inspect_owner(case, json.loads(self.call(case + "-cleanup-exit", self.policy.action("inspect", case), cleanup=True)))
                    result["exit_observed"] = data["State"]["Running"] is False and data["State"]["Pid"] == 0
                    if result["exit_observed"]:
                        self.call(case + "-cleanup-remove", self.policy.action("remove", case), cleanup=True)
                        result["removed"] = True
                except BaseException as error:
                    result["cleanup_error"] = type(error).__name__ + ": " + str(error)
            # Do not rm an unobserved tree; retain its original identity/responsibility.
        finally:
            result["seconds"] = time.monotonic() - begin
            self.case_deadline = None
            self.cleanup_deadline = None
            self.save(self.run / "native" / case / "observation.json", result)
        return result

    def final_scope(self):
        raw = self.call("final-owned-scope", self.policy.scope_observation(), cleanup=True)
        rows = [json.loads(x) for x in raw.splitlines() if x.strip()]
        self.save(self.run / "native-scope-final.json", {"owner": self.policy.owner, "remaining": rows})
        return not rows


def read_complete_startup(path, deadline, *, clock=time.monotonic, sleep=time.sleep):
    """Bound a single M publication read; never retry a worker or accept partial JSON."""
    previous = None
    while clock() < deadline:
        try:
            with Path(path).open("rb") as stream:
                original = stream.read(65537)
            if len(original) > 65536:
                raise Denied("startup metadata exceeds original bound")
            value = json.loads(original)
            if type(value) is not dict:
                raise Denied("startup metadata must be an object")
            if previous == original:
                return value, original
            previous = original
        except (FileNotFoundError, json.JSONDecodeError, UnicodeDecodeError):
            previous = None
        sleep(.02)
    raise Denied("complete stable M startup publication unavailable before original deadline")
