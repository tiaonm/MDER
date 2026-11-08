"""Finite D8 lifecycle helpers derived from the preserved D7 lab, with no D7 business path."""
from __future__ import annotations
import base64
from datetime import datetime, timezone
import hashlib,json,os,re,shutil,socket,sqlite3,subprocess,time,uuid
from pathlib import Path,PurePosixPath
IMAGE="sha256:3c4d812a6efe003770aafbdba65f9c1960ba8234ab23a133934205a70bdcda77"
MAX_FILES=128
MAX_BYTES=8*1024*1024
COMMAND_DEADLINE=None


def utc_now():
    return datetime.now(timezone.utc).isoformat()

def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def write_new(path, value):
    path = Path(path)
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    for parent in path.parents:
        if parent.name == "original" and parent.parent.parent.name == "cases":
            files = [p for p in parent.parent.rglob("*") if p.is_file()]
            reserved = 0 if path.name == "cleanup.json" else 65536
            if len(files) + 1 > MAX_FILES or sum(p.stat().st_size for p in files) + len(raw.encode("utf-8")) > MAX_BYTES - reserved:
                raise RuntimeError("case_evidence_budget_exhausted")
            break
    with path.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(raw)
        handle.flush()
        os.fsync(handle.fileno())

def append(path, value):
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True) + "\n"
    if Path(path).exists() and Path(path).stat().st_size + len(raw.encode("utf-8")) > 2 * 1024 * 1024:
        raise RuntimeError("journal_two_mib_reserve_limit_reached")
    with Path(path).open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(raw)
        handle.flush()
        os.fsync(handle.fileno())

def command(arguments, journal=None, timeout=10, check=True):
    if COMMAND_DEADLINE is not None:
        timeout = min(timeout, COMMAND_DEADLINE - time.monotonic())
        if timeout <= 0:
            raise RuntimeError("shared_execution_or_cleanup_deadline_reached")
    started_at = utc_now()
    started = time.monotonic()
    if journal is not None:
        append(journal, {"event": "command_dispatched", "at": started_at, "argv": arguments})
    process = subprocess.run(arguments, capture_output=True, timeout=timeout, check=False)
    result = {"argv": arguments, "started_at": started_at, "finished_at": utc_now(),
              "elapsed_seconds": time.monotonic() - started, "returncode": process.returncode,
              "stdout": process.stdout.decode("utf-8", errors="strict"),
              "stderr": process.stderr.decode("utf-8", errors="strict")}
    if journal is not None:
        recorded = dict(result)
        if arguments[:2] == ["docker", "inspect"] and process.returncode == 0:
            rows = json.loads(result["stdout"])
            recorded.pop("stdout")
            recorded["inspect_state"] = [{"id": row["Id"], "state": row["State"]} for row in rows]
            recorded["stdout_sha256"] = hashlib.sha256(process.stdout).hexdigest()
            recorded["raw_full_inspect"] = "initial/final identity snapshots retained separately"
        append(journal, {"event": "command_returned", **recorded})
    if len(process.stdout) + len(process.stderr) > 2 * 1024 * 1024:
        raise RuntimeError("bounded_command_output_exceeded")
    if check and process.returncode != 0:
        raise RuntimeError("command_failed: " + arguments[0] + ": " + result["stderr"][:512])
    return result

def inspect_container(cid, journal=None):
    if not re.fullmatch(r"[0-9a-f]{64}", cid):
        raise ValueError("complete_container_id_required")
    result = command(["docker", "inspect", "--type=container", cid], journal)
    rows = json.loads(result["stdout"])
    if len(rows) != 1 or rows[0]["Id"] != cid:
        raise RuntimeError("container_inspect_identity_conflict")
    return rows[0]

def base_flags(name, labels):
    flags = ["--name", name, "--user", "65534:65534", "--cap-drop=ALL", "--security-opt", "no-new-privileges",
             "--read-only", "--init", "--cpus=1", "--memory=256m", "--memory-swap=256m", "--pids-limit=32",
             "--cgroupns=private", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m",
             "--env", "PYTHONDONTWRITEBYTECODE=1", "--env", "PYTHONUNBUFFERED=1"]
    for key, value in sorted(labels.items()):
        flags.extend(["--label", key + "=" + value])
    return flags

def create_container(arguments, journal):
    result = command(["docker", "create", *arguments], journal)
    cid = result["stdout"].strip()
    if not re.fullmatch(r"[0-9a-f]{64}", cid):
        raise RuntimeError("create_did_not_return_complete_container_id")
    return cid

def wait_stopped(cid, seconds, journal):
    deadline = time.monotonic() + seconds
    while True:
        inspected = inspect_container(cid, journal)
        if not inspected["State"]["Running"] and inspected["State"]["Pid"] == 0:
            return inspected
        if time.monotonic() >= deadline:
            raise RuntimeError("container_stop_not_confirmed")
        time.sleep(0.2)

def process_identity(pid):
    process = Path("/proc") / str(pid)
    stat = (process / "stat").read_text()
    starttime = int(stat.rsplit(") ", 1)[1].split()[19])
    cgroup_lines = (process / "cgroup").read_text().splitlines()
    cgroup = next(line.split(":", 2)[2] for line in cgroup_lines if line.startswith("0::"))
    path = (Path("/sys/fs/cgroup") / cgroup.lstrip("/")).resolve()
    if not path.is_relative_to(Path("/sys/fs/cgroup")):
        raise RuntimeError("unexpected_cgroup_path")
    return {"pid": pid, "starttime": starttime, "cgroup": str(path),
            "network_namespace": os.readlink(process / "ns/net")}

def stopped_process_facts(identity):
    pid = identity["pid"]
    path = Path("/proc") / str(pid)
    if not path.exists():
        original_process_gone = True
        current_starttime = None
    else:
        current_starttime = int((path / "stat").read_text().rsplit(") ", 1)[1].split()[19])
        original_process_gone = current_starttime != identity["starttime"]
    cgroup = Path(identity["cgroup"])
    populated = None
    if cgroup.exists():
        fields = dict(line.split() for line in (cgroup / "cgroup.events").read_text().splitlines())
        populated = int(fields["populated"])
    return {"original_process_gone": original_process_gone,
            "current_starttime": current_starttime, "cgroup_absent": not cgroup.exists(),
            "cgroup_populated": populated, "no_active_cgroup": not cgroup.exists() or populated == 0}

def assert_container(inspected, expected, labels, network):
    if inspected["Id"] != expected["cid"] or inspected["Image"] != IMAGE:
        raise RuntimeError("container_identity_conflict")
    actual_labels = inspected["Config"].get("Labels") or {}
    if any(actual_labels.get(key) != value for key, value in labels.items()):
        raise RuntimeError("container_label_conflict")
    host = inspected["HostConfig"]
    if not host["ReadonlyRootfs"] or inspected["Config"]["User"] != "65534:65534":
        raise RuntimeError("container_permission_profile_conflict")
    if set(host.get("CapDrop") or []) != {"ALL"} or host.get("CapAdd"):
        raise RuntimeError("container_capability_profile_conflict")
    if not host.get("Init") or host["Memory"] != 256 * 1024 * 1024 or host["PidsLimit"] != 32:
        raise RuntimeError("container_resource_profile_conflict")
    if host["NanoCpus"] != 1000000000 or host["MemorySwap"] != 256 * 1024 * 1024:
        raise RuntimeError("container_cpu_or_swap_profile_conflict")
    if host.get("Privileged") or host.get("PortBindings") or host.get("PidMode") not in ("", "private"):
        raise RuntimeError("unexpected_host_exposure")
    if "no-new-privileges" not in " ".join(host.get("SecurityOpt") or []):
        raise RuntimeError("no_new_privileges_not_effective")
    mounts = sorted((m["Source"], m["Destination"], m["RW"]) for m in inspected["Mounts"] if m["Type"] == "bind")
    if mounts != sorted(expected["mounts"]):
        raise RuntimeError("complete_mount_identity_conflict")
    if set(inspected["NetworkSettings"]["Networks"]) != {network}:
        raise RuntimeError("unexpected_container_network")
    env = dict(item.split("=", 1) for item in inspected["Config"]["Env"] if "=" in item)
    for key, value in expected.get("environment", {}).items():
        if env.get(key) != value:
            raise RuntimeError("operator_environment_not_effective")

def stop_owned(expected, labels, network, journal):
    cid = expected["cid"]
    inspected = inspect_container(cid, journal)
    assert_container(inspected, expected, labels, network)
    if inspected["State"]["Running"]:
        if inspected["State"]["Pid"] != expected["process"]["pid"]:
            raise RuntimeError("stop_pid_conflict")
        current = process_identity(expected["process"]["pid"])
        if current != expected["process"]:
            raise RuntimeError("stop_process_identity_conflict")
        append(journal, {"event": "term_attempt", "at": utc_now(), "cid": cid,
                         "process": current})
        command(["docker", "kill", "--signal=TERM", cid], journal)
        inspected = wait_stopped(cid, 15, journal)
    assert_container(inspected, expected, labels, network)
    facts = stopped_process_facts(expected["process"])
    endpoints = inspected["NetworkSettings"]["Networks"]
    endpoint_absent = all(not v.get("EndpointID") and not v.get("IPAddress") for v in endpoints.values())
    confirmed = (not inspected["State"]["Running"] and inspected["State"]["Pid"] == 0
                 and facts["original_process_gone"] and facts["no_active_cgroup"] and endpoint_absent)
    return {"cid": cid, "confirmed": confirmed, "stopped_inspect": inspected,
            "endpoint_absent": endpoint_absent, "process_facts": facts}
