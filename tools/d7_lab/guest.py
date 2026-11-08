"""Trusted, finite D7 host operations; invoked only over the pinned SSH channel.

This module never touches the old platform runtime. All writable paths and all
Docker resources are bound to a new /srv/quality-platform-d7-<session> owner.
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import signal
import socket
import sqlite3
import subprocess
import time
import traceback
import uuid

IMAGE = "sha256:3c4d812a6efe003770aafbdba65f9c1960ba8234ab23a133934205a70bdcda77"
MAX_FILES = 128
MAX_BYTES = 8 * 1024 * 1024
COMMAND_DEADLINE = None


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


def checked_root(payload, require_existing=True):
    session = payload["session"]
    if not re.fullmatch(r"[0-9a-f]{12}", session):
        raise ValueError("twelve_hex_session_required")
    expected = Path("/srv/quality-platform-d7-" + session)
    if payload["root"] != str(expected) or expected.is_symlink():
        raise ValueError("new_d7_owned_root_required")
    if require_existing:
        owner = json.loads((expected / "owner.json").read_text(encoding="utf-8"))
        if owner["session"] != session or owner["root"] != str(expected):
            raise RuntimeError("root_owner_conflict")
        if owner["source_baseline_sha256"] != payload["source_baseline_sha256"]:
            raise RuntimeError("source_baseline_conflict")
        if owner["profile_sha256"] != payload["profile_sha256"]:
            raise RuntimeError("profile_binding_conflict")
    return expected


def source_file_map(root):
    return {path.relative_to(root).as_posix(): digest(path)
            for path in sorted(root.rglob("*")) if path.is_file()}


def decode_new_files(directory, files, only_yaml=False):
    for name, record in files.items():
        path = PurePosixPath(name)
        if not name or path.is_absolute() or ".." in path.parts or "\\" in name or ":" in name:
            raise ValueError("invalid_relative_material_path")
        if only_yaml and name not in {"startup.yaml", "business_rules.yaml", "identity_data.yaml"}:
            raise ValueError("only_three_declarative_yaml_inputs_allowed")
        raw = base64.b64decode(record["base64"], validate=True)
        if len(raw) > 1024 * 1024 or hashlib.sha256(raw).hexdigest() != record["sha256"]:
            raise ValueError("material_digest_or_size_conflict")
        destination = directory.joinpath(*path.parts)
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open("xb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())


def preflight(payload):
    checked_root(payload, require_existing=False)
    result = command(["docker", "image", "inspect", IMAGE])
    image = json.loads(result["stdout"])[0]
    if image["Id"] != IMAGE:
        raise RuntimeError("fixed_image_missing_or_wrong")
    return {"schema": "d7-preflight/v1", "at": utc_now(), "image_id": image["Id"],
            "image_size": image["Size"], "repo_digests": image.get("RepoDigests", []),
            "docker_version": command(["docker", "version", "--format", "{{.Server.Version}}"])["stdout"].strip(),
            "disk_free_bytes": shutil.disk_usage("/srv").free,
            "root_absent": not Path(payload["root"]).exists()}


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


def prepare(payload):
    root = checked_root(payload, require_existing=False)
    root.mkdir(mode=0o755)
    write_new(root / "owner.json", {"schema": "d7-root-owner/v1", "root": str(root),
              "session": payload["session"], "source_baseline_sha256": payload["source_baseline_sha256"],
              "profile_sha256": payload["profile_sha256"], "approval_sha256": payload["approval_sha256"],
              "created_at": utc_now()})
    source = root / "source"
    source.mkdir(mode=0o755)
    decode_new_files(source, payload["files"])
    files = source_file_map(source)
    for name, key, expected_digest in (("tool-baseline.json", "baseline", payload["source_baseline_sha256"]),
                                       ("profile.json", "profile", payload["profile_sha256"])):
        raw = base64.b64decode(payload[key]["base64"], validate=True)
        if hashlib.sha256(raw).hexdigest() != expected_digest:
            raise RuntimeError("uploaded_frozen_material_digest_conflict")
        material = json.loads(raw)
        if key == "baseline" and material["files"] != files:
            raise RuntimeError("remote_full_file_set_does_not_match_baseline")
        with (root / name).open("xb") as handle:
            handle.write(raw)
    for path in source.rglob("*"):
        os.chmod(path, 0o755 if path.is_dir() else 0o444)
    write_new(root / "source-inventory.json", {"files": files})
    seed_dir = root / "seed"
    seed_dir.mkdir(mode=0o755)
    seed = seed_dir / "seed.db"
    connection = sqlite3.connect(seed)
    try:
        connection.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, marker TEXT NOT NULL)")
        connection.executemany("INSERT INTO items (id, marker) VALUES (?, ?)",
                               ((7, "synthetic-seven"), (8, "synthetic-eight")))
        connection.commit()
    finally:
        connection.close()
    os.chmod(seed, 0o444)
    journal = root / "preparation.jsonl"
    labels = {"d7.session": payload["session"], "d7.role": "inventory"}
    helper = create_container([*base_flags("d7-" + payload["session"] + "-inventory", labels),
                               "--network=none", IMAGE, "python", "-B", "-c",
                               "import json,platform,sqlite3;print(json.dumps({'python':platform.python_version(),'sqlite':sqlite3.sqlite_version}))"], journal)
    helper_inspect = inspect_container(helper, journal)
    if helper_inspect["Image"] != IMAGE or helper_inspect["Config"]["Labels"] != labels:
        raise RuntimeError("inventory_helper_identity_conflict")
    command(["docker", "start", helper], journal)
    stopped = wait_stopped(helper, 15, journal)
    output = command(["docker", "logs", helper], journal)["stdout"]
    if stopped["State"]["ExitCode"] != 0:
        raise RuntimeError("inventory_helper_failed")
    inventory = json.loads(output)
    write_new(root / "environment-inventory.json", {"image_id": IMAGE, **inventory,
              "seed_sha256": digest(seed), "helper_id": helper,
              "helper_stopped_confirmed": True, "helper_inspect": stopped})
    command(["docker", "rm", helper], journal)
    (root / "cases").mkdir(mode=0o755)
    return {"prepared": True, "root": str(root), "source_files": len(files),
            "environment": {"image_id": IMAGE, **inventory, "seed_sha256": digest(seed)}}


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


def bound_original(root, payload):
    original = root / "cases/V/original"
    scope = json.loads((original / "scope.json").read_text())
    if scope["analysis_id"] != payload.get("retest_of"):
        raise ValueError("bound_retest_original_analysis_id_mismatch")
    for key in ("source_baseline_sha256", "profile_sha256", "method_id"):
        if scope[key] != payload[key]:
            raise ValueError("bound_retest_original_version_or_scope_mismatch")
    cleanup = json.loads((original / "cleanup.json").read_text())
    if cleanup["cleanup"]["confirmed"] is not True:
        raise ValueError("bound_retest_original_not_stopped")
    import importlib.util
    spec = importlib.util.spec_from_file_location("d7_frozen_retest_evaluator", root / "source/evaluate.py")
    evaluator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(evaluator)
    result = evaluator.evaluate_case(root / "cases/V")
    if result.get("code") != "confirmed_in_lab":
        raise ValueError("bound_retest_original_not_experimentally_confirmed")
    return original, {name: digest(original / name) for name in ("scope.json", "http/collection.json", "sql/queries.jsonl")}


def case(payload):
    global COMMAND_DEADLINE
    root = checked_root(payload)
    case_id = payload["case_id"]
    if case_id not in {"V", "N", "F", "I"}:
        raise ValueError("unsupported_sample")
    if payload["query_module"] not in {"normal", "vulnerable", "fixed"} or payload["trace_delivery"] not in {"enabled", "withheld"}:
        raise ValueError("unsupported_target_variant")
    if (payload["query_module"], payload["trace_delivery"]) != {"V": ("vulnerable", "enabled"), "N": ("normal", "enabled"), "F": ("fixed", "enabled"), "I": ("vulnerable", "withheld")}[case_id]:
        raise ValueError("case_variant_or_external_trace_controller_conflict")
    suite_clock = root / "suite-clock.json"
    if not suite_clock.exists():
        if case_id != "V":
            raise RuntimeError("vulnerable_positive_must_be_first")
        write_new(suite_clock, {"started_at": utc_now(), "monotonic_started": time.monotonic()})
    suite_start = json.loads(suite_clock.read_text())["monotonic_started"]
    if time.monotonic() - suite_start >= 600:
        raise RuntimeError("suite_six_hundred_second_window_exhausted")
    current_files = source_file_map(root / "source")
    if current_files != json.loads((root / "source-inventory.json").read_text())["files"]:
        raise RuntimeError("frozen_source_has_changed")
    case_root = root / "cases" / case_id
    case_root.mkdir(mode=0o755)
    lock = root / "active-case.json"
    write_new(lock, {"case_id": case_id, "analysis_id": payload["analysis_id"], "created_at": utc_now()})
    original = case_root / "original"
    for name in ("inputs", "http", "sql", "management"):
        (original / name).mkdir(parents=True, mode=0o755)
    for name in ("http", "sql"):
        os.chown(original / name, 65534, 65534)
    inputs = payload.get("inputs", {})
    if set(inputs) != {"startup.yaml", "business_rules.yaml", "identity_data.yaml"}:
        raise ValueError("all_three_yaml_inputs_required")
    decode_new_files(original / "inputs", inputs, only_yaml=True)
    seed = original / "inputs" / "seed.db"
    shutil.copyfile(root / "seed" / "seed.db", seed)
    os.chmod(seed, 0o444)
    seed_before = digest(seed)
    if seed_before != json.loads((root / "environment-inventory.json").read_text())["seed_sha256"]:
        raise RuntimeError("seed_copy_conflict")
    source_snapshot = original / "inputs/source"
    source_snapshot.mkdir()
    for name in (payload["query_module"] + ".py", "server.py", "seed.py"):
        shutil.copyfile(root / "source/fixtures" / name, source_snapshot / name)
    shutil.copyfile(root / "tool-baseline.json", original / "inputs/tool-baseline.json")
    shutil.copyfile(root / "profile.json", original / "inputs/profile.json")
    scope = {"schema": "d7-lab-scope/v1", "analysis_id": payload["analysis_id"], "case_id": case_id,
             "instance_nonce": payload["instance_nonce"], "method_id": payload["method_id"],
             "source_baseline_sha256": payload["source_baseline_sha256"],
             "approval_sha256": payload["approval_sha256"], "tool_version": payload["tool_version"],
             "profile_sha256": payload["profile_sha256"], "trace_delivery": payload["trace_delivery"],
             "trace_setting_controller": "trusted_external_guest_operator",
             "query_module": payload["query_module"], "target_from": payload.get("retest_of"),
             "started_at": utc_now(), "formal_request_limit": 12, "readiness_request_limit": 3,
             "request_seconds": 5, "case_execution_seconds": 120, "cleanup_seconds": 180}
    write_new(original / "scope.json", scope)
    connection = sqlite3.connect(seed.as_uri() + "?mode=ro", uri=True)
    try:
        seed_rows = [{"id": row[0], "marker": row[1]} for row in connection.execute("SELECT id,marker FROM items ORDER BY id")]
    finally:
        connection.close()
    write_new(original / "inputs" / "seed_inventory.json", {"items": seed_rows, "seed_sha256": seed_before})
    if case_id == "F":
        if not payload.get("retest_of"):
            raise ValueError("fixed_sample_needs_original_v_binding")
        import difflib
        original_v, original_hashes = bound_original(root, payload)
        for name in ("scope.json", "http/collection.json", "sql/queries.jsonl"):
            shutil.copyfile(original_v / name, original / "inputs" / ("retest-original-" + name.replace("/", "-")))
        vulnerable = (root / "source/fixtures/vulnerable.py").read_text()
        fixed = (root / "source/fixtures/fixed.py").read_text()
        patch = "".join(difflib.unified_diff(vulnerable.splitlines(True), fixed.splitlines(True), fromfile="vulnerable.py", tofile="fixed.py"))
        write_new(original / "retest.json", {"schema": "d7-bound-retest/v1", "retest_of": payload["retest_of"],
                  "analysis_id": payload["analysis_id"], "vulnerable_source_sha256": digest(root / "source/fixtures/vulnerable.py"),
                  "fixed_source_sha256": digest(root / "source/fixtures/fixed.py"), "source_diff": patch,
                  "original_evidence_sha256": original_hashes,
                  "normal_function_evidence": "http/collection.json", "independently_reviewed": False})
    journal = original / "management" / "operations.jsonl"
    labels = {"d7.session": payload["session"], "d7.case_id": case_id,
              "d7.analysis_id": payload["analysis_id"]}
    name_prefix = "d7-" + payload["session"] + "-" + case_id.lower()
    network = name_prefix + "-private"
    containers = []
    network_id = None
    error = None
    creation_pending = False
    execution_started = time.monotonic()
    COMMAND_DEADLINE = min(execution_started + 120, suite_start + 600)
    try:
        creation_pending = True
        network_id = command(["docker", "network", "create", "--driver=bridge", "--internal",
                              "--opt", "com.docker.network.bridge.gateway_mode_ipv4=isolated",
                              "--label", "d7.session=" + payload["session"], "--label", "d7.case_id=" + case_id,
                              network], journal)["stdout"].strip()
        creation_pending = False
        network_inspect = json.loads(command(["docker", "network", "inspect", network_id], journal)["stdout"])[0]
        if not network_inspect["Internal"] or network_inspect["Options"].get("com.docker.network.bridge.gateway_mode_ipv4") != "isolated":
            raise RuntimeError("private_network_profile_not_effective")
        write_new(original / "management" / "network-created.json", network_inspect)
        source = root / "source"
        sql = original / "sql"
        target_mounts = [(str(source), "/opt/d7", False), (str(seed), "/data/seed.db", False), (str(sql), "/sql", True)]
        target_args = [*base_flags(name_prefix + "-target", labels), "--network", network]
        for src, dst, rw in target_mounts:
            target_args += ["--mount", "type=bind,src=" + src + ",dst=" + dst + ("" if rw else ",readonly")]
        target_environment = {"D7_DB": "/data/seed.db", "D7_QUERY_MODULE": payload["query_module"],
                           "D7_SQL_DIR": "/sql", "D7_INSTANCE_NONCE": payload["instance_nonce"],
                           "D7_TRACE_DELIVERY": payload["trace_delivery"]}
        for key, value in target_environment.items():
            target_args += ["--env", key + "=" + value]
        creation_pending = True
        target_id = create_container([*target_args, IMAGE, "python", "-B", "/opt/d7/fixtures/server.py"], journal)
        target = {"cid": target_id, "role": "target", "mounts": target_mounts, "environment": target_environment}
        containers.append(target)
        creation_pending = False
        target_created = inspect_container(target_id, journal)
        assert_container(target_created, target, labels, network)
        command(["docker", "start", target_id], journal)
        target_live = inspect_container(target_id, journal)
        assert_container(target_live, target, labels, network)
        target["process"] = process_identity(target_live["State"]["Pid"])
        target_ip = target_live["NetworkSettings"]["Networks"][network]["IPAddress"]
        write_new(original / "management" / "target-live.json", {"inspect": target_live, "process": target["process"]})
        binding = {"analysis_id": payload["analysis_id"], "host": target_ip, "port": 8080,
                   "instance_nonce": payload["instance_nonce"], "target_container_id": target_id,
                   "network_id": network_id, "source_baseline_sha256": payload["source_baseline_sha256"]}
        binding_path = original / "inputs" / "binding.json"
        write_new(binding_path, binding)
        os.chmod(binding_path, 0o444)
        gate_dir = original / "management/gate"
        gate_dir.mkdir(mode=0o755)
        collector_mounts = [(str(source), "/opt/d7", False), (str(binding_path), "/data/binding.json", False),
                            (str(gate_dir), "/gate", False),
                            (str(original / "http"), "/http", True)]
        collector_args = [*base_flags(name_prefix + "-collector", labels), "--network", network]
        for src, dst, rw in collector_mounts:
            collector_args += ["--mount", "type=bind,src=" + src + ",dst=" + dst + ("" if rw else ",readonly")]
        creation_pending = True
        collector_id = create_container([*collector_args, IMAGE, "python", "-B", "/opt/d7/collector.py",
                                         "--binding", "/data/binding.json", "--output", "/http", "--start-gate", "/gate/start.json"], journal)
        collector = {"cid": collector_id, "role": "collector", "mounts": collector_mounts}
        containers.append(collector)
        creation_pending = False
        collector_created = inspect_container(collector_id, journal)
        assert_container(collector_created, collector, labels, network)
        command(["docker", "start", collector_id], journal)
        # The finite collector can finish before inspect. Host identity is recorded
        # through a Docker exec-free delayed-start gate in the frozen collector.
        collector_live = inspect_container(collector_id, journal)
        assert_container(collector_live, collector, labels, network)
        if not collector_live["State"]["Running"]:
            raise RuntimeError("collector_finished_before_os_identity_capture")
        collector["process"] = process_identity(collector_live["State"]["Pid"])
        write_new(original / "management" / "collector-live.json", {"inspect": collector_live, "process": collector["process"]})
        sentinel = socket.socket()
        try:
            sentinel.bind(("192.168.199.130", 0))
            sentinel.listen(2)
            host_port = sentinel.getsockname()[1]
            positive = socket.create_connection(("192.168.199.130", host_port), timeout=1)
            positive.close()
            results = []
            for owned in containers:
                script = ("import json,socket,pathlib; r={}; "
                          "s=socket.socket();s.settimeout(1);r['host_sentinel_connect_rc']=s.connect_ex(('192.168.199.130'," + str(host_port) + "));s.close(); "
                          "r['routes']=pathlib.Path('/proc/net/route').read_text(); "
                          "r['docker_socket_absent']=not pathlib.Path('/var/run/docker.sock').exists(); "
                          "exec(\"try:\\n open('/opt/d7/README.md','ab').close();r['source_write_denied']=False\\nexcept OSError:r['source_write_denied']=True\"); "
                          + ("exec(\"try:\\n open('/data/seed.db','ab').close();r['database_write_denied']=False\\nexcept OSError:r['database_write_denied']=True\"); " if owned["role"] == "target" else "") +
                          "print(json.dumps(r))")
                actual = json.loads(command(["docker", "exec", owned["cid"], "python", "-B", "-c", script], journal)["stdout"])
                if actual["host_sentinel_connect_rc"] == 0 or not actual["source_write_denied"] or not actual["docker_socket_absent"]:
                    raise RuntimeError("actual_isolation_gate_failed")
                if owned["role"] == "target" and not actual["database_write_denied"]:
                    raise RuntimeError("actual_database_readonly_gate_failed")
                results.append({"container": owned["cid"], "facts": actual})
            write_new(original / "management/isolation.json", {"owned_host_sentinel_positive": True, "containers": results,
                      "public_requests": 0, "note": "only this newly owned private host sentinel was contacted"})
        finally:
            sentinel.close()
        write_new(gate_dir / "start.json", {"analysis_id": payload["analysis_id"], "instance_nonce": payload["instance_nonce"], "os_identity_confirmed": True})
        deadline = execution_started + 120
        while True:
            inspected = inspect_container(collector_id, journal)
            if not inspected["State"]["Running"]:
                break
            if time.monotonic() >= deadline:
                raise RuntimeError("case_execution_deadline_exceeded")
            time.sleep(0.2)
        write_new(original / "environment.json", {"image": IMAGE,
                  "inventory": json.loads((root / "environment-inventory.json").read_text()),
                  "network_id": network_id, "target_ip": target_ip,
                  "source_inventory": current_files, "profile_sha256": payload["profile_sha256"]})
    except Exception as caught:
        error = type(caught).__name__ + ": " + str(caught)
        append(journal, {"event": "execution_error", "at": utc_now(), "error": error})
    cleanup_started = time.monotonic()
    cleanup_ledger = root / "cleanup-ledger.jsonl"
    cleanup_used = sum(json.loads(line)["elapsed_seconds"] for line in cleanup_ledger.read_text().splitlines()) if cleanup_ledger.exists() else 0
    COMMAND_DEADLINE = cleanup_started + max(0, 180 - cleanup_used)
    attempts = []
    cleanup_confirmed = not creation_pending
    for expected in reversed(containers):
        try:
            if "process" not in expected:
                raise RuntimeError("original_process_identity_not_captured")
            attempt = stop_owned(expected, labels, network, journal)
            attempts.append(attempt)
            if not attempt["confirmed"]:
                cleanup_confirmed = False
                break
            logs = command(["docker", "logs", expected["cid"]], journal)
            write_new(original / "management" / (expected["role"] + "-stdout-stderr.json"), logs)
            command(["docker", "rm", expected["cid"]], journal)
            attempt["removed"] = True
        except Exception as caught:
            cleanup_confirmed = False
            attempts.append({"cid": expected["cid"], "confirmed": False,
                             "error": type(caught).__name__ + ": " + str(caught)})
            break
        if time.monotonic() >= COMMAND_DEADLINE:
            cleanup_confirmed = False
            break
    seed_after = digest(seed)
    temp_files = [p.relative_to(original).as_posix() for p in original.rglob("*")
                  if p.is_file() and (p.name.endswith(".tmp") or p.name.endswith(".part"))] if cleanup_confirmed else None
    valid_json = True if cleanup_confirmed else None
    json_errors = []
    for path in original.rglob("*") if cleanup_confirmed else ():
        if path.suffix not in {".json", ".jsonl"} or not path.is_file():
            continue
        try:
            raw = path.read_text(encoding="utf-8")
            if path.suffix == ".jsonl":
                for line in raw.splitlines():
                    json.loads(line)
            else:
                json.loads(raw)
        except Exception as caught:
            valid_json = False
            json_errors.append({"path": path.relative_to(original).as_posix(), "error": type(caught).__name__})
    cleanup_confirmed = cleanup_confirmed and seed_before == seed_after and not temp_files and valid_json
    if cleanup_confirmed and network_id is not None:
        try:
            inspected_network = json.loads(command(["docker", "network", "inspect", network_id], journal)["stdout"])[0]
            if inspected_network["Id"] != network_id or inspected_network["Labels"].get("d7.session") != payload["session"] or inspected_network["Containers"]:
                raise RuntimeError("owned_network_identity_or_endpoint_conflict")
            command(["docker", "network", "rm", network_id], journal)
        except Exception as caught:
            cleanup_confirmed = False
            attempts.append({"network_id": network_id, "confirmed": False, "error": str(caught)})
    cleanup = {"schema": "d7-cleanup/v1", "analysis_id": payload["analysis_id"],
               "cleanup": {"attempts": attempts, "confirmed": cleanup_confirmed},
               "seed_before_sha256": seed_before, "seed_after_sha256": seed_after,
               "temporary_files": temp_files, "json_documents_valid": valid_json, "json_errors": json_errors,
               "execution_error": error, "finished_at": utc_now(),
               "elapsed_seconds": time.monotonic() - execution_started}
    write_new(original / "cleanup.json", cleanup)
    append(cleanup_ledger, {"case_id": case_id, "finished_at": utc_now(), "elapsed_seconds": time.monotonic() - cleanup_started})
    COMMAND_DEADLINE = None
    if cleanup_confirmed:
        lock.unlink()
    return {"case_id": case_id, "analysis_id": payload["analysis_id"], "error": error,
            "cleanup_confirmed": cleanup_confirmed, "case_root": str(case_root)}


def collect(payload):
    root = checked_root(payload)
    if payload["case_id"] not in {"V", "N", "F", "I"}:
        raise ValueError("unsupported_sample")
    case_root = root / "cases" / payload["case_id"]
    cleanup = json.loads((case_root / "original" / "cleanup.json").read_text())
    if not cleanup["cleanup"]["confirmed"]:
        raise RuntimeError("active_or_unknown_case_cannot_be_collected_as_final")
    files = sorted(p for p in case_root.rglob("*") if p.is_file())
    if len(files) > MAX_FILES or sum(p.stat().st_size for p in files) > MAX_BYTES:
        raise RuntimeError("case_original_evidence_limit_exceeded")
    return {"case_id": payload["case_id"], "files": {
        p.relative_to(case_root).as_posix(): {"base64": base64.b64encode(p.read_bytes()).decode("ascii"),
                                            "sha256": digest(p)} for p in files}}


def main(payload):
    phase = payload["phase"]
    if phase == "preflight":
        return preflight(payload)
    if phase == "prepare":
        return prepare(payload)
    if phase == "case":
        return case(payload)
    if phase == "collect":
        return collect(payload)
    if phase == "status":
        root = checked_root(payload)
        return {"active_case": json.loads((root / "active-case.json").read_text())
                if (root / "active-case.json").exists() else None}
    raise ValueError("unsupported_d7_guest_phase")
