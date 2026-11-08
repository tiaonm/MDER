"""The single approved old RC2 Supervisor's SIGTERM-only retirement.

Called only by setup_d4_linux's explicit action. A live mTLS management report,
signature, original evidence and final database facts must precede any signal.
No generic process killer, forced remove, volume deletion or service recovery.
"""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import time
from uuid import UUID

from prepare_d4_profile import SESSION
from setup_d4_linux import (absent_owned_inspect, atomic_archive_noreplace, process_identity,
                           read, require_stopped, save, validate_service_identity)


RUN_ID = "031c6914-9cf8-48ed-8b1b-de1d427d4156"
OPERATION_ID = "0108da8f-7908-45fb-b21a-4b1845ab1124"
ACTION_ID = "d1a27371-e58d-4187-9ddc-1c9807d4203f"
UNKNOWN_DIGEST = "a66fbc753fc0b7f6c7e31b42db0d5d3f1c7467f398bb03ea3133af31671d0757"
MANAGEMENT_BASELINE = "9bd30e2f7e981ae06c33d2b789362f221705212b99743dfce9f07a5e42b6c390"
SOURCE_BASELINE = "e176b88268b6e1c62b1abb2c85d74c6b5409735fd89d3a646c4dc019b32b77de"
ORIGINAL_JOURNAL_SHA256 = "1dfd0d79b31988bb12d60b0a8d21da9198ea4842e03270fb62624337661383ea"
SCOPE_ID = "43d313cd-19e3-4e62-92c2-2bba88bb284a"
ROLE = "supervisor-inventree"
HANDLE = {"id": "71cf57916e5c884bdfa9c3ca46b768b05f1e880eaa1a7ff7d0b968094fd4f44e",
          "created": "2026-10-22T18:16:57.494241878Z",
          "image": "sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea",
          "name": "quality-d4-" + SESSION + "-" + ROLE, "role": ROLE}
ORIGINAL = {"pid": 132343, "starttime": 1051018}
CONTROL_HANDLE = {"id": "2d3ad23f35c3f32ae04ee2d01f61a5060c798e43d8dc1aac772dde7ebd5588c7",
                  "created": "2026-10-22T18:16:56.43054336Z", "image": HANDLE["image"],
                  "name": "quality-d4-" + SESSION + "-control", "role": "control"}
CONTROL_ORIGINAL = {"pid": 132135, "starttime": 1050912}
HEX = re.compile(r"[0-9a-f]{64}\Z")


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def exact_handle(record):
    if record != HANDLE:
        raise ValueError("only the approved original Supervisor handle can be retired")
    return record


def fixed_management_client(client, root):
    if (type(client) is not dict or set(client) != {"url", "cert", "key", "ca", "project_ref", "scope_id"}
            or client["url"] != "https://127.0.0.1:18555" or client["project_ref"] != "inventree" or client["scope_id"] != SCOPE_ID):
        raise ValueError("only the original operator and fixed management endpoint are allowed")
    parent = Path(root) / "client-secrets/rc2/inventree"
    if any(Path(client[key]) != parent / filename for key, filename in
           (("cert", "service.pem"), ("key", "service.key.pem"), ("ca", "ca.pem"))):
        raise ValueError("the original operator's exact TLS references are required")
    return client


def committed_report(report, management_binding, verified_body):
    """Validate verified facts; a signature alone does not prove DB commit."""
    expected = {"schema": "d4-created-never-started-management-report/v1", "run_id": RUN_ID,
                "operation_id": OPERATION_ID, "unknown_digest": UNKNOWN_DIGEST,
                "source_execution_binding": {"execution_platform_version": "0.4.0rc2", "execution_baseline_sha256": SOURCE_BASELINE},
                "management_binding": management_binding}
    if type(report) is not dict or any(report.get(key) != value for key, value in expected.items()):
        raise RuntimeError("the committed report does not bind this exact original case and frozen releases")
    for key, expected_value in (("cleanup_confirmed", True), ("responsibility_retained", False),
                                ("target_lock_absent", True), ("reservations_settled", True),
                                ("resolution_signature_verified", True), ("original_evidence_verified", True),
                                ("management_proof_verified", True)):
        if report.get(key) is not expected_value:
            raise RuntimeError("final committed evidence and responsibility release are required: " + key)
    if report.get("execution_outcome") not in {"error", "cancelled"}:
        raise RuntimeError("an unstarted check cannot retire as business completion")
    observation = report.get("observation_id")
    try:
        if type(observation) is not str or str(UUID(observation)) != observation:
            raise ValueError
    except (ValueError, AttributeError):
        raise RuntimeError("a real committed Observation UUID is required") from None
    if type(report.get("resolution_seq")) is not int or report["resolution_seq"] < 1:
        raise RuntimeError("a committed service sequence is required")
    envelope = report.get("resolution_envelope")
    if type(envelope) is not dict or set(envelope) != {"body", "signature"} or envelope["body"] != verified_body:
        raise RuntimeError("the original verified signed envelope is required")
    digest = hashlib.sha256(canonical(envelope)).hexdigest()
    never_started = verified_body.get("never_started") if type(verified_body) is dict else None
    if (report.get("resolution_digest") != digest or type(verified_body) is not dict
            or verified_body.get("schema") != "d4-created-never-started-proof/v1"
            or verified_body.get("proof_kind") != "created_never_started"
            or verified_body.get("status") != "resolved" or verified_body.get("error") is not None
            or verified_body.get("run_id") != RUN_ID or verified_body.get("operation_id") != OPERATION_ID
            or verified_body.get("action_id") != ACTION_ID
            or type(verified_body.get("subject")) is not dict or verified_body["subject"].get("scope_id") != SCOPE_ID
            or verified_body.get("unknown_digest") != UNKNOWN_DIGEST
            or verified_body.get("source_execution_platform_version") != "0.4.0rc2"
            or verified_body.get("source_execution_baseline_sha256") != SOURCE_BASELINE
            or verified_body.get("management_platform_version") != management_binding["management_platform_version"]
            or verified_body.get("management_baseline_sha256") != management_binding["management_baseline_sha256"]
            or type(never_started) is not dict or set(never_started) != {"journal_sha256", "create_attempted", "start_attempted"}
            or never_started["journal_sha256"] != ORIGINAL_JOURNAL_SHA256
            or never_started["create_attempted"] is not True or never_started["start_attempted"] is not False
            or type(verified_body.get("new_business_actions")) is not int or verified_body["new_business_actions"] != 0
            or type(verified_body.get("cleanup")) is not dict or verified_body["cleanup"].get("confirmed") is not True):
        raise RuntimeError("the verified signed resolution does not match the committed fact")
    reference = report.get("proof_reference")
    if (type(reference) is not dict or set(reference) != {"schema", "manifest_ref", "manifest_sha256"}
            or reference["schema"] != "d4-management-proof-reference/v1"
            or reference["manifest_ref"] != OPERATION_ID + "/proof-manifest.json"
            or type(reference["manifest_sha256"]) is not str or not HEX.fullmatch(reference["manifest_sha256"])):
        raise RuntimeError("the actually verified bounded proof reference is required")
    return report


def service_cgroup(raw, identifier):
    rows = raw.splitlines()
    if len(rows) != 1 or not rows[0].startswith("0::/"):
        raise RuntimeError("one actual host cgroup v2 identity is required")
    value = rows[0][3:]
    path = PurePosixPath(value)
    if (not path.is_absolute() or any(part in (".", "..") for part in path.parts)
            or not any(part == identifier or part == "docker-" + identifier + ".scope" for part in path.parts)):
        raise RuntimeError("the original host cgroup must bind the full approved container ID")
    return value


def group_events(raw):
    values = {}
    for row in raw.splitlines():
        key, value = row.split()
        if key in values or not value.isdecimal():
            raise RuntimeError("invalid actual cgroup events")
        values[key] = int(value)
    if values.get("populated") not in (0, 1):
        raise RuntimeError("hierarchical cgroup activity is unknown")
    return values


def inactive_original(current):
    return (current is None or current.get("starttime") != ORIGINAL["starttime"]
            or current.get("state") in {"Z", "X"})


def stopped_original_control(operator):
    """Do not create a post-resolution window for the old normal API to act."""
    path = ordinary(operator.root, operator.handle_path("control"))
    record = read(path)
    if record != CONTROL_HANDLE:
        raise ValueError("the original RC2 normal Control handle must remain for inspection")
    inspected = validate_service_identity(record, operator.inspect(record["id"]), expected_role="control")
    require_stopped(inspected)
    identity = process_identity(CONTROL_ORIGINAL["pid"])
    if identity is not None and identity["starttime"] == CONTROL_ORIGINAL["starttime"] and identity["state"] not in {"Z", "X"}:
        raise RuntimeError("the old normal Control process is still active")
    save(operator.events / "original-control-already-stopped.json", {"handle": record, "inspect": inspected,
         "original_process": CONTROL_ORIGINAL, "original_process_now": identity,
         "stop_or_signal_performed_by_this_check": False})


def ordinary(root, path, *, maximum=262144):
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts or not path.is_relative_to(root):
        raise ValueError("exact owned management reference is required")
    for part in (*reversed(path.parents), path):
        if part.is_symlink():
            raise ValueError("management references cannot traverse symlinks")
    info = path.stat()
    if not path.is_file() or info.st_size > maximum or info.st_nlink != 1:
        raise ValueError("bounded ordinary management input is required")
    return path


def authoritative_report(operator):
    """Only this fixed original operator can ask the protected management API."""
    root, args = operator.root, operator.args
    if type(MANAGEMENT_BASELINE) is not str or not HEX.fullmatch(MANAGEMENT_BASELINE):
        raise RuntimeError("the actual RC4 freeze is not bound; retirement remains disabled")
    profile_path = ordinary(root, args.management_profile)
    if profile_path != root / "management-recovery/rc4-v1/control-settings.json":
        raise ValueError("the approved protected management profile is required")
    profile = read(profile_path)
    if profile.get("mode") != "d4-created-never-started-management/v1" or profile.get("host") != "127.0.0.1" or profile.get("port") != 18555:
        raise ValueError("only the approved management Control profile can authorize retirement")
    platform, baseline = Path(profile["platform_root"]), ordinary(root, profile["baseline_path"])
    if platform != root / "releases/platform-0.4.0rc4" or baseline != root / "baselines/platform-0.4.0rc4.json":
        raise ValueError("the final frozen RC4 release and original baseline are required")
    if hashlib.sha256(baseline.read_bytes()).hexdigest() != MANAGEMENT_BASELINE:
        raise RuntimeError("the actual RC4 baseline bytes differ")
    release_map = read(baseline)
    actual_map = {path.relative_to(platform).as_posix(): hashlib.sha256(ordinary(root, path, maximum=2*1024*1024).read_bytes()).hexdigest()
                  for path in platform.rglob("*") if path.is_file()}
    if release_map.get("schema") != "project-portability-baseline/v1" or release_map.get("files") != actual_map or len(actual_map) != 45:
        raise RuntimeError("the full RC4 archive differs before imports")
    import sys
    sys.path.insert(0, str(platform / "src"))
    import quality_platform
    from quality_platform.release import verify_release
    from quality_platform.d2_common import mtls_post, verify
    if quality_platform.__version__ != "0.4.0rc4" or not Path(quality_platform.__file__).is_relative_to(platform):
        raise RuntimeError("management helpers must be loaded from the verified RC4 release")
    verified = verify_release(platform, baseline)
    if verified != {"baseline_sha256": MANAGEMENT_BASELINE, "platform_files_checked": 45}:
        raise RuntimeError("the actual frozen RC4 baseline or full file set differs")
    source, source_baseline = Path(profile["source_platform_root"]), ordinary(root, profile["source_baseline_path"])
    if (source != root / "releases/platform-0.4.0rc2" or source_baseline != root / "baselines/platform-0.4.0rc2.json"
            or verify_release(source, source_baseline)["baseline_sha256"] != SOURCE_BASELINE):
        raise RuntimeError("original RC2 release facts changed")
    case = ordinary(root, profile["case_path"])
    if hashlib.sha256(case.read_bytes()).hexdigest() != profile["case_sha256"]:
        raise RuntimeError("protected management case changed")
    public_key = ordinary(root, profile["receipt_public_key"])
    if public_key != root / "control-secrets/rc2/receipt-public.pem":
        raise ValueError("the original RC2 receipt verification key reference is required")
    client_path = ordinary(root, args.management_client_settings)
    client = fixed_management_client(read(client_path), root)
    for field in ("cert", "key", "ca"):
        ordinary(root, client[field])
    report = mtls_post(client["url"], "/management/report", {"run_id": RUN_ID}, client["cert"], client["key"], client["ca"])
    body = verify(report.get("resolution_envelope"), public_key)
    if body.get("case_sha256") != profile["case_sha256"]:
        raise RuntimeError("signed resolution does not bind the protected approved case")
    management_binding = {"management_platform_version": "0.4.0rc4", "management_baseline_sha256": verified["baseline_sha256"]}
    committed_report(report, management_binding, body)
    save(operator.events / "authoritative-committed-management-report.json", report)
    save(operator.events / "retirement-input-bindings.json", {"management_profile": str(profile_path),
         "management_profile_sha256": hashlib.sha256(profile_path.read_bytes()).hexdigest(), "case_sha256": profile["case_sha256"],
         "client_settings_sha256": hashlib.sha256(client_path.read_bytes()).hexdigest(),
         "receipt_public_key_sha256": hashlib.sha256(public_key.read_bytes()).hexdigest(),
         "source_binding": report["source_execution_binding"], "management_binding": management_binding})
    return report


def retire(operator):
    """Every failure leaves the original handle and/or durable retirement gate."""
    args, root = operator.args, operator.root
    if args.role != ROLE or not args.management_profile or not args.management_client_settings:
        raise ValueError("fixed Supervisor role and both explicit management references are required")
    path, pending = operator.handle_path(ROLE), operator.retirement_path(ROLE)
    ordinary(root, path)
    if pending.exists() or pending.is_symlink():
        raise RuntimeError("an unresolved previous retirement forbids automatic repetition")
    raw = path.read_bytes()
    record = exact_handle(json.loads(raw))
    stopped_original_control(operator)
    # No signal, Docker mutation or handle retirement can precede this live
    # signature + evidence + terminal database/index/lock/budget verification.
    report = authoritative_report(operator)
    first = validate_service_identity(record, operator.inspect(record["id"]), expected_role=ROLE)
    validate_service_identity(record, operator.inspect(record["name"]), expected_role=ROLE)
    state = first["State"]
    current = process_identity(ORIGINAL["pid"])
    if (state.get("Running") is not True or state.get("Pid") != ORIGINAL["pid"]
            or state.get("Paused") is not False or state.get("Restarting") is not False
            or current is None or current.get("starttime") != ORIGINAL["starttime"] or current.get("state") in {"Z", "X"}):
        raise RuntimeError("the exact originally approved live Supervisor process is required")
    cgroup_raw = Path("/proc", str(ORIGINAL["pid"]), "cgroup").read_text()
    cgroup = service_cgroup(cgroup_raw, record["id"])
    group = Path("/sys/fs/cgroup").joinpath(*PurePosixPath(cgroup).parts[1:])
    before_events = group_events((group / "cgroup.events").read_text())
    if before_events["populated"] != 1:
        raise RuntimeError("original process and hierarchical cgroup facts disagree")
    save(operator.events / "approved-supervisor-before.json", {"handle": record, "inspect": first,
         "original_process": current, "cgroup": cgroup, "cgroup_raw": cgroup_raw, "cgroup_events": before_events,
         "normal_shutdown_called_by_this_action": False, "normal_shutdown_approved": False,
         "exception": "Approved single old Supervisor SIGTERM-only after final committed resolution; original journal is unchanged."})
    if path.read_bytes() != raw:
        raise RuntimeError("the original handle changed before approved retirement")
    save(pending, {"role": ROLE, "handle": record, "events": str(operator.events),
         "original_handle_sha256": hashlib.sha256(raw).hexdigest(), "state": "approved_sigterm_retirement_in_progress",
         "resolution_digest": report["resolution_digest"]})
    attempts = []
    try:
        latest = validate_service_identity(record, operator.inspect(record["id"], timeout=3), expected_role=ROLE)
        latest_identity = process_identity(ORIGINAL["pid"])
        require_stopped(validate_service_identity(CONTROL_HANDLE, operator.inspect(CONTROL_HANDLE["id"], timeout=3), expected_role="control"))
        if (latest["State"].get("Running") is not True or latest["State"].get("Pid") != ORIGINAL["pid"]
                or latest_identity is None or latest_identity.get("starttime") != ORIGINAL["starttime"]
                or latest_identity.get("state") in {"Z", "X"}
                or service_cgroup(Path("/proc", str(ORIGINAL["pid"]), "cgroup").read_text(), record["id"]) != cgroup):
            raise RuntimeError("original Supervisor process changed immediately before signal dispatch")
        # Docker 'kill --signal SIGTERM' has no timeout-to-SIGKILL fallback.
        # Full ID only; never signal an arbitrary host PID or a name selection.
        save(operator.events / "approved-supervisor-sigterm-dispatch.json", {"at": datetime.now(timezone.utc).isoformat(),
             "argv": ["/usr/bin/docker", "--host", "unix:///var/run/docker.sock", "kill", "--signal", "SIGTERM", record["id"]],
             "handle": record, "original_process": latest_identity, "cgroup": cgroup,
             "resolution_digest": report["resolution_digest"], "timeout_to_sigkill": False})
        signal = operator.docker(["kill", "--signal", "SIGTERM", record["id"]], timeout=10)
        if signal.stdout.decode().strip() != record["id"]:
            raise RuntimeError("SIGTERM acknowledgement does not identify the original service")
        end = time.monotonic() + 15
        while True:
            inspected = validate_service_identity(record, operator.inspect(record["id"], timeout=min(2, max(.1, end - time.monotonic()))), expected_role=ROLE)
            identity = process_identity(ORIGINAL["pid"])
            try:
                events = group_events((group / "cgroup.events").read_text())
                procs = (group / "cgroup.procs").read_text().split()
                active = []
                for value in procs:
                    if not value.isdecimal():
                        raise RuntimeError("invalid actual cgroup process identity")
                    observed = process_identity(int(value))
                    if observed is not None and observed.get("state") not in {"Z", "X"}:
                        active.append(observed)
                group_ended = events["populated"] == 0 and not active
                cgroup_fact = {"exists": True, "events": events, "procs": procs, "active_processes": active}
            except FileNotFoundError:
                # Only complete disappearance of the exact captured cgroup is
                # evidence; a missing single pseudo-file is not a fallback.
                if group.exists():
                    raise RuntimeError("captured cgroup exists but its state is unreadable")
                group_ended, cgroup_fact = True, {"exists": False}
            state = inspected["State"]
            stopped = (state.get("Running") is False and type(state.get("Pid")) is int and state["Pid"] == 0
                       and state.get("Paused") is False and state.get("Restarting") is False and state.get("Status") == "exited")
            confirmed = stopped and inactive_original(identity) and group_ended
            attempts.append({"at": datetime.now(timezone.utc).isoformat(), "action": "SIGTERM-only exact original Supervisor stop observation",
                             "state": state, "original_process_now": identity, "cgroup": cgroup_fact, "confirmed": confirmed})
            if confirmed or time.monotonic() >= end:
                break
            time.sleep(.1)
        save(operator.events / "approved-supervisor-cleanup.json", {"attempts": attempts, "confirmed": confirmed, "sigkill_sent": False})
        if not confirmed:
            raise RuntimeError("original Supervisor did not exit after SIGTERM; retain handle and responsibility, no force fallback")
        require_stopped(inspected)
        validate_service_identity(record, operator.inspect(record["name"]), expected_role=ROLE)
        if path.read_bytes() != raw:
            raise RuntimeError("original handle changed before exact retirement")
        save(operator.events / "approved-supervisor-removal-dispatch.json", {"at": datetime.now(timezone.utc).isoformat(),
             "argv": ["/usr/bin/docker", "--host", "unix:///var/run/docker.sock", "rm", record["id"]], "handle": record,
             "force": False, "volumes_removed": False, "original_process_inactive": True, "captured_cgroup_inactive": True})
        removed = operator.docker(["rm", record["id"]])
        if removed.stdout.decode().strip() != record["id"]:
            raise RuntimeError("exact nonforced removal acknowledgement differs")
        for identifier in (record["id"], record["name"]):
            absent_owned_inspect(operator.docker(["inspect", identifier], allowed_failure=True), identifier)
        save(operator.events / "approved-supervisor-removal-confirmed.json", {"handle": record, "removed": True,
             "force": False, "volumes_removed": False, "original_pid_inactive": True, "captured_cgroup_inactive": True,
             "normal_shutdown_approved": False, "signal": "SIGTERM", "resolution_digest": report["resolution_digest"]})
        if path.read_bytes() != raw:
            raise RuntimeError("original handle changed before atomic archive")
        atomic_archive_noreplace(path, operator.events / (ROLE + "-retired-handle.json"))
        save(operator.events / "approved-supervisor-retire-completed.json", {"handle_archived": True, "removed": True,
             "original_handle_sha256": hashlib.sha256(raw).hexdigest(), "cleanup": {"attempts": attempts, "confirmed": True},
             "resolution_digest": report["resolution_digest"], "sigkill_sent": False})
        atomic_archive_noreplace(pending, operator.events / (ROLE + "-retirement-marker.json"), durable=False)
    except Exception as error:
        save(operator.events / "approved-supervisor-retire-unconfirmed.json", {"error_type": type(error).__name__,
             "automatic_recreation_allowed": False, "sigkill_sent": False, "cleanup": {"attempts": attempts, "confirmed": False},
             "note": "Original handle and/or pending marker retain responsibility. No repeated signal, force, copy or overwrite fallback."})
        raise
    print(json.dumps({"role": ROLE, "retired": True, "removed": True, "handle_archived": True,
                      "signal": "SIGTERM", "events": str(operator.events)}))
