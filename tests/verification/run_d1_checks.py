# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Observe the approved D1 target through the frozen platform's real CLI.

This external acceptance tool does not freeze/replace a release baseline, does
not create product Run/Task state, and never upgrades a D1 result to an AV/CAT.
"""
from __future__ import annotations
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

import argparse
from datetime import datetime, timezone
import hashlib
import http.client
import importlib
import importlib.util
import json
import math
import os
from pathlib import Path
import subprocess
import stat
import sys
import time
from uuid import UUID, uuid4

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]

import psutil


def now():
    return datetime.now(timezone.utc).isoformat()


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write(path, body):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(body, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8")


def original_alive(pid, created):
    try:
        return abs(psutil.Process(pid).create_time() - created) < 0.0001
    except psutil.NoSuchProcess:
        return False


def tcp_listeners(port):
    return [{"pid": entry.pid, "address": entry.laddr.ip, "port": entry.laddr.port}
        for entry in psutil.net_connections(kind="tcp")
        if entry.status == psutil.CONN_LISTEN and entry.laddr and entry.laddr.port == port]


def release_matches(root, baseline):
    frozen = json.loads(baseline.read_text(encoding="utf-8"))
    actual = {path.relative_to(root).as_posix(): sha(path) for path in root.rglob("*") if path.is_file()}
    return frozen.get("schema") == "project-portability-baseline/v1" and actual == frozen.get("files")


def lifecycle_api(platform_root):
    """Load the selected release, isolated from other imported platform versions."""
    source = platform_root / "src/quality_platform"
    name = "_d1_release_" + hashlib.sha256(str(platform_root).encode("utf-8")).hexdigest()[:16]
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, source / "__init__.py",
            submodule_search_locations=[str(source)])
        package = importlib.util.module_from_spec(spec)
        sys.modules[name] = package
        spec.loader.exec_module(package)
    lifecycle = importlib.import_module(name + ".lifecycle")
    return lifecycle.LifecycleError, lifecycle.health_observation


def decode_cli_response(raw):
    """Decode after byte capture, so a console codec cannot fail a reader thread."""
    try:
        body = json.loads(raw.decode("utf-8", errors="strict"))
        if not isinstance(body, dict):
            raise ValueError
        return body
    except UnicodeError:
        return {"ok": False, "error": "CLI_UTF8_RESPONSE_INVALID"}
    except (ValueError, TypeError, AttributeError):
        return {"ok": False, "error": "CLI_JSON_RESPONSE_MISSING"}


def discover_owned_record(instance_runtime):
    """Read only the one launch record created in this run's unique directory.

    A missing/ambiguous record is not proof of cleanup. This never searches by
    port and never invents ownership from a process returned by the OS TCP table.
    """
    paths = list((instance_runtime / "instances").glob("*/state.json"))
    if len(paths) != 1:
        raise ValueError("OWNED_PROCESS_RECORD_NOT_UNIQUE")
    path = paths[0]
    for component in (path.parent.parent, path.parent, path):
        info = component.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("OWNED_PROCESS_RECORD_LINK_DENIED")
    if not path.resolve().is_relative_to(instance_runtime.resolve()):
        raise ValueError("OWNED_PROCESS_RECORD_OUTSIDE_RUNTIME")
    raw = path.read_bytes()
    state = json.loads(raw.decode("utf-8", errors="strict"))
    if (not isinstance(state, dict) or state.get("kind") != "d1_owned_process"
            or state.get("profile") != "d1-local-windows-v1"
            or type(state.get("pid")) is not int or state["pid"] < 1
            or type(state.get("create_time")) not in (float, int)
            or not math.isfinite(state["create_time"]) or state["create_time"] <= 0
            or not isinstance(state.get("instance_id"), str)
            or str(UUID(state["instance_id"])) != state["instance_id"]
            or path.parent.name != state["instance_id"]):
        raise ValueError("OWNED_PROCESS_RECORD_INVALID")
    return path, raw, state


def cleanup_summary(attempts):
    """Retain every attempt; each resource needs a final confirmed observation."""
    latest = {}
    for attempt in attempts:
        latest[attempt["resource"]] = attempt.get("confirmed") is True
    return {"attempts": list(attempts), "confirmed": bool(latest) and all(latest.values())}


def record_cleanup(report, resource, action, confirmed, *, source, observation=None):
    attempts = report["cleanup"]["attempts"] + [{"resource": resource, "action": action,
        "at": now(), "source": source, "confirmed": confirmed is True, "observation": observation}]
    report["cleanup"] = cleanup_summary(attempts)


def stop_foreign_fixture(process, report, source):
    try:
        if process.poll() is None:
            process.terminate()
        process.wait(timeout=5)
        record_cleanup(report, "foreign_fixture", "terminate_and_wait", process.poll() is not None,
            source=source, observation={"pid": process.pid, "return_code": process.returncode})
    except Exception as exc:
        record_cleanup(report, "foreign_fixture", "terminate_and_wait", False,
            source=source, observation={"pid": process.pid, "error_type": type(exc).__name__})
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--config", type=Path, default=ROOT / "project-configs/d1_http/startup.yaml")
    parser.add_argument("--runtime-root", type=Path, default=ROOT / "runtime/d1")
    parser.add_argument("--platform-root", type=Path, default=working_path(ROOT, 'platform'))
    args = parser.parse_args(argv)
    baseline, config = args.baseline.resolve(), args.config.resolve()
    platform_root = args.platform_root.resolve()
    LifecycleError, health_observation = lifecycle_api(platform_root)
    evidence = args.runtime_root.resolve() / "checks" / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8])
    evidence.mkdir(parents=True, exist_ok=False)
    instance_runtime = evidence / "owned-instance"
    report = {"kind": "d1_controlled_local_acceptance", "profile": "d1-local-windows-v1",
        "started_at": now(), "passed": False, "checks": [], "cli_observations": [],
        "cleanup": {"attempts": [], "confirmed": False},
        "baseline": str(baseline), "baseline_sha256": sha(baseline), "config": str(config),
        "platform_root": str(platform_root),
        "evidence_directory": str(evidence), "runtime_AVs_executed": 0, "attestations_issued": 0,
        "D2_status": "not_started", "D3_status": "not_started",
        "limitations": ["Single Windows host with a trusted fixed standard-library target",
            "No Linux execution isolation, arbitrary customer code, database target lock or product Run scheduler",
            "No business checks, committed Observation, formal quality/security judgement, AVR or CAT"]}
    state_path, original_state, original_bytes = None, None, None
    foreign = None
    start_attempted = False

    def check(name, passed, observation=None):
        report["checks"].append({"check": name, "passed": bool(passed), "observation": observation})
        if not passed:
            raise RuntimeError("D1_CHECK_FAILED:" + name)

    def cli(action, *, runtime=instance_runtime, instance=None, config_arg=False):
        command = [sys.executable, "-B", str(platform_root / "run.py"), action,
            "--runtime-root", str(runtime), "--baseline", str(baseline)]
        if config_arg:
            command += ["--config", str(config)]
        if instance is not None:
            command += ["--instance", instance]
        output = subprocess.run(command, cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True,
            env={**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONDONTWRITEBYTECODE": "1"}, timeout=35,
            **({"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}))
        body = decode_cli_response(output.stdout)
        report["cli_observations"].append({"action": action, "runtime": str(runtime), "at": now(),
            "exit_code": output.returncode, "response": body,
            "stderr_present": bool(output.stderr.strip()),
            "stdout_bytes": len(output.stdout), "stdout_sha256": hashlib.sha256(output.stdout).hexdigest(),
            "stderr_bytes": len(output.stderr), "stderr_sha256": hashlib.sha256(output.stderr).hexdigest()})
        return output.returncode, body

    try:
        check("approved_windows_profile", sys.platform == "win32")
        check("platform_matches_frozen_files_before_first_target", release_matches(platform_root, baseline))
        check("exactly_three_declarative_project_yaml_files", {p.name for p in config.parent.iterdir()} == {
            "startup.yaml", "business_rules.yaml", "identity_data.yaml"})
        start_attempted = True
        code, started = cli("start", config_arg=True)
        # Recover the durable PID/create-time record before evaluating the CLI
        # response. Output corruption must not strand a successfully started child.
        try:
            state_path, original_bytes, original_state = discover_owned_record(instance_runtime)
            report["process_record_recovery"] = {"recovered": True, "state_path": str(state_path),
                "pid": original_state["pid"], "create_time": original_state["create_time"],
                "state_sha256": hashlib.sha256(original_bytes).hexdigest()}
        except (OSError, ValueError, TypeError):
            report["process_record_recovery"] = {"recovered": False}
        check("single_cli_command_starts_target", code == 0 and started.get("ok") is True and started.get("phase") == "ready", started)
        check("durable_process_record_recovered_before_response_checks", original_state is not None)
        instance = started["instance_id"]
        check("cli_response_matches_discovered_owned_record", instance == original_state["instance_id"]
            and Path(started["state_path"]).resolve() == state_path.resolve() and started["pid"] == original_state["pid"])
        proc = psutil.Process(started["pid"])
        with proc.oneshot():
            independent_process = {"pid": proc.pid, "create_time": proc.create_time(), "argv": proc.cmdline(),
                "exe": proc.exe(), "working_directory": proc.cwd()}
        write(evidence / "independent_process.json", independent_process)
        check("pid_creation_time_command_and_cwd_match_os", independent_process["pid"] == original_state["pid"]
            and abs(independent_process["create_time"] - original_state["create_time"]) < 0.0001
            and independent_process["argv"] == original_state["argv"]
            and Path(independent_process["working_directory"]).resolve() == Path(original_state["working_directory"]).resolve(), independent_process)
        actual_ports = tcp_listeners(original_state["port"])
        write(evidence / "independent_listeners.json", actual_ports)
        check("os_listener_owned_by_this_pid_and_loopback", bool(actual_ports) and all(
            p["pid"] == started["pid"] and p["address"] == "127.0.0.1" for p in actual_ports), actual_ports)
        connection = http.client.HTTPConnection("127.0.0.1", original_state["port"], timeout=3)
        try:
            connection.request("GET", "/health")
            response = connection.getresponse()
            body = json.loads(response.read(4097).decode("utf-8"))
            observed_health = {"status": response.status, "body": body, "at": now()}
        finally:
            connection.close()
        write(evidence / "independent_health.json", observed_health)
        check("health_binds_actual_instance_pid_target_and_initialization", observed_health["status"] == 200 and body == {
            "status": "ready", "instance_id": instance, "target_ref": original_state["target_ref"],
            "pid": started["pid"], "initialized": True}, observed_health)
        code, status = cli("status", instance=instance)
        check("status_rechecks_live_owned_instance", code == 0 and status.get("owned_process_alive") is True and status.get("phase") == "ready")

        # A health response from the correct process is still rejected when the
        # expected per-start identity is wrong. No target code is changed.
        try:
            health_observation({**original_state, "instance_id": str(uuid4())})
            wrong_health_denied = False
        except LifecycleError as exc:
            wrong_health_denied = exc.code == "HEALTH_INSTANCE_MISMATCH"
        check("healthy_wrong_instance_identity_rejected", wrong_health_denied)
        code, occupied = cli("start", runtime=evidence / "occupied-port-attempt", config_arg=True)
        check("occupied_port_rejected_without_adopting_existing_health", code == 2 and occupied.get("ok") is False
            and occupied.get("error") == "PORT_ALREADY_IN_USE" and original_alive(proc.pid, original_state["create_time"]), occupied)

        # Deliberately alter only the test runtime record. A stale PID creation
        # time may not authorize termination of the real owned process.
        altered = {**original_state, "create_time": original_state["create_time"] - 10}
        write(state_path, altered)
        try:
            code, stale = cli("stop", instance=instance)
            check("stale_creation_time_cannot_stop_live_process", code == 2 and stale.get("error") == "PROCESS_OWNERSHIP_MISMATCH"
                and original_alive(proc.pid, original_state["create_time"]), stale)
        finally:
            state_path.write_bytes(original_bytes)

        # The foreign test process has a different command identity and never
        # listens on the target port. Even an actual current PID must not suffice.
        foreign_log = (evidence / "foreign-fixture.log").open("w", encoding="utf-8")
        try:
            foreign = subprocess.Popen([sys.executable, "-B", str(Path(__file__).resolve()), "--idle-fixture"],
                cwd=ROOT, stdin=subprocess.DEVNULL, stdout=foreign_log, stderr=subprocess.STDOUT,
                **({"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}))
        finally:
            foreign_log.close()
        foreign_created = psutil.Process(foreign.pid).create_time()
        write(state_path, {**original_state, "pid": foreign.pid, "create_time": foreign_created})
        try:
            code, foreign_stop = cli("stop", instance=instance)
            check("foreign_pid_not_killed_by_forged_process_record", code == 2 and foreign_stop.get("error") == "PROCESS_OWNERSHIP_MISMATCH"
                and foreign.poll() is None, foreign_stop)
        finally:
            state_path.write_bytes(original_bytes)
            stop_foreign_fixture(foreign, report, "negative_fixture_finally")
            foreign = None

        code, stopped = cli("stop", instance=instance)
        stop_confirmed = code == 0 and stopped.get("ok") is True
        stop_confirmed = stop_confirmed and stopped.get("original_process_absent") is True \
            and stopped.get("original_listener_absent") is True \
            and stopped.get("all_port_listeners_absent") is True \
            and not original_alive(proc.pid, original_state["create_time"]) and not tcp_listeners(original_state["port"])
        record_cleanup(report, "target", "stop_and_verify", stop_confirmed,
            source="main_stop", observation={"exit_code": code, "response": stopped})
        check("stop_confirms_original_process_and_listener_absent", stop_confirmed, stopped)
        code, not_running = cli("status", instance=instance)
        check("status_after_stop_observes_not_running", code == 0 and not_running.get("owned_process_alive") is False
            and not_running.get("phase") == "not_running", not_running)
        code, replayed_stop = cli("stop", instance=instance)
        record_cleanup(report, "target", "repeat_stop", code == 0 and replayed_stop.get("original_process_absent") is True
            and replayed_stop.get("original_listener_absent") is True,
            source="repeated_stop", observation={"exit_code": code, "response": replayed_stop})
        check("repeated_stop_does_not_affect_other_processes", code == 0 and replayed_stop.get("original_process_absent") is True)
        check("platform_complete_file_set_and_sha_unchanged_after_run", release_matches(platform_root, baseline))
        report["passed"] = True
    except Exception as exc:
        report["failure"] = {"type": type(exc).__name__, "code": getattr(exc, "code", "D1_VERIFICATION_FAILED")}
    finally:
        if start_attempted and original_state is None:
            try:
                state_path, original_bytes, original_state = discover_owned_record(instance_runtime)
                report["process_record_recovery"] = {"recovered": True, "during_cleanup": True,
                    "state_path": str(state_path), "pid": original_state["pid"],
                    "create_time": original_state["create_time"],
                    "state_sha256": hashlib.sha256(original_bytes).hexdigest()}
            except (OSError, ValueError, TypeError):
                record_cleanup(report, "target", "recover_owned_record", False,
                    source="acceptance_finally", observation={"reason": "OWNED_PROCESS_RECORD_UNAVAILABLE"})
        if state_path is not None and original_bytes is not None and original_state is not None:
            try:
                alive_before = original_alive(original_state["pid"], original_state["create_time"])
                cleanup_exit = None
                if alive_before:
                    state_path.write_bytes(original_bytes)
                    cleanup_exit, _ = cli("stop", instance=original_state["instance_id"])
                alive_after = original_alive(original_state["pid"], original_state["create_time"])
                original_listeners = [entry for entry in tcp_listeners(original_state["port"])
                    if entry["pid"] == original_state["pid"]]
                cleanup_observation = {
                    "pid": original_state["pid"], "create_time": original_state["create_time"],
                    "original_alive_before_cleanup": alive_before, "stop_cli_exit_code": cleanup_exit,
                    "original_alive_after_cleanup": alive_after, "original_listeners_after_cleanup": original_listeners}
                record_cleanup(report, "target", "stop_or_verify_absent", not alive_after and not original_listeners,
                    source="acceptance_finally", observation=cleanup_observation)
            except Exception as exc:
                record_cleanup(report, "target", "stop_or_verify_absent", False,
                    source="acceptance_finally", observation={"pid": original_state["pid"],
                    "create_time": original_state["create_time"], "error_type": type(exc).__name__})
        if not start_attempted:
            record_cleanup(report, "target", "not_started", True,
                source="acceptance_finally", observation={"start_attempted": False})
        if foreign is not None:
            try:
                stop_foreign_fixture(foreign, report, "acceptance_finally")
            except Exception:
                pass  # The failed attempt is retained by stop_foreign_fixture.
        report.update(finished_at=now())
        if not report["cleanup"]["confirmed"]:
            report["passed"] = False
        write(evidence / "result.json", report)
        write(args.runtime_root.resolve() / "d1_acceptance_latest.json", report)
    print(json.dumps({"passed": report["passed"], "checks_passed": sum(x["passed"] for x in report["checks"]),
        "checks_total": len(report["checks"]), "cleanup": report["cleanup"],
        "evidence_directory": str(evidence), "failure": report.get("failure")}, ensure_ascii=False))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    if sys.argv[1:] == ["--idle-fixture"]:
        # Only a controlled negative-test child; no listener, files or commands.
        time.sleep(60)
        raise SystemExit(0)
    raise SystemExit(main())
