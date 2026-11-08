# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Check the registered D10 console lifecycle and persistent product data.

Only the registered 18769 console and its independent 15439 PostgreSQL are
managed. Refuse to stop the database while the temporary 18770 engineering
listener exists. No target drivers, security experiments or data deletion.
"""
from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
import getpass
import json
from pathlib import Path
import socket
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from product_console import __version__
from product_console.__main__ import ConsoleLifecycle
from product_console.environment import Environment
from product_console.store import Store, canonical


ENGINEERING_WORKSPACE = "d10-browser-engineering"
TABLES = {
    "subjects": "id", "sources": "id", "history": "id",
    "associations": "subject_id,record_id", "product_plans": "id",
    "product_plan_revisions": "plan_id,revision", "product_plan_reviews": "id",
}


def utc():
    return datetime.now(timezone.utc).isoformat()


def available(port):
    with socket.socket() as probe:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        probe.bind(("127.0.0.1", port))


def snapshot(base, workspace):
    result = {}
    store = Store(base.connection, workspace, base.actor)
    with store.connect() as db:
        for table, order in TABLES.items():
            # Table and order names are fixed in this tool, not request input.
            rows = db.execute("SELECT * FROM " + table + " WHERE workspace=%s ORDER BY " + order,
                              (workspace,)).fetchall()
            result[table] = {"count": len(rows), "sha256": sha256(canonical(rows).encode()).hexdigest()}
    return result


def main():
    started, wall = utc(), time.monotonic()
    batch = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    directory = ROOT / "runtime/d10/lifecycle-checks" / batch
    directory.mkdir(parents=True, exist_ok=False)
    result = {"schema": "d10-lifecycle-checks/v1", "version": __version__,
              "batch": batch, "started_at": started, "passed": False, "phases": [],
              "production_plans_expected": 0, "engineering_workspace": ENGINEERING_WORKSPACE,
              "new_target_runs": 0, "new_security_experiments": 0, "human_active_time": "unknown"}
    try:
        available(18770)
        result["temporary_engineering_listener_absent_before_stop"] = True
        lifecycle = ConsoleLifecycle(ROOT)
        before_status = lifecycle.status()
        if before_status["http"]["state"] != "running" or before_status["database"]["state"] != "running":
            raise AssertionError("registered console and database must be running before this check")
        old_http_owner = lifecycle.read_owner()
        old_database_owner = json.loads((ROOT / "runtime/d9/postgres-owner.json").read_text(encoding="utf-8"))
        base = Store.from_root(ROOT, getpass.getuser() + " / D10 lifecycle observation")
        before = {"production": snapshot(base, base.workspace),
                  "engineering": snapshot(base, ENGINEERING_WORKSPACE)}
        result["before_status"], result["before"] = before_status, before
        expected = {"subjects":5, "sources":8, "history":16, "associations":16,
                    "product_plans":0, "product_plan_revisions":0, "product_plan_reviews":0}
        if any(before["production"][table]["count"] != count for table, count in expected.items()):
            raise AssertionError("production product counts differ from the approved historical catalogue")
        engineering = before["engineering"]
        if [engineering[table]["count"] for table in ("product_plans", "product_plan_revisions", "product_plan_reviews")] != [1,2,1]:
            raise AssertionError("browser engineering plan fixture is not one head/two revisions/one review")
        for index, action in enumerate(("stop", "status", "start", "status"), 1):
            phase_start = utc()
            completed = subprocess.run([sys.executable, "-X", "utf8", "-B", "-m", "product_console", action],
                                       cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True,
                                       creationflags=subprocess.CREATE_NO_WINDOW, timeout=50)
            stdout_name, stderr_name = f"{index:02d}-{action}.stdout.log", f"{index:02d}-{action}.stderr.log"
            (directory / stdout_name).write_bytes(completed.stdout)
            (directory / stderr_name).write_bytes(completed.stderr)
            receipt = json.loads(completed.stdout.decode("utf-8"))
            phase = {"action": action, "started_at": phase_start, "finished_at": utc(),
                     "returncode": completed.returncode, "receipt": receipt,
                     "stdout": stdout_name, "stderr": stderr_name}
            result["phases"].append(phase)
            if completed.returncode or receipt.get("ok") is not True:
                raise AssertionError("lifecycle phase failed: " + action)
            expected_state = "stopped" if index <= 2 else "running"
            if receipt["database"]["state"] != expected_state or receipt["http"]["state"] != expected_state:
                raise AssertionError("actual lifecycle state did not match phase: " + action)
            if index == 2:
                result["stopped_processes"] = {
                    "http_absent": Environment.process_absent(old_http_owner["server"]),
                    "launcher_absent": Environment.process_absent(old_http_owner["launcher"]),
                    "postmaster_absent": Environment.process_absent(old_database_owner),
                }
                if not all(result["stopped_processes"].values()):
                    raise AssertionError("an original registered process remains present")
                available(18769)
                available(15439)
                result["stopped_ports_free"] = {"18769":True, "15439":True}
                journal = lifecycle.verify_exit_journal(old_http_owner)
                journal_path = ROOT / "runtime/d9/http-exits" / (old_http_owner["instance_id"] + ".json")
                result["exit_journal"] = json.loads(journal_path.read_text(encoding="utf-8"))
                result["exit_journal_path"] = journal_path.relative_to(ROOT).as_posix()
                if not result["exit_journal"].get("requests_drained") or result["exit_journal"].get("active_requests") != 0:
                    raise AssertionError("original HTTP requests did not drain")
                alias_path = ROOT / "runtime/d9/windows-path-alias.json"
                if alias_path.exists():
                    alias = json.loads(alias_path.read_text(encoding="utf-8"))
                    result["stopped_alias"] = {"active":alias.get("active"), "alias":alias.get("alias"),
                                                "alias_exists":Path(alias["alias"]).exists()}
                    if alias.get("active") or Path(alias["alias"]).exists():
                        raise AssertionError("D9-owned ASCII alias was not released")
                result["data_directory_preserved"] = (ROOT / "runtime/d9/postgres/PG_VERSION").is_file()
        after = {"production":snapshot(base, base.workspace), "engineering":snapshot(base, ENGINEERING_WORKSPACE)}
        result["after"] = after
        result["data_identical"] = before == after
        if not result["data_identical"]:
            raise AssertionError("product data changed across the complete service/database restart")
        final_status = lifecycle.status()
        result["final_state"] = final_status
        result["old_and_new_http_differ"] = before_status["http"]["pid"] != final_status["http"]["pid"]
        result["old_and_new_postmaster_differ"] = before_status["database"]["pid"] != final_status["database"]["pid"]
        result["passed"] = result["old_and_new_http_differ"] and result["old_and_new_postmaster_differ"]
    except Exception as exc:
        result["error"] = type(exc).__name__ + ": " + str(exc)
        result["unknown_responsibility_retained"] = True
    result.update(finished_at=utc(), machine_seconds=round(time.monotonic()-wall,6))
    path = directory / "result.json"
    path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"passed":result["passed"], "result":str(path), "error":result.get("error"),
                      "final_preview_running":result.get("final_state",{}).get("http",{}).get("state")=="running"}, ensure_ascii=False))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
