# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D11 product-reference persistence across the registered local lifecycle.

Run only after the temporary engineering UI has stopped. This tool refuses a
live 18770 listener and manages only the saved 18769 console/15439 database.
It never executes target drivers, changes product records, or deletes data.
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

from psycopg import sql

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from product_console import __version__
from product_console.__main__ import ConsoleLifecycle
from product_console.environment import Environment
from product_console.store import Store, canonical


TABLES = (
    "subjects", "sources", "history", "associations", "product_plans",
    "product_plan_revisions", "product_plan_reviews", "product_plan_reference_sets",
)
ENGINEERING_WORKSPACES = {"d10_engineering":"d10-browser-engineering",
                          "d11_engineering":"d11-browser-engineering"}


def utc():
    return datetime.now(timezone.utc).isoformat()


def available(port):
    with socket.socket() as probe:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        probe.bind(("127.0.0.1", port))


def snapshots(base):
    """One read-only repeatable-read transaction for all three workspaces."""
    workspaces = {"production":base.workspace, **ENGINEERING_WORKSPACES}
    result = {name:{} for name in workspaces}
    with base.connect() as db:
        db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        for name, workspace in workspaces.items():
            for table in TABLES:
                rows = db.execute(sql.SQL("SELECT * FROM {} WHERE workspace=%s").format(sql.Identifier(table)),
                                  (workspace,)).fetchall()
                # Canonical row ordering avoids relying on a newly added
                # table's key names while fixing the full persisted row bytes.
                rows = sorted(rows, key=canonical)
                result[name][table] = {"count":len(rows), "sha256":sha256(canonical(rows).encode()).hexdigest()}
    return result


def assert_initial_counts(value):
    expected = dict(zip(TABLES, (5,8,16,16,0,0,0,0)))
    if any(value["production"][table]["count"] != count for table,count in expected.items()):
        raise AssertionError("production must remain 5/8/16/16/0/0/0/0")
    d10 = value["d10_engineering"]
    if [d10[table]["count"] for table in TABLES[4:]] != [1,2,1,0]:
        raise AssertionError("D10 engineering plan/revision/review/reference counts changed")
    d11 = value["d11_engineering"]
    if d11["product_plans"]["count"] < 2 or d11["product_plan_reference_sets"]["count"] < 1:
        raise AssertionError("D11 browser engineering needs at least two plans and one saved reference set")


def run_phase(directory, action, ordinal, phases):
    started = utc()
    completed = subprocess.run([sys.executable,"-X","utf8","-B","-m","product_console",action],
                               cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True,
                               creationflags=subprocess.CREATE_NO_WINDOW, timeout=50)
    outname, errname = f"{ordinal:02d}-{action}.stdout.log", f"{ordinal:02d}-{action}.stderr.log"
    (directory/outname).write_bytes(completed.stdout)
    (directory/errname).write_bytes(completed.stderr)
    phase = {"action":action, "started_at":started, "finished_at":utc(),
             "returncode":completed.returncode, "stdout":outname, "stderr":errname}
    phases.append(phase)
    phase["receipt"] = json.loads(completed.stdout.decode("utf-8"))
    if completed.returncode or phase["receipt"].get("ok") is not True:
        raise AssertionError("registered lifecycle phase failed: "+action)
    return phase["receipt"]


def main():
    started, wall = utc(), time.monotonic()
    batch = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")+"-"+uuid.uuid4().hex[:8]
    directory = ROOT/"runtime/d11/lifecycle-checks"/batch
    directory.mkdir(parents=True,exist_ok=False)
    result = {"schema":"d11-lifecycle-checks/v1", "version":__version__, "batch":batch,
              "started_at":started, "passed":False, "phases":[],
              "engineering_workspaces":ENGINEERING_WORKSPACES, "snapshot_tables":list(TABLES),
              "production_plans_expected":0, "production_references_expected":0,
              "new_target_runs":0, "new_security_experiments":0, "human_active_time":"unknown"}
    try:
        if __version__ != "0.3.0rc1":
            raise AssertionError("D11 lifecycle requires the explicitly selected 0.3.0rc1 candidate")
        available(18770)
        result["temporary_engineering_listener_absent_before_stop"] = True
        lifecycle = ConsoleLifecycle(ROOT)
        before_status = lifecycle.status()
        result["before_status"] = before_status
        if before_status["http"]["state"] != "running" or before_status["database"]["state"] != "running":
            raise AssertionError("registered console and independent database must already be running")
        old_http = lifecycle.read_owner()
        old_database = json.loads((ROOT/"runtime/d9/postgres-owner.json").read_text(encoding="utf-8"))
        base = Store.from_root(ROOT,getpass.getuser()+" / D11 lifecycle observation")
        before = snapshots(base)
        result["before"] = before
        assert_initial_counts(before)
        for index,action in enumerate(("stop","status","start","status"),1):
            receipt = run_phase(directory,action,index,result["phases"])
            expected_state = "stopped" if index <= 2 else "running"
            if receipt["database"]["state"] != expected_state or receipt["http"]["state"] != expected_state:
                raise AssertionError("actual lifecycle state does not match phase: "+action)
            if receipt.get("execution_enabled") is not False:
                raise AssertionError("execution must remain disabled in each lifecycle receipt")
            if index == 2:
                result["stopped_processes"] = {
                    "http_absent":Environment.process_absent(old_http["server"]),
                    "launcher_absent":Environment.process_absent(old_http["launcher"]),
                    "postmaster_absent":Environment.process_absent(old_database)}
                if not all(result["stopped_processes"].values()):
                    raise AssertionError("an original registered process is still present")
                available(18769)
                available(15439)
                result["stopped_ports_free"] = {"18769":True,"15439":True}
                lifecycle.verify_exit_journal(old_http)
                journal_path = ROOT/"runtime/d9/http-exits"/(old_http["instance_id"]+".json")
                journal = json.loads(journal_path.read_text(encoding="utf-8"))
                result["exit_journal"], result["exit_journal_path"] = journal,journal_path.relative_to(ROOT).as_posix()
                if (journal.get("requests_drained") is not True or journal.get("active_requests") != 0
                        or journal.get("listener_closed") is not True):
                    raise AssertionError("original HTTP drain/listener close is not confirmed")
                alias_path = ROOT/"runtime/d9/windows-path-alias.json"
                if alias_path.exists():
                    alias = json.loads(alias_path.read_text(encoding="utf-8"))
                    result["stopped_alias"] = {"active":alias.get("active"), "alias":alias.get("alias"),
                                               "alias_exists":Path(alias["alias"]).exists()}
                    if alias.get("active") or Path(alias["alias"]).exists():
                        raise AssertionError("the registered ASCII path alias was not released")
                result["data_directory_preserved"] = (ROOT/"runtime/d9/postgres/PG_VERSION").is_file()
                if result["data_directory_preserved"] is not True:
                    raise AssertionError("independent database data directory is not preserved")
        after = snapshots(base)
        result["after"] = after
        result["data_identical"] = before == after
        if not result["data_identical"]:
            raise AssertionError("persisted rows changed across the registered complete lifecycle")
        final = lifecycle.status()
        result["final_state"] = final
        result["old_and_new_http_differ"] = before_status["http"]["pid"] != final["http"]["pid"]
        result["old_and_new_postmaster_differ"] = before_status["database"]["pid"] != final["database"]["pid"]
        result["passed"] = result["old_and_new_http_differ"] and result["old_and_new_postmaster_differ"]
    except Exception as exc:
        result["error"] = type(exc).__name__+": "+str(exc)
        result["unknown_responsibility_retained"] = True
    result.update(finished_at=utc(),machine_seconds=round(time.monotonic()-wall,6))
    path = directory/"result.json"
    path.write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    print(json.dumps({"passed":result["passed"], "result":str(path), "error":result.get("error"),
                      "final_preview_running":result.get("final_state",{}).get("http",{}).get("state")=="running"},ensure_ascii=False))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
