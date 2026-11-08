# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Exercise owned D2 stop/start/stop without changing business data."""
from __future__ import annotations
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from uuid import uuid4

import psutil
import psycopg

ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "runtime/d2"
DATA = RUNTIME / "postgres"
ARTIFACTS = RUNTIME / "database_lifecycle" / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8])


def now():
    return datetime.now(timezone.utc).isoformat()


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8")


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")).hexdigest()


def snapshot():
    config = json.loads((RUNTIME / "control-secrets/db.json").read_text(encoding="utf-8"))
    with psycopg.connect(**config["admin"]) as db:
        directory = db.execute("SHOW data_directory").fetchone()[0]
        if not Path(directory).samefile(DATA):
            raise RuntimeError("DATABASE_DIRECTORY_OWNERSHIP_MISMATCH")
        start_time = str(db.execute("SELECT pg_postmaster_start_time()").fetchone()[0])
    with psycopg.connect(**config["control"]) as db:
        kinds = dict(db.execute("SELECT kind,count(*) FROM d2.entities GROUP BY kind ORDER BY kind").fetchall())
        rows = db.execute("SELECT kind,id::text,body,version FROM d2.entities ORDER BY kind,id").fetchall()
        references = db.execute("SELECT run_id::text,observation_id::text,reference FROM d2.observation_index ORDER BY run_id").fetchall()
        reservations = db.execute("SELECT run_id::text,level,unit,amount,used,settled FROM d2.reservations ORDER BY run_id,level,unit").fetchall()
        locks = db.execute("SELECT resource_key,run_id::text,quarantined FROM d2.target_locks ORDER BY resource_key").fetchall()
        reserved = db.execute("SELECT coalesce(sum(reserved),0) FROM d2.accounts").fetchone()[0]
        unsettled = db.execute("SELECT count(*) FROM d2.reservations WHERE NOT settled").fetchone()[0]
    pid = int((DATA / "postmaster.pid").read_text().splitlines()[0])
    process = psutil.Process(pid)
    if not Path(process.exe()).samefile(ROOT / "tools/postgres16/pgsql/bin/postgres.exe"):
        raise RuntimeError("DATABASE_PROCESS_OWNERSHIP_MISMATCH")
    return {"recorded_at":now(),"pid":pid,"create_time":process.create_time(),"postmaster_start_time":start_time,
        "exe":process.exe(),"argv":process.cmdline(),"data_directory_samefile":True,
        "runs":kinds.get("Run",0),"observations":kinds.get("Observation",0),"artifacts":kinds.get("Artifact",0),
        "committed_observation_index_count":len(references),"target_locks":len(locks),"reserved_total":int(reserved),
        "unsettled_reservations":unsettled,"entity_rows_sha256":digest(rows),
        "observation_index_sha256":digest(references),"reservation_rows_sha256":digest(reservations),
        "target_lock_rows_sha256":digest(locks)}


def absent(original):
    same_process = False
    try:
        same_process = abs(psutil.Process(original["pid"]).create_time() - original["create_time"]) < 0.0001
    except psutil.NoSuchProcess:
        pass
    listeners = [{"pid":c.pid,"host":c.laddr.ip,"port":c.laddr.port}
        for c in psutil.net_connections(kind="tcp")
        if c.status == psutil.CONN_LISTEN and c.laddr and c.laddr.port == 15432]
    alias = json.loads((RUNTIME / "windows-path-alias.json").read_text(encoding="utf-8"))
    return {"original_pid":original["pid"],"original_process_absent":not same_process,
        "listeners":listeners,"postmaster_pid_file_absent":not (DATA / "postmaster.pid").exists(),
        "own_alias_removed":alias.get("active") is False and not Path(alias["alias"]).exists(),
        "cluster_directory_retained":DATA.is_dir() and (DATA / "PG_VERSION").read_text().strip() == "16"}


def run_setup(action, prefix):
    stdout, stderr = ARTIFACTS / (prefix + ".stdout.log"), ARTIFACTS / (prefix + ".stderr.log")
    with stdout.open("wb") as output, stderr.open("wb") as error:
        result = subprocess.run([sys._base_executable, "-B", str(working_path(ROOT, 'verification/setup_d2_environment.py')), action],
            cwd=ROOT, stdin=subprocess.DEVNULL, stdout=output, stderr=error,
            env={**os.environ,"PYTHONIOENCODING":"utf-8","PYTHONDONTWRITEBYTECODE":"1"},
            creationflags=subprocess.CREATE_NO_WINDOW, timeout=45)
    files = []
    for path in [stdout,stderr,RUNTIME / "pg_ctl-command.log",RUNTIME / ("pg_ctl-"+action+".log"),RUNTIME / "windows-path-alias.json"]:
        if path.exists():
            copy = ARTIFACTS / (prefix + "-" + path.name)
            if path != copy:
                copy.write_bytes(path.read_bytes())
            files.append({"path":str(copy),"sha256":hashlib.sha256(copy.read_bytes()).hexdigest(),"bytes":copy.stat().st_size})
    return {"action":action,"recorded_at":now(),"exit_code":result.returncode,"artifacts":files}


def confirmed(observed):
    return observed["original_process_absent"] and not observed["listeners"] and observed["postmaster_pid_file_absent"] \
        and observed["own_alias_removed"] and observed["cluster_directory_retained"]


def main():
    ARTIFACTS.mkdir(parents=True, exist_ok=False)
    report = {"kind":"d2_database_lifecycle_checks","started_at":now(),"passed":False,"steps":[],
        "evidence_directory":str(ARTIFACTS),"cleanup":{"attempts":[],"confirmed":False}}
    active = None
    restart_attempted = False
    try:
        before = snapshot()
        report["before"] = before
        active = before
        if (before["runs"],before["observations"],before["artifacts"]) != (6,6,24):
            raise RuntimeError("EXPECTED_FINAL_BUSINESS_COUNTS_MISMATCH")
        first = run_setup("stop","01-stop")
        first["observation"] = absent(before)
        first["passed"] = first["exit_code"] == 0 and confirmed(first["observation"])
        report["steps"].append(first)
        report["cleanup"]["attempts"].append({"resource":"database_cluster","action":"owned_stop_and_remove_alias",
            "at":first["recorded_at"],"source":"01-stop","confirmed":first["passed"],"observation":first["observation"]})
        if not first["passed"]:
            raise RuntimeError("FIRST_DATABASE_STOP_NOT_CONFIRMED")
        active = None
        restart_attempted = True
        started = run_setup("start","02-start")
        after = snapshot()
        active = after
        started["observation"] = after
        comparisons = ["runs","observations","artifacts","committed_observation_index_count","target_locks", "reserved_total", "unsettled_reservations", "entity_rows_sha256", "observation_index_sha256", "reservation_rows_sha256", "target_lock_rows_sha256"]
        started["business_records_unchanged"] = all(before[key] == after[key] for key in comparisons)
        started["new_postmaster_instance"] = before["pid"] != after["pid"] or before["create_time"] != after["create_time"]
        started["passed"] = started["exit_code"] == 0 and started["business_records_unchanged"] and started["new_postmaster_instance"]
        report["steps"].append(started)
        report["cleanup"]["attempts"].append({"resource":"database_cluster","action":"database_reopened_for_persistence_check",
            "at":started["recorded_at"],"source":"02-start","confirmed":False,"observation":{"running":True,"pid":after["pid"]}})
        if not started["passed"]:
            raise RuntimeError("DATABASE_RESTART_PERSISTENCE_MISMATCH")
        final = run_setup("stop","03-stop")
        final["observation"] = absent(after)
        final["passed"] = final["exit_code"] == 0 and confirmed(final["observation"])
        report["steps"].append(final)
        report["cleanup"]["attempts"].append({"resource":"database_cluster","action":"owned_stop_and_remove_alias",
            "at":final["recorded_at"],"source":"03-stop","confirmed":final["passed"],"observation":final["observation"]})
        if not final["passed"]:
            raise RuntimeError("FINAL_DATABASE_STOP_NOT_CONFIRMED")
        active = None
        report["cleanup"]["confirmed"] = True
        report["passed"] = True
    except Exception as exc:
        report["failure"] = {"type":type(exc).__name__,"code":str(exc) if isinstance(exc,RuntimeError) else "DATABASE_LIFECYCLE_FAILED"}
    finally:
        if restart_attempted and active is None and not report["passed"]:
            # A corrupt SQL response must not hide a database started just above.
            # Recover only this cluster's durable postmaster record; never infer
            # ownership from a process found by port.
            try:
                pid = int((DATA / "postmaster.pid").read_text().splitlines()[0])
                process = psutil.Process(pid)
                if not Path(process.exe()).samefile(ROOT / "tools/postgres16/pgsql/bin/postgres.exe"):
                    raise RuntimeError("DATABASE_PROCESS_OWNERSHIP_MISMATCH")
                active = {"pid":pid,"create_time":process.create_time()}
            except Exception as exc:
                report["cleanup"]["attempts"].append({"resource":"database_cluster","action":"recover_owned_postmaster_record",
                    "at":now(),"source":"lifecycle_finally","confirmed":False,"observation":{"error_type":type(exc).__name__}})
        if active is not None:
            try:
                recovery = run_setup("stop","04-recovery-stop")
                observation = absent(active)
                cleaned = recovery["exit_code"] == 0 and confirmed(observation)
                report["steps"].append({**recovery,"observation":observation,"passed":cleaned})
                report["cleanup"]["attempts"].append({"resource":"database_cluster","action":"owned_recovery_stop",
                    "at":now(),"source":"04-recovery-stop","confirmed":cleaned,"observation":observation})
                report["cleanup"]["confirmed"] = cleaned
            except Exception as exc:
                report["cleanup"]["attempts"].append({"resource":"database_cluster","action":"owned_recovery_stop",
                    "at":now(),"source":"04-recovery-stop","confirmed":False,"observation":{"error_type":type(exc).__name__}})
        latest = {item["resource"]:item.get("confirmed") is True for item in report["cleanup"]["attempts"]}
        report["cleanup"]["confirmed"] = bool(latest) and all(latest.values())
        report["finished_at"] = now()
        write(ARTIFACTS / "result.json",report)
        write(RUNTIME / "database_lifecycle_checks.json",report)
    print(json.dumps({"passed":report["passed"],"steps":[{"action":step["action"],"passed":step["passed"]} for step in report["steps"]],
        "cleanup":report["cleanup"],"evidence_directory":str(ARTIFACTS),"failure":report.get("failure")},ensure_ascii=True))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
