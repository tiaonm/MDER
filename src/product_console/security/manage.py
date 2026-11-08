# 安全接入／任务新表的用户显式准备，独立备份与schema核验，不由HTTP启动调用。
"""User-invoked database backup and stage-2 schema preparation.

This module is not imported by HTTP startup. Nothing runs without --execute.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import os
import uuid

import psycopg
from ..environment import read_credentials
from .. import local_projects as lp


# 先取得非空备份并记录摘要，再核新表列／主键和仅追加权限；stage3显式控制任务表准备。
def prepare(root, stage3=False):
    root = Path(root).resolve()
    credentials = read_credentials(root)
    admin = credentials["admin"]
    folder = root / "runtime/d9/private/security-stage2" / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8])
    lp.ordinary(folder)
    folder.mkdir(parents=True, exist_ok=False)
    backup = folder / "database-before.dump"
    environment = {**os.environ, "PGPASSWORD": admin["password"], "PGCLIENTENCODING": "UTF8"}
    command = [str(root / "tools/postgres16/pgsql/bin/pg_dump.exe"), "--host", admin["host"],
               "--port", str(admin["port"]), "--username", admin["user"], "--dbname", admin["dbname"],
               "--format=custom", "--no-password", "--file", str(backup)]
    try:
        result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True,
                                env=environment, timeout=120,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    finally:
        environment.pop("PGPASSWORD", None)
    if result.returncode or not backup.is_file() or backup.stat().st_size == 0:
        raise RuntimeError("SECURITY_BACKUP_NOT_CONFIRMED_SCHEMA_UNCHANGED")
    hasher = hashlib.sha256()
    with backup.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            hasher.update(chunk)
    receipt = {"schema": "security-prepare/v1", "created_at": datetime.now(timezone.utc).isoformat(),
               "backup": backup.relative_to(root).as_posix(), "backup_bytes": backup.stat().st_size,
               "backup_sha256": hasher.hexdigest(), "backup_restore_verified": False,
               "migration_confirmed": False, "target_executions": 0}
    receipt["stage3_requested"] = stage3
    with (folder / "before.json").open("x", encoding="utf-8") as stream:
        json.dump(receipt, stream, ensure_ascii=False, indent=2)
    with psycopg.connect(**admin, connect_timeout=5) as db:
        db.execute("SET LOCAL lock_timeout='5s'")
        db.execute("SET LOCAL statement_timeout='15s'")
        db.execute("SELECT pg_advisory_xact_lock(hashtextextended('security.schema.v1',0))")
        db.execute("""CREATE TABLE IF NOT EXISTS d9_product.security_schema_version (
            id integer PRIMARY KEY CHECK(id=1), version integer NOT NULL CHECK(version=1))""")
        db.execute("""CREATE TABLE IF NOT EXISTS d9_product.security_objects (
            workspace text NOT NULL, kind text NOT NULL CHECK(kind IN ('upload','snapshot','plan')),
            id text NOT NULL, payload jsonb NOT NULL, payload_sha256 text NOT NULL,
            created_at text NOT NULL, PRIMARY KEY(workspace,kind,id))""")
        expected = {"workspace": "text", "kind": "text", "id": "text", "payload": "jsonb",
                    "payload_sha256": "text", "created_at": "text"}
        columns = db.execute("SELECT column_name,data_type FROM information_schema.columns "
                             "WHERE table_schema='d9_product' AND table_name='security_objects'").fetchall()
        if dict(columns) != expected:
            raise RuntimeError("SECURITY_SCHEMA_CONFLICT")
        primary = db.execute("""SELECT array_agg(a.attname::text ORDER BY k.ord)
            FROM pg_constraint c
            JOIN LATERAL unnest(c.conkey) WITH ORDINALITY k(attnum,ord) ON true
            JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.attnum
            WHERE c.conrelid='d9_product.security_objects'::regclass AND c.contype='p'""").fetchone()[0]
        if primary != ["workspace", "kind", "id"]:
            raise RuntimeError("SECURITY_PRIMARY_KEY_CONFLICT")
        row = db.execute("SELECT version FROM d9_product.security_schema_version WHERE id=1").fetchone()
        if row is not None and row[0] != 1:
            raise RuntimeError("SECURITY_VERSION_CONFLICT")
        db.execute("INSERT INTO d9_product.security_schema_version VALUES (1,1) ON CONFLICT(id) DO NOTHING")
        db.execute("GRANT SELECT ON d9_product.security_schema_version TO d9_console")
        db.execute("REVOKE UPDATE,DELETE,TRUNCATE ON d9_product.security_objects FROM d9_console")
        db.execute("GRANT SELECT,INSERT ON d9_product.security_objects TO d9_console")
        if stage3:
            db.execute("""CREATE TABLE IF NOT EXISTS d9_product.security_jobs (
                workspace text NOT NULL, id text NOT NULL, request jsonb NOT NULL,
                request_sha256 text NOT NULL, created_at text NOT NULL,
                PRIMARY KEY(workspace,id))""")
            columns = db.execute("SELECT column_name,data_type FROM information_schema.columns "
                                 "WHERE table_schema='d9_product' AND table_name='security_jobs'").fetchall()
            if dict(columns) != {"workspace": "text", "id": "text", "request": "jsonb", "request_sha256": "text", "created_at": "text"}:
                raise RuntimeError("SECURITY_JOB_SCHEMA_CONFLICT")
            primary = db.execute("""SELECT array_agg(a.attname::text ORDER BY k.ord)
                FROM pg_constraint c
                JOIN LATERAL unnest(c.conkey) WITH ORDINALITY k(attnum,ord) ON true
                JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.attnum
                WHERE c.conrelid='d9_product.security_jobs'::regclass AND c.contype='p'""").fetchone()[0]
            if primary != ["workspace", "id"]:
                raise RuntimeError("SECURITY_JOB_PRIMARY_KEY_CONFLICT")
            db.execute("REVOKE UPDATE,DELETE,TRUNCATE ON d9_product.security_jobs FROM d9_console")
            db.execute("GRANT SELECT,INSERT ON d9_product.security_jobs TO d9_console")
    receipt["migration_confirmed"] = True
    with (folder / "result.json").open("x", encoding="utf-8") as stream:
        json.dump(receipt, stream, ensure_ascii=False, indent=2)
    return {"prepared": True, "receipt": (folder / "result.json").relative_to(root).as_posix(),
            "backup_restore_verified": False, "engine_execution": False, "stage3_prepared": stage3}


# 未带--execute只返回说明，异常不输出数据库凭据、源材料或完整子进程错误。
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["prepare"])
    from workspace_layout import workspace_root
    parser.add_argument("--root", type=Path, default=workspace_root(__file__))
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--stage3", action="store_true")
    args = parser.parse_args()
    if not args.execute:
        print(json.dumps({"prepared": False, "instruction": "由用户在数据库已启动时添加--execute，先备份再新增安全表。"}, ensure_ascii=False))
        return 0
    try:
        print(json.dumps(prepare(args.root, stage3=args.stage3), ensure_ascii=False))
        return 0
    except Exception as exc:
        # Never print database credentials, DSNs, source or subprocess errors.
        safe_code = str(exc) if isinstance(exc, RuntimeError) and str(exc).startswith("SECURITY_") else type(exc).__name__
        print(json.dumps({"prepared": False, "error": safe_code,
                          "message": "准备未确认，请保留私有备份目录；没有自动重建数据库。"}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
