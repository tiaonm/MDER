# 复核／评价新表的显式准备入口；默认说明模式不建表，实际准备先留私有备份。
"""Explicit Stage 6 schema preparation with private backup; never on GET."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import uuid
import psycopg
from ..environment import read_credentials


# 备份命令成功且有非空制品后才改schema；回执明确备份未作恢复演练，不把有dump称可恢复保证。
# 事务内核列类型、主键及权限，旧表不在此迁移；失败不伪造prepared回执。
def prepare(root):
    root = Path(root).resolve()
    folder = root / "runtime/d28/private/schema" / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8])
    folder.mkdir(parents=True, exist_ok=False)
    settings = read_credentials(root)["admin"]
    backup = folder / "database-before.dump"
    env = {**os.environ, "PGPASSWORD": settings["password"], "PGCLIENTENCODING": "UTF8"}
    try:
        result = subprocess.run([str(root / "tools/postgres16/pgsql/bin/pg_dump.exe"), "--host", settings["host"],
            "--port", str(settings["port"]), "--username", settings["user"], "--dbname", settings["dbname"],
            "--format=custom", "--no-password", "--file", str(backup)], env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    finally:
        env.pop("PGPASSWORD", None)
    if result.returncode or not backup.is_file() or not backup.stat().st_size:
        raise RuntimeError("ASSESSMENT_BACKUP_FAILED_NO_SCHEMA_CHANGE")
    receipt = {"schema": "security-assessment-prepare/v1", "backup": backup.relative_to(root).as_posix(),
               "backup_sha256": hashlib.sha256(backup.read_bytes()).hexdigest(), "backup_bytes": backup.stat().st_size,
               "backup_restore_verified": False, "old_tables_changed": False, "prepared": False}
    with (folder / "before.json").open("x", encoding="utf-8") as stream:
        json.dump(receipt, stream, indent=2)
    with psycopg.connect(**settings, connect_timeout=5) as db:
        db.execute("SET LOCAL lock_timeout='5s'")
        db.execute("SET LOCAL statement_timeout='15s'")
        db.execute("SELECT pg_advisory_xact_lock(hashtextextended('security.assessments.schema.v1',0))")
        db.execute("""CREATE TABLE IF NOT EXISTS d9_product.security_assessments (
            workspace text NOT NULL, kind text NOT NULL CHECK(kind IN ('review','evaluation')),
            id text NOT NULL, payload jsonb NOT NULL, payload_sha256 text NOT NULL,
            created_at text NOT NULL, PRIMARY KEY(workspace,kind,id))""")
        columns = dict(db.execute("SELECT column_name,data_type FROM information_schema.columns WHERE table_schema='d9_product' AND table_name='security_assessments'").fetchall())
        expected = {"workspace": "text", "kind": "text", "id": "text", "payload": "jsonb", "payload_sha256": "text", "created_at": "text"}
        if columns != expected:
            raise RuntimeError("ASSESSMENT_SCHEMA_CONFLICT")
        key = db.execute("""SELECT array_agg(a.attname::text ORDER BY k.ord) FROM pg_constraint c
            JOIN LATERAL unnest(c.conkey) WITH ORDINALITY k(attnum,ord) ON true
            JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.attnum
            WHERE c.conrelid='d9_product.security_assessments'::regclass AND c.contype='p'""").fetchone()[0]
        if key != ["workspace", "kind", "id"]:
            raise RuntimeError("ASSESSMENT_PRIMARY_KEY_CONFLICT")
        db.execute("REVOKE UPDATE,DELETE,TRUNCATE ON d9_product.security_assessments FROM d9_console")
        db.execute("GRANT SELECT,INSERT ON d9_product.security_assessments TO d9_console")
    receipt["prepared"] = True
    with (folder / "result.json").open("x", encoding="utf-8") as stream:
        json.dump(receipt, stream, indent=2)
    return {"prepared": True, "receipt": (folder / "result.json").relative_to(root).as_posix(), "old_tables_changed": False}


# 只有显式--execute才调用准备，错误只投影受限诊断，不输出连接凭据。
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    from workspace_layout import workspace_root
    parser.add_argument("--root", type=Path, default=workspace_root(__file__))
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()
    if not args.execute:
        print(json.dumps({"prepared": False, "requires_explicit_execution": True}))
        return 0
    try:
        print(json.dumps(prepare(args.root)))
        return 0
    except Exception as exc:
        message = str(exc) if isinstance(exc, RuntimeError) and str(exc).startswith("ASSESSMENT_") else type(exc).__name__
        print(json.dumps({"prepared": False, "error": message}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
