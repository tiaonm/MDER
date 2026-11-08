# 显式管理准备入口，有备份和副作用；本次注释任务没有调用本模块或操作数据库。
"""Explicit independent rule-table preparation with pre-DDL private backups."""
from pathlib import Path
import hashlib
import os
import subprocess
import uuid
import psycopg
from ...environment import read_credentials
from ...store import timestamp
from ..contracts import encoded


# 新文件独占写回执，既有备份／回执不能被覆盖。
def _put(path, value):
    with path.open("xb") as stream:
        stream.write(encoded(value))


# 流式计算备份摘要，避免大数据dump整块进入内存；只返回相对项目根的引用。
def _file_identity(path, root):
    # 数据备份可能较大，逐块算摘要，避免把整个备份读入内存。
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return {
        "path": path.relative_to(root).as_posix(),
        "bytes": path.stat().st_size,
        "sha256": digest.hexdigest(),
    }


# 口令仅置于本次子进程环境，命令行不带口令；超时／失败保回执并阻止后续DDL。
# 备份存在且非空仅证明dump产物已保存，不证明还原经过验证。
def _dump(root, folder, settings, name, options):
    output = folder / (name + ".dump")
    env = {**os.environ, "PGPASSWORD": settings["password"], "PGCLIENTENCODING": "UTF8"}
    argv = [
        str(root / "tools/postgres16/pgsql/bin/pg_dump.exe"),
        "--host", settings["host"],
        "--port", str(settings["port"]),
        "--username", settings["user"],
        "--dbname", settings["dbname"],
        "--format=custom", "--no-password",
        *options, "--file", str(output),
    ]
    try:
        result = subprocess.run(
            argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=120,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except subprocess.TimeoutExpired as exc:
        (folder / (name + ".stdout")).write_bytes(exc.stdout or b"")
        (folder / (name + ".stderr")).write_bytes(exc.stderr or b"")
        _put(folder / (name + "-receipt.json"), {"timed_out": True, "returncode": None})
        raise RuntimeError("RULE_BACKUP_TIMEOUT_NO_CHANGE") from None
    except OSError as exc:
        _put(folder / (name + "-receipt.json"), {"error_type": type(exc).__name__})
        raise RuntimeError("RULE_BACKUP_START_FAILED_NO_CHANGE") from None
    finally:
        # 密钥只传给本次子进程环境，不写日志、命令行或返回回执。
        env.pop("PGPASSWORD", None)
    (folder / (name + ".stdout")).write_bytes(result.stdout)
    (folder / (name + ".stderr")).write_bytes(result.stderr)
    _put(folder / (name + "-receipt.json"), {"returncode": result.returncode, "timed_out": False})
    if result.returncode or not output.is_file() or not output.stat().st_size:
        raise RuntimeError("RULE_BACKUP_FAILED_NO_CHANGE")
    return _file_identity(output, root)


# 需已有产品schema和明确准备授权；先备份旧schema，已有规则表再独立备份数据。
# 核列、主键及只追加权限后才确认；提交后写回执失败仍记录ddl_committed，不冒称未变。
def prepare(root):
    """Call only after explicit preparation approval; never from a GET route."""
    root = Path(root).resolve(strict=True)
    if not (root / "DEVELOPMENT.md").is_file():
        raise RuntimeError("RULE_PREPARE_ROOT_INVALID")
    folder = root / "runtime/d116/private/schema" / uuid.uuid4().hex
    folder.mkdir(parents=True, exist_ok=False)
    settings = read_credentials(root)["admin"]
    receipt = {
        "schema": "security-rule-prepare/1",
        "created_at": timestamp(),
        "folder": folder.relative_to(root).as_posix(),
        "backups": [],
        "restore_tested": False,
        "old_tables_changed": False,
        "prepared": False,
    }
    committed = False
    try:
        with psycopg.connect(**settings, connect_timeout=5) as db:
            db.execute("SET LOCAL lock_timeout='5s'")
            db.execute("SET LOCAL statement_timeout='15s'")
            # 与旧AI准备流程隔离；仅串行化此新表的显式准备，不停止业务服务。
            db.execute("SELECT pg_advisory_xact_lock(hashtextextended('security.rules.schema.v1',0))")
            if db.execute("SELECT to_regnamespace('d9_product')").fetchone()[0] is None:
                raise RuntimeError("RULE_EXISTING_PRODUCT_SCHEMA_REQUIRED")
            existed = db.execute(
                "SELECT to_regclass('d9_product.security_rule_records')"
            ).fetchone()[0] is not None
            receipt["table_preexisted"] = existed
            # 任何DDL前，先保存现有产品schema；已有规则表再独立保存其数据。
            receipt["backups"].append(_dump(
                root, folder, settings, "schema-before", ["--schema-only", "--schema=d9_product"]
            ))
            if existed:
                receipt["backups"].append(_dump(
                    root, folder, settings, "rule-data-before",
                    ["--data-only", "--table=d9_product.security_rule_records"],
                ))
            _put(folder / "before.json", receipt)
            db.execute("""
                CREATE TABLE IF NOT EXISTS d9_product.security_rule_records (
                    workspace text NOT NULL,
                    kind text NOT NULL CHECK(kind IN ('draft','evaluation','release','channel','run')),
                    id text NOT NULL,
                    subject text NOT NULL,
                    payload jsonb NOT NULL,
                    payload_sha256 text NOT NULL,
                    created_at text NOT NULL,
                    PRIMARY KEY(workspace,kind,id)
                )
            """)
            columns = {
                name: (kind, nullable)
                for name, kind, nullable in db.execute(
                    "SELECT column_name,data_type,is_nullable FROM information_schema.columns "
                    "WHERE table_schema='d9_product' AND table_name='security_rule_records'"
                ).fetchall()
            }
            expected = {
                name: ("jsonb" if name == "payload" else "text", "NO")
                for name in ("workspace", "kind", "id", "subject", "payload", "payload_sha256", "created_at")
            }
            if columns != expected:
                raise RuntimeError("RULE_SCHEMA_CONFLICT")
            primary = db.execute("""
                SELECT array_agg(a.attname::text ORDER BY k.ord)
                FROM pg_constraint c
                JOIN LATERAL unnest(c.conkey) WITH ORDINALITY k(attnum,ord) ON true
                JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.attnum
                WHERE c.conrelid='d9_product.security_rule_records'::regclass AND c.contype='p'
            """).fetchone()[0]
            if primary != ["workspace", "kind", "id"]:
                raise RuntimeError("RULE_PRIMARY_KEY_CONFLICT")
            db.execute(
                "CREATE INDEX IF NOT EXISTS security_rule_subject_v1 "
                "ON d9_product.security_rule_records(workspace,kind,subject)"
            )
            # 只调整新表权限；d9_console不获得DDL、覆盖或删除历史能力。
            db.execute("REVOKE ALL ON d9_product.security_rule_records FROM PUBLIC")
            db.execute("REVOKE UPDATE,DELETE,TRUNCATE ON d9_product.security_rule_records FROM d9_console")
            db.execute("GRANT SELECT,INSERT ON d9_product.security_rule_records TO d9_console")
            privileges = {
                name: db.execute(
                    "SELECT has_table_privilege('d9_console','d9_product.security_rule_records',%s)",
                    (name,),
                ).fetchone()[0]
                for name in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE")
            }
            if privileges != {"SELECT": True, "INSERT": True, "UPDATE": False, "DELETE": False, "TRUNCATE": False}:
                raise RuntimeError("RULE_APPLICATION_PRIVILEGES_INVALID")
        committed = True
        receipt.update(prepared=True, privileges=privileges, primary_key=primary)
        _put(folder / "result.json", receipt)
        return receipt
    except BaseException as exc:
        # 事务内失败会回滚DDL；若提交后回执写入失败，仍如实记录已经提交，不能冒称未改。
        _put(folder / "failure.json", {
            "error_type": type(exc).__name__,
            "safe_code": str(exc) if isinstance(exc, RuntimeError) and str(exc).startswith("RULE_") else "RULE_PREPARE_FAILED",
            "prepared": committed,
            "ddl_committed": committed,
            "old_tables_changed": False,
            "before_backups": receipt["backups"],
        })
        raise
