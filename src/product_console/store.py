# 产品资料仓储仅拥有d9_product的登记、历史引用、关联、命令回执与审计。
# 它不修改来源包和原生Run；所有读写都带workspace，写入统一经过幂等事务。
"""Owner repository for local product metadata and immutable history projections.

These tables are deliberately separate from the platform's execution objects.
An association here never changes the original Scope, Run or target snapshot.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import uuid

import psycopg
from psycopg import sql
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb


SCHEMA = "d9_product"


# 业务错误保留机器码、客户说明和HTTP状态，供HTTP层转换；不携带数据库连接秘密。
class StoreError(Exception):
    # 将错误三要素和Exception消息一起保存，使业务调用方与HTTP层使用同一原因。
    def __init__(self, code, message, status=400):
        self.code, self.message, self.status = code, message, status
        super().__init__(message)


# 持久记录统一写带时区的UTC ISO时间，不使用宿主的无时区本地时间。
def timestamp():
    return datetime.now(timezone.utc).isoformat()


# 稳定键序、紧凑分隔符并拒绝NaN，供幂等指纹比较；不等于所有外部协议的通用canonical格式。
def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


# 按PG约束的原列顺序读取主键/唯一键等列名，供迁移识别现有结构而非猜约束名称。
def _constraint_columns(db, table, kind):
    return db.execute("""
        SELECT c.conname, ARRAY(
            SELECT a.attname FROM unnest(c.conkey) WITH ORDINALITY AS k(attnum,ord)
            JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.attnum
            ORDER BY k.ord)
        FROM pg_constraint c WHERE c.conrelid=%s::regclass AND c.contype=%s
    """, (SCHEMA + "." + table, kind)).fetchall()


# 把早期全局历史ID键迁成workspace复合键，允许同一证据来源导入不同工作区。
# 事务锁串行迁移；先核既有归属关系和行数，再替换约束，失败由事务回滚。
# 迁移不重写历史body；最后核行数保持并追加审计，不能靠删除冲突数据求成功。
def _migrate_workspace_keys(db):
    """D9 migration 0002: preserve rows while scoping stable history IDs.

    The initial D9 candidate used globally unique sources/history IDs. Those
    IDs intentionally repeat when the same historical source is imported in
    two local workspaces. Replace only constraints in one transaction; do not
    drop tables, rewrite history bodies, or discard earlier engineering data.
    """
    db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", ("d9_product.schema.workspace_keys.v2",))
    expected = {"sources": ["workspace", "id"], "history": ["workspace", "id"],
                "associations": ["workspace", "subject_id", "record_id"]}
    current = {table: _constraint_columns(db, table, "p") for table in expected}
    needed = any(not current[table] or list(current[table][0][1]) != columns
                 for table, columns in expected.items())
    if not needed:
        return {"migration": "0002_workspace_keys", "changed": False}
    db.execute("SET LOCAL lock_timeout TO '5s'")
    db.execute("SET LOCAL statement_timeout TO '30s'")
    db.execute("LOCK TABLE subjects,sources,history,associations IN ACCESS EXCLUSIVE MODE")
    checks = (
        "SELECT EXISTS(SELECT 1 FROM history h WHERE NOT EXISTS(SELECT 1 FROM sources s WHERE s.id=h.source_id AND s.workspace=h.workspace))",
        "SELECT EXISTS(SELECT 1 FROM associations a WHERE NOT EXISTS(SELECT 1 FROM subjects s WHERE s.id=a.subject_id AND s.workspace=a.workspace) OR NOT EXISTS(SELECT 1 FROM history h WHERE h.id=a.record_id AND h.workspace=a.workspace))",
    )
    if any(db.execute(query).fetchone()[0] for query in checks):
        raise StoreError("DATABASE_MIGRATION_BLOCKED", "既有历史或关联存在归属冲突；迁移已回滚，未改写原记录。", 503)
    counts = {table: db.execute(sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier(table))).fetchone()[0]
              for table in ("subjects", "sources", "history", "associations")}
    if not any(list(columns) == ["workspace", "id"] for _, columns in _constraint_columns(db, "subjects", "u")):
        db.execute("ALTER TABLE subjects ADD CONSTRAINT subjects_workspace_id_key UNIQUE(workspace,id)")
    for table in ("associations", "history"):
        for name, _ in _constraint_columns(db, table, "f"):
            db.execute(sql.SQL("ALTER TABLE {} DROP CONSTRAINT {}").format(sql.Identifier(table), sql.Identifier(name)))
    for table, columns in expected.items():
        if current[table] and list(current[table][0][1]) == columns:
            continue
        for name, _ in current[table]:
            db.execute(sql.SQL("ALTER TABLE {} DROP CONSTRAINT {}").format(sql.Identifier(table), sql.Identifier(name)))
        db.execute(sql.SQL("ALTER TABLE {} ADD CONSTRAINT {} PRIMARY KEY({})").format(
            sql.Identifier(table), sql.Identifier(table + "_pkey"), sql.SQL(",").join(map(sql.Identifier, columns))))
    db.execute("ALTER TABLE history ADD CONSTRAINT history_workspace_source_fkey FOREIGN KEY(workspace,source_id) REFERENCES sources(workspace,id)")
    db.execute("ALTER TABLE associations ADD CONSTRAINT associations_workspace_subject_fkey FOREIGN KEY(workspace,subject_id) REFERENCES subjects(workspace,id)")
    db.execute("ALTER TABLE associations ADD CONSTRAINT associations_workspace_record_fkey FOREIGN KEY(workspace,record_id) REFERENCES history(workspace,id)")
    after = {table: db.execute(sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier(table))).fetchone()[0]
             for table in counts}
    if after != counts:
        raise StoreError("DATABASE_MIGRATION_BLOCKED", "迁移记录计数不一致，全部约束变更已回滚。", 503)
    db.execute("INSERT INTO audit(workspace,actor,action,subject,recorded_at) VALUES (%s,current_user,%s,%s,%s)",
               ("schema", "migration.0002_workspace_keys", canonical({"preserved_rows": counts}), timestamp()))
    return {"migration": "0002_workspace_keys", "changed": True, "preserved_rows": counts}


# 仅供显式prepare阶段建表/迁移/授权；普通GET和仓储构造不能自动执行DDL。
# 历史、来源和审计仅授予SELECT/INSERT，资料修改权限与历史不可覆盖责任分开。
def initialize(admin, app_role="d9_console"):
    """Run only through the explicit environment preparation command."""
    with psycopg.connect(**admin) as db:
        db.execute(sql.SQL("CREATE SCHEMA IF NOT EXISTS {} AUTHORIZATION CURRENT_USER").format(sql.Identifier(SCHEMA)))
        db.execute(sql.SQL("SET LOCAL search_path TO {}").format(sql.Identifier(SCHEMA)))
        db.execute("""
            CREATE TABLE IF NOT EXISTS subjects (
                id text PRIMARY KEY, workspace text NOT NULL,
                kind text NOT NULL CHECK (kind IN ('project','asset_group')),
                name text NOT NULL, revision text NOT NULL, target text NOT NULL,
                profile text NOT NULL, identity_ref text NOT NULL, notes text NOT NULL,
                row_version integer NOT NULL DEFAULT 1 CHECK(row_version > 0),
                created_at text NOT NULL, updated_at text NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sources (
                id text PRIMARY KEY, workspace text NOT NULL,
                body jsonb NOT NULL, imported_at text NOT NULL
            );
            CREATE TABLE IF NOT EXISTS history (
                id text PRIMARY KEY, workspace text NOT NULL,
                source_id text NOT NULL REFERENCES sources(id),
                body jsonb NOT NULL, imported_at text NOT NULL
            );
            CREATE TABLE IF NOT EXISTS associations (
                subject_id text NOT NULL REFERENCES subjects(id),
                record_id text NOT NULL REFERENCES history(id),
                workspace text NOT NULL, created_at text NOT NULL,
                PRIMARY KEY(subject_id,record_id)
            );
            CREATE TABLE IF NOT EXISTS commands (
                workspace text NOT NULL, key text NOT NULL,
                fingerprint text NOT NULL, response jsonb NOT NULL,
                PRIMARY KEY(workspace,key)
            );
            CREATE TABLE IF NOT EXISTS audit (
                id bigserial PRIMARY KEY, workspace text NOT NULL,
                actor text NOT NULL, action text NOT NULL, subject text NOT NULL,
                recorded_at text NOT NULL
            );
        """)
        migration = _migrate_workspace_keys(db)
        db.execute(sql.SQL("REVOKE ALL ON SCHEMA {} FROM PUBLIC").format(sql.Identifier(SCHEMA)))
        db.execute(sql.SQL("GRANT USAGE ON SCHEMA {} TO {}").format(sql.Identifier(SCHEMA), sql.Identifier(app_role)))
        for table in ("subjects", "associations", "commands"):
            db.execute(sql.SQL("GRANT SELECT,INSERT,UPDATE,DELETE ON {}.{} TO {}").format(
                sql.Identifier(SCHEMA), sql.Identifier(table), sql.Identifier(app_role)))
        for table in ("history", "sources", "audit"):
            db.execute(sql.SQL("GRANT SELECT,INSERT ON {}.{} TO {}").format(
                sql.Identifier(SCHEMA), sql.Identifier(table), sql.Identifier(app_role)))
        db.execute(sql.SQL("GRANT USAGE,SELECT ON ALL SEQUENCES IN SCHEMA {} TO {}").format(
            sql.Identifier(SCHEMA), sql.Identifier(app_role)))
    return migration


# 精确接受七个登记字段，逐项核字符串长度/NUL并清理首尾空白。
# kind与名称另有必填约束；不接受未知字段，也不将身份引用解释成真实凭据。
def subject_fields(value):
    keys = {"kind", "name", "revision", "target", "profile", "identity_ref", "notes"}
    if not isinstance(value, dict) or set(value) != keys:
        raise StoreError("SUBJECT_FIELDS", "登记字段不完整，或包含未知字段。")
    limits = {"kind": 20, "name": 160, "revision": 256, "target": 2048,
              "profile": 256, "identity_ref": 256, "notes": 4000}
    result = {}
    for key, maximum in limits.items():
        item = value[key]
        if not isinstance(item, str) or len(item) > maximum or "\x00" in item:
            raise StoreError("SUBJECT_VALUE", f"{key} 的类型或长度不符合要求。")
        result[key] = item.strip()
    if result["kind"] not in ("project", "asset_group") or not result["name"]:
        raise StoreError("SUBJECT_REQUIRED", "请选择项目或资产组，并填写名称。")
    return result


# 实例绑定连接参数、工作区和真实提交者；各业务operation在command提供的同一事务中执行。
class Store:
    # 只保存连接与身份上下文，本身不连接数据库，也不创建schema。
    def __init__(self, connection, workspace, actor):
        self.connection, self.workspace, self.actor = connection, workspace, actor

    # 只从本根目录既定私有配置读取app连接；缺配置保留未准备错误。
    # 以规范化根目录的casefold路径计算工作区ID，确保Windows路径大小写不会另造工作区。
    @classmethod
    def from_root(cls, root, actor):
        path = Path(root) / "runtime/d9/private/database.json"
        try:
            settings = json.loads(path.read_text(encoding="utf-8"))["app"]
        except (OSError, ValueError, KeyError):
            raise StoreError("DATABASE_NOT_PREPARED", "D9数据库未准备；请先运行环境prepare命令。", 503) from None
        workspace = hashlib.sha256(str(Path(root).resolve()).casefold().encode("utf-8")).hexdigest()
        return cls(settings, workspace, actor)

    # 创建dict_row连接并固定search_path和语句超时；事务提交/回滚由调用方的with管理。
    def connect(self):
        db = psycopg.connect(**self.connection, row_factory=dict_row, connect_timeout=5)
        db.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(SCHEMA)))
        db.execute("SET statement_timeout TO '10s'")
        return db

    # 只核当前角色能看到最小产品表集合；不据此声明执行环境、模型或客户目标已就绪。
    def healthy(self):
        with self.connect() as db:
            row = db.execute("SELECT current_user AS role, array_agg(table_name::text) AS tables FROM information_schema.tables WHERE table_schema=%s", (SCHEMA,)).fetchone()
            required = {"subjects", "sources", "history", "associations", "commands", "audit"}
            if not required.issubset(set(row["tables"] or [])):
                raise StoreError("DATABASE_SCHEMA", "D9数据库结构尚未初始化。", 503)
            return {"database": "ready", "role": row["role"]}

    # 同一工作区+幂等键持事务级advisory lock；同内容重放返回旧回执，换内容返回409。
    # 业务写入、命令回执和审计共享事务，避免只落业务数据却丢失防重复回执。
    def command(self, key, action, payload, operation):
        if not isinstance(key, str) or not 8 <= len(key) <= 128 or not all(c.isalnum() or c in "-_.:" for c in key):
            raise StoreError("IDEMPOTENCY_REQUIRED", "写入请求需要有效的Idempotency-Key。")
        fingerprint = hashlib.sha256(canonical({"action": action, "payload": payload}).encode()).hexdigest()
        with self.connect() as db:
            # Transaction-scoped lock serializes concurrent replays of this command.
            db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", (self.workspace + key,))
            prior = db.execute("SELECT fingerprint,response FROM commands WHERE workspace=%s AND key=%s", (self.workspace, key)).fetchone()
            if prior:
                if prior["fingerprint"] != fingerprint:
                    raise StoreError("IDEMPOTENCY_CONFLICT", "同一幂等键已用于不同内容。", 409)
                return prior["response"]
            response = operation(db)
            db.execute("INSERT INTO commands VALUES (%s,%s,%s,%s)", (self.workspace, key, fingerprint, Jsonb(response)))
            db.execute("INSERT INTO audit(workspace,actor,action,subject,recorded_at) VALUES (%s,%s,%s,%s,%s)",
                       (self.workspace, self.actor, action, str(response.get("id", response.get("record_ids", ""))), timestamp()))
            return response

    # 仅列当前工作区的项目/资产登记，按创建时间和ID稳定排序。
    def subjects(self):
        with self.connect() as db:
            return db.execute("SELECT * FROM subjects WHERE workspace=%s ORDER BY created_at,id", (self.workspace,)).fetchall()

    # 在已有事务内按ID与workspace取登记；找不到则404，不跨工作区回落查找。
    def _subject(self, db, item_id):
        row = db.execute("SELECT * FROM subjects WHERE id=%s AND workspace=%s", (item_id, self.workspace)).fetchone()
        if not row:
            raise StoreError("SUBJECT_NOT_FOUND", "当前工作区中没有这个项目或资产。", 404)
        return row

    # 先核登记字段，再通过幂等command分配UUID并写入；创建登记不创建执行身份或Run。
    def create_subject(self, payload, key):
        fields = subject_fields(payload)
        def operation(db):
            item_id, now = str(uuid.uuid4()), timestamp()
            db.execute("INSERT INTO subjects(id,workspace,kind,name,revision,target,profile,identity_ref,notes,created_at,updated_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                       (item_id, self.workspace, *(fields[k] for k in ("kind", "name", "revision", "target", "profile", "identity_ref", "notes")), now, now))
            return self._subject(db, item_id)
        return self.command(key, "subject.create", payload, operation)

    # 要求精确expected_version，UPDATE同时带ID/workspace/row_version谓词；并发过期以409返回。
    # 新版本号和updated_at只在实际更新成功时推进，幂等重放不重复增加版本。
    def update_subject(self, item_id, payload, key):
        if not isinstance(payload, dict):
            raise StoreError("SUBJECT_FIELDS", "登记数据必须是对象。")
        fields = subject_fields({k: v for k, v in payload.items() if k != "expected_version"})
        version = payload.get("expected_version")
        if type(version) is not int or version < 1:
            raise StoreError("VERSION_REQUIRED", "更新需要当前记录版本。")
        def operation(db):
            self._subject(db, item_id)
            row = db.execute("UPDATE subjects SET kind=%s,name=%s,revision=%s,target=%s,profile=%s,identity_ref=%s,notes=%s,row_version=row_version+1,updated_at=%s WHERE id=%s AND workspace=%s AND row_version=%s RETURNING *",
                             (*(fields[k] for k in ("kind", "name", "revision", "target", "profile", "identity_ref", "notes")), timestamp(), item_id, self.workspace, version)).fetchone()
            if not row:
                raise StoreError("VERSION_CONFLICT", "记录已被更新，请刷新后重新编辑。", 409)
            return row
        return self.command(key, "subject.update:" + item_id, payload, operation)

    # 在命令锁之外再按工作区/来源加事务锁，处理不同幂等键并发导入同一来源。
    # 已导入且摘要相同则重放；摘要变更拒绝覆盖历史，来源和全部历史记录同事务插入。
    def import_source(self, bundle, key):
        source, records = bundle["source"], bundle["records"]
        def operation(db):
            # Different command keys can concurrently import the same source.
            # Serialize the source decision, not just individual command replays.
            db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",
                       (canonical(["history.source", self.workspace, source["id"]]),))
            prior = db.execute("SELECT body FROM sources WHERE id=%s AND workspace=%s", (source["id"], self.workspace)).fetchone()
            ids = [record["id"] for record in records]
            if prior:
                if prior["body"]["sha256"] != source["sha256"]:
                    raise StoreError("SOURCE_CHANGED", "已导入来源的摘要发生变化，不能覆盖历史。", 409)
                return {"duplicate": True, "imported_count": 0, "record_ids": ids}
            now = timestamp()
            db.execute("INSERT INTO sources VALUES (%s,%s,%s,%s)", (source["id"], self.workspace, Jsonb(source), now))
            for record in records:
                db.execute("INSERT INTO history VALUES (%s,%s,%s,%s,%s)", (record["id"], self.workspace, source["id"], Jsonb(record), now))
            return {"duplicate": False, "imported_count": len(records), "record_ids": ids}
        return self.command(key, "history.import", {"source_id": source["id"], "sha256": source["sha256"]}, operation)

    # 列表只返回轻量历史字段与产品关联；原files/details留给详情读取，不把历史当当前执行。
    def histories(self, subject_id=None, domain=None):
        with self.connect() as db:
            if subject_id:
                self._subject(db, subject_id)
            rows = db.execute("SELECT h.id,h.body,h.imported_at FROM history h WHERE h.workspace=%s ORDER BY h.imported_at,h.id", (self.workspace,)).fetchall()
            associations = db.execute("SELECT record_id,subject_id FROM associations WHERE workspace=%s", (self.workspace,)).fetchall()
            result = []
            for row in rows:
                body = {k: v for k, v in row["body"].items() if k not in ("files", "details")}
                body["imported_at"] = row["imported_at"]
                body["subject_ids"] = [a["subject_id"] for a in associations if a["record_id"] == row["id"]]
                if (not subject_id or subject_id in body["subject_ids"]) and (not domain or body["domain"] == domain):
                    result.append(body)
            return result

    # 同时用来源与历史的workspace连接，返回原记录、证据索引及产品关联；不复制创建新的原生Run。
    def history(self, item_id):
        with self.connect() as db:
            row = db.execute("SELECT h.body,h.imported_at,s.body AS source FROM history h JOIN sources s ON h.source_id=s.id AND h.workspace=s.workspace WHERE h.id=%s AND h.workspace=%s", (item_id, self.workspace)).fetchone()
            if not row:
                raise StoreError("HISTORY_NOT_FOUND", "当前工作区中没有这条历史记录。", 404)
            body = dict(row["body"])
            files = body.pop("files")
            body["imported_at"] = row["imported_at"]
            body["subject_ids"] = [a["subject_id"] for a in db.execute("SELECT subject_id FROM associations WHERE record_id=%s AND workspace=%s", (item_id, self.workspace)).fetchall()]
            return {"record": body, "files": files, "report_file_id": body.get("report_file_id"), "source": row["source"], "integrity": body["integrity"]}

    # 关联/解除只改产品导航关系；先核项目和历史都属于当前工作区，不改原Scope或证据包。
    def associate(self, subject_id, record_id, key, *, remove=False):
        def operation(db):
            self._subject(db, subject_id)
            if not db.execute("SELECT 1 FROM history WHERE id=%s AND workspace=%s", (record_id, self.workspace)).fetchone():
                raise StoreError("HISTORY_NOT_FOUND", "当前工作区中没有这条历史记录。", 404)
            if remove:
                db.execute("DELETE FROM associations WHERE subject_id=%s AND record_id=%s AND workspace=%s", (subject_id, record_id, self.workspace))
            else:
                db.execute("INSERT INTO associations VALUES (%s,%s,%s,%s) ON CONFLICT DO NOTHING", (subject_id, record_id, self.workspace, timestamp()))
            return {"id": subject_id, "record_id": record_id, "associated": not remove}
        return self.command(key, ("history.unlink:" if remove else "history.link:") + subject_id, {"record_id": record_id}, operation)
