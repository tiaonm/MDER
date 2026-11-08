# 原生依赖执行的核心状态／准入／证据事务层；产品计划只作输入引用，不另存一套执行状态。
# 本实现仅面向当前本机单持有者profile，不提供跨主机接管、未知自动恢复或正式Evaluation写入。
"""D12 single-holder native dependency execution; no formal Evaluation writer.

Core entities use the unchanged protected platform contracts. The product plan
is an input reference, never a second execution-state table. D12 locks cover this
local profile only and do not claim cross-host/Kali target exclusion.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import hmac
import json
import os
from pathlib import Path
import secrets
import stat
import threading
import uuid
from workspace_layout import working_path

import psutil
import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb

from .core_contract import load as load_contract
from .store import StoreError, canonical, timestamp

SCHEMA = "d12_core"
PROFILE = "d12-local-dependencies-v1"
SOURCE_LIMIT = 1024
START_LIMIT = 1025
RUN_SECONDS = 1875
TERMINALS = {"completed", "error", "cancelled"}
IDENTITY = ("workspace_id", "scope_id", "run_id", "task_id", "attempt_id", "operation_id", "target_snapshot_id", "generation", "holder_ref", "lease_ref")
MUTABLE = {"Run", "Task", "Attempt", "ExecutionOperation"}
CORE_KINDS = {"Scope", "TargetSnapshot", "Assessment", "PlanSpec", "CheckSpec", "Run", "Task", "Attempt", "ExecutionOperation", "ExecutionGrant", "Observation", "Artifact"}


# 为本次原生实体生成UUID，不借文件名或产品自定义ID充当核心对象身份。
def uid():
    return str(uuid.uuid4())


# 核心绑定摘要按产品canonical序列化求值，不能直接用展示字符串比较内容身份。
def digest(value):
    return sha256(canonical(value).encode("utf-8")).hexdigest()


# 显式准备入口：管理连接建表／触发器／应用权限，并独占生成本地回执密钥；导入模块本身不执行这些动作。
# 不可变表拒绝UPDATE／DELETE；实体触发器只守身份与逐版递增，不把它单独称作世代屏障。
def initialize_execution_core(admin, root, app_role="d9_console"):
    _, _, _, contract_hashes = load_contract(root)
    with psycopg.connect(**admin) as db:
        db.execute("SELECT pg_advisory_xact_lock(hashtextextended('d12.schema.v1',0))")
        existed = db.execute("SELECT to_regclass('d12_core.entities')").fetchone()[0] is not None
        db.execute("CREATE SCHEMA IF NOT EXISTS d12_core")
        # 以下既有DDL及触发器原字符串保持不变；注释不写入SQL字面量，也不执行迁移。
        db.execute("""
        CREATE TABLE IF NOT EXISTS d12_core.entities(
          kind text NOT NULL,id uuid NOT NULL,workspace_id uuid NOT NULL,scope_id uuid NOT NULL,
          owner_service text NOT NULL,body jsonb NOT NULL,version bigint NOT NULL CHECK(version>0),immutable boolean NOT NULL,
          PRIMARY KEY(kind,id),UNIQUE(workspace_id,scope_id,kind,id),
          CHECK(body->>'workspace_id'=workspace_id::text),CHECK(body->>'scope_id'=scope_id::text),
          CHECK(NOT(body ? 'row_version') OR (body->>'row_version')::bigint=version));
        CREATE TABLE IF NOT EXISTS d12_core.links(
          kind text NOT NULL,id uuid NOT NULL,field text NOT NULL,target_kind text NOT NULL,target_id uuid NOT NULL,
          workspace_id uuid NOT NULL,scope_id uuid NOT NULL,target_scope_id uuid NOT NULL,
          PRIMARY KEY(kind,id,field),FOREIGN KEY(kind,id) REFERENCES d12_core.entities(kind,id),
          FOREIGN KEY(target_kind,target_id) REFERENCES d12_core.entities(kind,id),
          FOREIGN KEY(workspace_id,scope_id,kind,id) REFERENCES d12_core.entities(workspace_id,scope_id,kind,id),
          FOREIGN KEY(workspace_id,target_scope_id,target_kind,target_id) REFERENCES d12_core.entities(workspace_id,scope_id,kind,id));
        CREATE TABLE IF NOT EXISTS d12_core.events(
          event_id uuid PRIMARY KEY,kind text NOT NULL,id uuid NOT NULL,version bigint NOT NULL,edge text NOT NULL,
          recorded_at text NOT NULL,fact jsonb NOT NULL,UNIQUE(kind,id,version),FOREIGN KEY(kind,id) REFERENCES d12_core.entities(kind,id));
        CREATE TABLE IF NOT EXISTS d12_core.commands(workspace text NOT NULL,key text NOT NULL,digest text NOT NULL,response jsonb NOT NULL,PRIMARY KEY(workspace,key));
        CREATE TABLE IF NOT EXISTS d12_core.controller(profile text PRIMARY KEY,generation bigint NOT NULL,holder_ref uuid NOT NULL,pid integer NOT NULL,create_time double precision NOT NULL);
        CREATE TABLE IF NOT EXISTS d12_core.operations(
          run_id uuid PRIMARY KEY,workspace text NOT NULL,workspace_id uuid NOT NULL,scope_id uuid NOT NULL,
          kind text NOT NULL DEFAULT 'Run' CHECK(kind='Run'),
          manifest jsonb NOT NULL,claimed boolean NOT NULL DEFAULT false,progress jsonb NOT NULL DEFAULT '{}',cancel_reason text,
          receipt jsonb,receipt_sha256 text,observation_id uuid,files jsonb NOT NULL DEFAULT '[]',
          FOREIGN KEY(kind,run_id) REFERENCES d12_core.entities(kind,id));
        CREATE TABLE IF NOT EXISTS d12_core.locks(resource_key text PRIMARY KEY,run_id uuid NOT NULL REFERENCES d12_core.operations(run_id),quarantined boolean NOT NULL DEFAULT false);
        CREATE TABLE IF NOT EXISTS d12_core.budgets(
          run_id uuid NOT NULL REFERENCES d12_core.operations(run_id),level text NOT NULL,account_id uuid NOT NULL,
          unit text NOT NULL CHECK(unit IN('start_unit','http_request_unit')),ceiling integer NOT NULL,reserved integer NOT NULL,consumed integer NOT NULL DEFAULT 0,settled boolean NOT NULL DEFAULT false,
          PRIMARY KEY(run_id,level,unit),CHECK(reserved>=0 AND consumed>=0 AND reserved+consumed<=ceiling));
        CREATE TABLE IF NOT EXISTS d12_core.actions(
          operation_id uuid NOT NULL,key text NOT NULL,action_id uuid NOT NULL UNIQUE,body jsonb NOT NULL,created_at text NOT NULL,PRIMARY KEY(operation_id,key));
        CREATE TABLE IF NOT EXISTS d12_core.outbox(run_id uuid PRIMARY KEY REFERENCES d12_core.operations(run_id),payload jsonb NOT NULL,dispatched boolean NOT NULL DEFAULT false);
        CREATE OR REPLACE FUNCTION d12_core.immutable_row() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'D12_IMMUTABLE_RECORD'; END $$;
        CREATE OR REPLACE FUNCTION d12_core.protect_entity() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
          IF TG_OP='DELETE' OR OLD.immutable OR NEW.kind<>OLD.kind OR NEW.id<>OLD.id OR NEW.workspace_id<>OLD.workspace_id OR NEW.scope_id<>OLD.scope_id OR NEW.owner_service<>OLD.owner_service THEN RAISE EXCEPTION 'D12_ENTITY_IMMUTABLE'; END IF;
          IF NEW.version<>OLD.version+1 THEN RAISE EXCEPTION 'D12_ENTITY_CAS'; END IF; RETURN NEW; END $$;
        CREATE OR REPLACE FUNCTION d12_core.protect_operation() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
          IF NEW.run_id<>OLD.run_id OR NEW.workspace<>OLD.workspace OR NEW.workspace_id<>OLD.workspace_id OR NEW.scope_id<>OLD.scope_id OR NEW.kind<>OLD.kind OR NEW.manifest<>OLD.manifest OR (OLD.claimed AND NOT NEW.claimed) THEN RAISE EXCEPTION 'D12_OPERATION_INPUT_IMMUTABLE'; END IF;
          IF OLD.receipt IS NOT NULL AND (NEW.receipt IS DISTINCT FROM OLD.receipt OR NEW.receipt_sha256 IS DISTINCT FROM OLD.receipt_sha256) THEN RAISE EXCEPTION 'D12_RECEIPT_IMMUTABLE'; END IF;
          IF OLD.observation_id IS NOT NULL AND (NEW.observation_id IS DISTINCT FROM OLD.observation_id OR NEW.files<>OLD.files) THEN RAISE EXCEPTION 'D12_COMMIT_IMMUTABLE'; END IF; RETURN NEW; END $$;
        CREATE OR REPLACE FUNCTION d12_core.protect_outbox() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
          IF NEW.run_id<>OLD.run_id OR NEW.payload<>OLD.payload OR (OLD.dispatched AND NOT NEW.dispatched) THEN RAISE EXCEPTION 'D12_OUTBOX_IMMUTABLE'; END IF; RETURN NEW; END $$;
        """)
        # Attach immutable guards once; re-running preparation never rewrites rows.
        for table in ("links", "events", "commands", "actions"):
            trigger = "protect_" + table
            if not db.execute("SELECT 1 FROM pg_trigger WHERE tgrelid=%s::regclass AND tgname=%s", (SCHEMA + "." + table, trigger)).fetchone():
                db.execute(sql.SQL("CREATE TRIGGER {} BEFORE UPDATE OR DELETE ON {}.{} FOR EACH ROW EXECUTE FUNCTION d12_core.immutable_row()").format(sql.Identifier(trigger), sql.Identifier(SCHEMA), sql.Identifier(table)))
        if not db.execute("SELECT 1 FROM pg_trigger WHERE tgrelid='d12_core.entities'::regclass AND tgname='protect_entities'").fetchone():
            db.execute("CREATE TRIGGER protect_entities BEFORE UPDATE OR DELETE ON d12_core.entities FOR EACH ROW EXECUTE FUNCTION d12_core.protect_entity()")
        for table, function in (("operations", "protect_operation"), ("outbox", "protect_outbox")):
            if not db.execute("SELECT 1 FROM pg_trigger WHERE tgrelid=%s::regclass AND tgname=%s", (SCHEMA + "." + table, "protect_" + table)).fetchone():
                db.execute(sql.SQL("CREATE TRIGGER {} BEFORE UPDATE ON d12_core.{} FOR EACH ROW EXECUTE FUNCTION d12_core.{}()").format(sql.Identifier("protect_" + table), sql.Identifier(table), sql.Identifier(function)))
        db.execute(sql.SQL("REVOKE ALL ON SCHEMA d12_core FROM PUBLIC; GRANT USAGE ON SCHEMA d12_core TO {}").format(sql.Identifier(app_role)))
        for table in ("entities", "operations", "controller", "budgets", "outbox"):
            db.execute(sql.SQL("GRANT SELECT,INSERT,UPDATE ON d12_core.{} TO {}").format(sql.Identifier(table), sql.Identifier(app_role)))
        for table in ("links", "events", "commands", "actions"):
            db.execute(sql.SQL("GRANT SELECT,INSERT ON d12_core.{} TO {}").format(sql.Identifier(table), sql.Identifier(app_role)))
        db.execute(sql.SQL("GRANT SELECT,INSERT,UPDATE,DELETE ON d12_core.locks TO {}").format(sql.Identifier(app_role)))
    private = Path(root) / "runtime/d12/private"
    private.mkdir(parents=True, exist_ok=True)
    key = private / "receipt.key"
    if not key.exists():
        try:
            with key.open("xb") as stream:
                stream.write(secrets.token_bytes(32))
                stream.flush()
                os.fsync(stream.fileno())
        except FileExistsError:
            pass
    return {"migration": "0005_d12_native_core", "changed": not existed, "schema": SCHEMA, "core_contract_sha256": contract_hashes, "formal_evaluation_enabled": False}


# 把核心实体、引用索引、事件、动作账本和证据提交放入明确事务；可信适配器负责实际进程事实。
class D12Repository:
    # 工作区映射为稳定UUID，当前协调器持有者另生成；PID须连实际创建时间核，不仅凭PID。
    def __init__(self, store, root):
        self.store, self.root = store, Path(root).resolve()
        self.contract, self.states, self.permissions, self.contract_hashes = load_contract(self.root)
        self.write_permissions = {row["object"]: row["create_writer"].split("，", 1)[0] for row in self.permissions["objects"]}
        self.workspace_id = str(uuid.uuid5(uuid.NAMESPACE_URL, "d12:" + store.workspace))
        self.holder_ref = uid()
        self.pid, self.create_time = os.getpid(), psutil.Process().create_time()

    # 按kind／UUID／工作区及可选Scope读取，写路径可持行锁；不存在不从其他工作区找替代对象。
    def _entity(self, db, kind, id, *, scope=None, lock=False):
        if not self.contract.valid_uuid(id):
            raise StoreError("NATIVE_REFERENCE_INVALID", "原生对象标识无效。")
        row = db.execute("SELECT * FROM d12_core.entities WHERE kind=%s AND id=%s AND workspace_id=%s" + (" AND scope_id=%s" if scope else "") + (" FOR UPDATE" if lock else ""), (kind, id, self.workspace_id, *((scope,) if scope else ()))).fetchone()
        if not row:
            raise StoreError("NATIVE_REFERENCE_NOT_FOUND", "当前工作区中没有这个原生对象。", 404)
        return row["body"]

    # 不可变逻辑支持对象拒绝外部覆盖保留身份字段；同kind／ID在工作区已存在时复用ID，本函数不重新比较传入body。
    def _support(self, db, kind, scope, body, *, id=None, owner="registry"):
        reserved = {"id", "workspace_id", "scope_id", "kind", "revision", "namespace", "digest"}
        if type(body) is not dict or reserved.intersection(body):
            raise StoreError("NATIVE_SUPPORT_IDENTITY_FIELDS", "逻辑支持对象的数据不能覆盖保留身份、namespace或摘要字段。")
        id = id or uid()
        if not self.contract.valid_uuid(id):
            raise StoreError("NATIVE_REFERENCE_INVALID", "支持对象需要真实UUID。")
        existing = db.execute("SELECT body FROM d12_core.entities WHERE kind=%s AND id=%s AND workspace_id=%s", (kind, id, self.workspace_id)).fetchone()
        if existing:
            return id
        value = {"id": id, "workspace_id": self.workspace_id, "scope_id": scope, "kind": kind, "revision": 1, "namespace": "d12/v1", **body}
        value["digest"] = digest(value)
        db.execute("INSERT INTO d12_core.entities VALUES(%s,%s,%s,%s,%s,%s,1,true)", (kind, id, self.workspace_id, scope, owner, Jsonb(value)))
        return id

    # 只开放具名核心种类并核逻辑写权，经冻结字段契约构造实体，再同事务建引用索引／初始事件。
    def _insert(self, db, object_kind, owner, scope, **values):
        kind = object_kind
        if kind not in CORE_KINDS:
            raise StoreError("NATIVE_OBJECT_NOT_ENABLED", "该原生对象写入口未开放。")
        if kind in self.write_permissions and self.write_permissions[kind] != owner:
            raise StoreError("NATIVE_OWNER_DENIED", "核心对象逻辑写权不匹配。")
        try:
            body = self.contract.core(kind, owner, self.workspace_id, scope, **values)
        except ValueError as exc:
            raise StoreError("NATIVE_CORE_CONTRACT", getattr(exc, "code", "核心字段契约不满足。")) from None
        id = body[self.contract.OBJECTS[kind]["primary_key"][0]]
        db.execute("INSERT INTO d12_core.entities VALUES(%s,%s,%s,%s,%s,%s,%s,%s)", (kind, id, self.workspace_id, scope, owner, Jsonb(body), body.get("row_version", 1), kind not in MUTABLE))
        for field in self.contract.OBJECTS[kind]["fields"]:
            if field.get("reference") and body[field["name"]] is not None:
                self._index_reference(db, kind, body, field)
        if kind in MUTABLE:
            db.execute("INSERT INTO d12_core.events VALUES(%s,%s,%s,%s,'EX00',%s,%s)", (uid(), kind, id, body["row_version"], timestamp(), Jsonb({"server_created": True})))
        return body

    # 引用先核工作区／Scope或受控namespace；后填Task／Attempt槽位还须指向同一真实父对象及operation。
    def _reference_target(self, db, kind, body, field):
        ref, value, scope = field["reference"], body[field["name"]], body["scope_id"]
        target = self._entity(db, ref["target"], value, scope=scope if ref["ownership_rule"] == "same_scope" else None)
        if ref["ownership_rule"] == "namespace_authorized" and target.get("namespace") != "d12/v1":
            raise StoreError("NATIVE_REVISION_NAMESPACE", "定义版本不属于本次受控namespace。")
        name = field["name"]
        valid_parent = True
        if kind == "Task" and name == "active_attempt_id":
            valid_parent = target.get("task_id") == body["task_id"]
        elif kind == "Attempt" and name in {"active_grant_id", "job_lease_ref", "completion_manifest_ref"}:
            valid_parent = target.get("attempt_id") == body["attempt_id"]
            if name == "completion_manifest_ref":
                valid_parent = valid_parent and target.get("operation_id") == body["operation_id"]
        if not valid_parent:
            raise StoreError("NATIVE_REFERENCE_PARENT", "后填引用不属于同一真实Task／Attempt／operation。", 409)
        return target

    # 引用索引只追加；已有槽位必须与当前目标和作用域精确一致，不更新旧行以迁就新引用。
    def _index_reference(self, db, kind, body, field, target=None):
        target = target if target is not None else self._reference_target(db, kind, body, field)
        id = body[self.contract.OBJECTS[kind]["primary_key"][0]]
        expected = {"target_kind": field["reference"]["target"], "target_id": body[field["name"]],
                    "workspace_id": self.workspace_id, "scope_id": body["scope_id"], "target_scope_id": target["scope_id"]}
        # links are immutable and the source entity CAS serializes this slot;
        # SELECT FOR UPDATE would wrongly require UPDATE on an append-only table.
        old = db.execute("SELECT target_kind,target_id::text,workspace_id::text,scope_id::text,target_scope_id::text FROM d12_core.links WHERE kind=%s AND id=%s AND field=%s", (kind, id, field["name"])).fetchone()
        if old:
            if dict(old) != expected:
                raise StoreError("NATIVE_REFERENCE_LINK_CONFLICT", "既有不可变引用索引与当前绑定不一致。", 409)
            return
        db.execute("INSERT INTO d12_core.links VALUES(%s,%s,%s,%s,%s,%s,%s,%s)", (kind, id, field["name"], expected["target_kind"], expected["target_id"], self.workspace_id, body["scope_id"], target["scope_id"]))

    # 将封存目录、文件ID及实际成员元数据绑定为证据对象版本，不只保存一个宿主路径。
    def _object_version(self, db, scope, evidence_root, entry):
        fields = {name: value for name, value in entry.items() if name != "id"}
        return self._support(db, "ObjectVersionKey", scope, {"relative_root": evidence_root, "file_id": entry["id"], **fields}, owner="evidence_service")

    # 先核状态边与新引用，再按工作区和row_version做实体CAS，事件及新索引与状态同事务提交。
    # 此函数自身不核generation；需要世代约束的调用者须在同一事务持有_guard取得的控制行锁，不能把CAS单独说成fencing。
    def _update(self, db, kind, body, edge, fact, **changes):
        try:
            self.states.assert_transition(kind, body, edge, changes)
        except ValueError as exc:
            raise StoreError("NATIVE_STATE_CONTRACT", getattr(exc, "code", "状态边不满足契约。"), 409) from None
        after = {**body, **changes, "row_version": body["row_version"] + 1}
        id = body[self.contract.OBJECTS[kind]["primary_key"][0]]
        # Resolve new set-once references before the CAS, and insert their index
        # rows in this same transaction. Never backfill unchanged historical refs.
        new_references = [(field, self._reference_target(db, kind, after, field))
                          for field in self.contract.OBJECTS[kind]["fields"]
                          if field.get("reference") and field["name"] in changes and after[field["name"]] is not None]
        row = db.execute("UPDATE d12_core.entities SET body=%s,version=%s WHERE kind=%s AND id=%s AND workspace_id=%s AND version=%s", (Jsonb(after), after["row_version"], kind, id, self.workspace_id, body["row_version"]))
        if row.rowcount != 1:
            raise StoreError("NATIVE_CAS_CONFLICT", "原生状态已改变。", 409)
        for field, target in new_references:
            self._index_reference(db, kind, after, field, target)
        db.execute("INSERT INTO d12_core.events VALUES(%s,%s,%s,%s,%s,%s,%s)", (uid(), kind, id, after["row_version"], edge, timestamp(), Jsonb(fact)))
        return after

    # 以产品工作区限定原operation；lock只在写事务中请求，不能跨工作区借运行ID。
    def _operation(self, db, run_id, *, lock=False):
        row = db.execute("SELECT * FROM d12_core.operations WHERE workspace=%s AND run_id=%s" + (" FOR UPDATE" if lock else ""), (self.store.workspace, run_id)).fetchone()
        if not row:
            raise StoreError("NATIVE_RUN_NOT_FOUND", "当前工作区中没有这次原生运行。", 404)
        return row

    # 按控制行→operation→核心对象的顺序持锁，核原generation／holder／lease；executor模式再核当前协调器PID世代。
    # active=False仅允许收尾等路径跳过动作期限／状态门，原身份与世代／租约归属仍须一致，不表示可以接管执行。
    def _guard(self, db, run_id, identity=None, expected_version=None, *, active=True, executor=False):
        # This lock is held until the actual entity CAS commits. Admission and
        # generation allocation take this same row lock, preventing check/write gaps.
        control = db.execute("SELECT * FROM d12_core.controller WHERE profile=%s FOR UPDATE", (PROFILE,)).fetchone()
        row = self._operation(db, run_id, lock=True)
        m = row["manifest"]
        if not control or control["generation"] != m["generation"] or str(control["holder_ref"]) != m["holder_ref"]:
            raise StoreError("NATIVE_GENERATION_FENCED", "当前世代或持有者不再匹配。", 409)
        if executor and (m["holder_ref"] != self.holder_ref or control["pid"] != self.pid or abs(control["create_time"] - self.create_time) >= .001):
            raise StoreError("NATIVE_EXECUTOR_FENCED", "当前进程不是这次operation的原持有者；不会接管或重发。", 409)
        if identity and any(identity.get(key) != m[key] for key in IDENTITY):
            raise StoreError("NATIVE_IDENTITY_FENCED", "执行事实的世代、持有者或身份绑定不匹配。", 409)
        run = self._entity(db, "Run", run_id, scope=m["scope_id"], lock=True)
        attempt = self._entity(db, "Attempt", m["attempt_id"], scope=m["scope_id"], lock=True)
        lease = self._entity(db, "JobLeaseKey", m["lease_ref"], scope=m["scope_id"], lock=True)
        if lease["holder_ref"] != m["holder_ref"] or lease["generation"] != m["generation"] or lease["attempt_id"] != attempt["attempt_id"] or attempt["job_lease_ref"] != m["lease_ref"]:
            raise StoreError("NATIVE_LEASE_FENCED", "当前租约归属不匹配。", 409)
        if expected_version is not None and run["row_version"] != expected_version:
            raise StoreError("NATIVE_CAS_CONFLICT", "原生状态版本已改变。", 409)
        if active:
            if row["receipt"] is not None:
                raise StoreError("NATIVE_OPERATION_CLOSED", "原始监督收尾已固定，不能再次执行动作。", 409)
            now = db.execute("SELECT clock_timestamp() AS value").fetchone()["value"]
            if now >= datetime.fromisoformat(lease["expires_at"]) or now >= datetime.fromisoformat(m["deadline_at"]):
                raise StoreError("NATIVE_LEASE_EXPIRED", "执行期限或租约已到期，不能继续动作。", 409)
            if run["execution_state"] not in {"preparing", "running"} or row["cancel_reason"]:
                raise StoreError("NATIVE_NOT_EXECUTABLE", "本次运行当前不可执行。", 409)
        return row, run, attempt

    # 工作区加幂等键事务锁；原键原输入重放回执，改动作或正文则冲突，不再执行operation回调。
    def _command(self, db, key, action, payload, operation):
        if not isinstance(key, str) or not 8 <= len(key) <= 128 or not all(c.isalnum() or c in "-_.:" for c in key):
            raise StoreError("IDEMPOTENCY_REQUIRED", "需要有效幂等键。")
        value = digest({"action": action, "payload": payload})
        db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", (self.store.workspace + ":d12:" + key,))
        old = db.execute("SELECT * FROM d12_core.commands WHERE workspace=%s AND key=%s", (self.store.workspace, key)).fetchone()
        if old:
            if old["digest"] != value:
                raise StoreError("IDEMPOTENCY_CONFLICT", "同一幂等键不能改变输入。", 409)
            return old["response"]
        result = operation()
        db.execute("INSERT INTO d12_core.commands VALUES(%s,%s,%s,%s)", (self.store.workspace, key, value, Jsonb(result)))
        return result

    # 目录来自固定适配器当前输入预核，不读取旧成绩冒充新结果。
    def catalog(self):
        from .execution_adapter import catalog
        return catalog(self.root)

    # 只接受精确产品对象／计划修订／检查项／目标，预核固定清单后在事务中再次核真实登记与计划来源。
    # 同事务建立Scope至Run／Task／Attempt、授权／租约、五层预算、独占锁和outbox；尚不在这里启动进程。
    def admit(self, payload, key):
        required = {"subject_id", "expected_subject_version", "plan_id", "plan_revision", "plan_body_sha256", "check_id", "target_key"}
        if type(payload) is not dict or set(payload) != required or type(payload["plan_revision"]) is not int or payload["plan_revision"] < 1 or type(payload["expected_subject_version"]) is not int:
            raise StoreError("NATIVE_RUN_FIELDS", "请指定精确对象版本、计划版本、检查项和获准输入。")
        from .execution_adapter import prepare_input
        if payload["target_key"] != "inventree-requirements-b9793b0a1fb8":
            raise StoreError("NATIVE_TARGET_NOT_AVAILABLE", "只能选择本轮已登记的固定依赖清单。")
        try:
            target = prepare_input(self.root, payload["target_key"])
        except (ValueError, OSError):
            raise StoreError("NATIVE_INPUT_NOT_READY", "固定输入、工具或运行环境核对未完成。", 409) from None
        from . import __version__
        baseline_path = self.root / ("runtime/d12/baselines/product-console-" + __version__ + ".json")
        if baseline_path.is_file():
            execution_baseline_sha256 = sha256(baseline_path.read_bytes()).hexdigest()
        elif self.store.workspace.startswith("engineering-") or self.store.workspace == "d12-browser-engineering":
            execution_baseline_sha256 = "engineering-unfrozen-not-authorized-for-live"
        else:
            raise StoreError("NATIVE_EXECUTION_NOT_FROZEN", "正式执行候选尚未冻结。", 409)
        with self.store.connect() as db:
            # profile独占锁先于分配新世代；有活动或未知责任就拒绝新任务，不回收旧责任来求可启动。
            def operation():
                db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", (PROFILE + ":single-active",))
                if db.execute("SELECT 1 FROM d12_core.locks WHERE resource_key=%s", (PROFILE,)).fetchone():
                    raise StoreError("NATIVE_PROFILE_BUSY", "该本机依赖profile已有活动或未知责任，不能创建另一任务。", 409)
                db.execute("SELECT id FROM d9_product.subjects WHERE id=%s AND workspace=%s FOR UPDATE", (payload["subject_id"], self.store.workspace)).fetchone()
                subject = self.store._subject(db, payload["subject_id"])
                if subject["kind"] != "asset_group" or subject["row_version"] != payload["expected_subject_version"]:
                    raise StoreError("NATIVE_SUBJECT_BINDING", "仅支持当前精确版本的独立安全资产组。", 409)
                plan = db.execute("SELECT r.* FROM d9_product.product_plan_revisions r JOIN d9_product.product_plans p ON r.workspace=p.workspace AND r.plan_id=p.id WHERE r.workspace=%s AND r.plan_id=%s AND r.revision=%s AND p.kind='security' AND p.subject_id=%s", (self.store.workspace, payload["plan_id"], payload["plan_revision"], subject["id"])).fetchone()
                if not plan or plan["body_sha256"] != payload["plan_body_sha256"]:
                    raise StoreError("NATIVE_PLAN_BINDING", "安全计划的对象、内容版本或摘要不匹配。", 409)
                if plan["subject_snapshot"]["row_version"] != subject["row_version"]:
                    raise StoreError("NATIVE_SUBJECT_SNAPSHOT_CHANGED", "计划固定登记版本与当前所选对象版本不同，请保存新的计划内容版本。", 409)
                check = next((item for item in plan["body"]["checks"] if item["id"] == payload["check_id"]), None)
                if not check or check["capability_id"] != "d6-dependencies":
                    raise StoreError("NATIVE_CAPABILITY_DISABLED", "本轮只开放依赖公告检查。", 409)
                if subject["target"] != target["target_ref"] or check["target"] != target["target_ref"]:
                    raise StoreError("NATIVE_TARGET_BINDING", "资产及检查项目标必须精确绑定获准的依赖清单目标。", 409)
                if subject["revision"] not in {target["revision"], target["source_snapshot"]}:
                    raise StoreError("NATIVE_TARGET_VERSION", "资产登记版本尚未绑定此次真实源码清单快照。", 409)
                ws, scope = self.workspace_id, uid()
                self._support(db, "WorkspaceKey", ws, {"product_workspace": self.store.workspace}, id=ws)
                asset = self._support(db, "AssetGroupKey", scope, {"product_subject_id": subject["id"], "registration": dict(subject)}, owner="scope_service")
                revisions = {name: self._support(db, "RegisteredRevisionKey", scope, {"definition_kind": name, "version": __version__, "contract_sha256": self.contract_hashes}, owner="capability_registry") for name in ("policy", "driver", "check", "observation_schema", "retention")}
                self._insert(db, "Scope", "scope_service", scope, scope_id=scope, scope_kind="asset_group", asset_group_id=asset, policy_revision_ref=revisions["policy"])
                provenance = self._support(db, "ProvenanceKey", scope, {"origin": "fixed_local_input_and_owned_osv_supervisor", "input": target}, owner="evidence_service")
                assurance = self._support(db, "SourceAssuranceKey", scope, {"profile": PROFILE, "limits": ["trusted local single-holder", "not independently reviewed", "no formal verdict"]}, owner="evidence_service")
                intake = self._support(db, "IntakeRecordKey", scope, {"target": target, "input_digest": digest(target)}, owner="intake_service")
                target_id = self._support(db, "TargetKey", scope, {"target_key": payload["target_key"], "target_ref": target.get("target_ref", payload["target_key"])}, owner="target_service")
                snap = self._insert(db, "TargetSnapshot", "target_service", scope, target_id=target_id, snapshot_kind="fixed_dependency_inventory", source_ref=intake, snapshot_body=target, provenance_ref=provenance)
                target_set = self._support(db, "TargetSetKey", scope, {"snapshot_ids": [snap["target_snapshot_id"]]}, owner="target_service")
                assessment = self._insert(db, "Assessment", "assessment_service", scope, assessment_kind="security", purpose="D12 fixed PyPI advisory observations", initial_target_set_ref=target_set, idempotency_key=key)
                envelope = self._support(db, "BudgetEnvelopeKey", scope, {"per_run_units": {"start_unit": START_LIMIT, "http_request_unit": SOURCE_LIMIT}, "levels": ["Task", "Run", "Assessment", "Scope", "Workspace"]}, owner="budget_service")
                core_plan = self._insert(db, "PlanSpec", "plan_service", scope, assessment_id=assessment["assessment_id"], kind="security", spec_body={"method": "pypi-advisory-range", "product_plan": payload, "target": target, "constraints": {"profile": PROFILE, "seconds": RUN_SECONDS, "requests": SOURCE_LIMIT}}, policy_revision_ref=revisions["policy"], budget_envelope_ref=envelope, idempotency_key=key)
                requirement = self._support(db, "EvidenceRequirementKey", scope, {"schema": "d12-execution-evidence/v1", "formal_verdict": None}, owner="evidence_service")
                expected = self._support(db, "ExpectedSourceKey", scope, {"source": "frozen D6 oracle and actual OSV API v1 responses"}, owner="plan_service")
                core_check = self._insert(db, "CheckSpec", "plan_service", scope, plan_spec_id=core_plan["plan_spec_id"], check_key="d12-dependencies", check_definition_ref=revisions["check"], evidence_profile_ref=requirement, expected_source_ref=expected, driver_revision_ref=revisions["driver"], check_body={"method": "pypi-advisory-range", "product_check": check, "target": target})
                compiled = self._support(db, "CompiledPlanKey", scope, {"plan_spec_id": core_plan["plan_spec_id"], "nodes": [{"key": "dependencies", "check_spec_id": core_check["check_spec_id"]}], "edges": []}, owner="compiler")
                identity = self._support(db, "IdentityBindingKey", scope, {"public_source_only": True, "target_credentials": None}, owner="grant_service")
                binding = self._support(db, "RunBindingSetKey", scope, {"target_snapshot_id": snap["target_snapshot_id"], "compiled_plan_ref": compiled, "plan_spec_id": core_plan["plan_spec_id"], "identity_ref": identity, "product_binding": payload}, owner="orchestrator")
                now = datetime.now(timezone.utc)
                deadline = (now + timedelta(seconds=RUN_SECONDS)).isoformat()
                run = self._insert(db, "Run", "orchestrator", scope, assessment_id=assessment["assessment_id"], plan_spec_id=core_plan["plan_spec_id"], compiled_plan_ref=compiled, binding_set_ref=binding, idempotency_key=key, deadline_at=deadline)
                run_id = run["run_id"]
                task = self._insert(db, "Task", "orchestrator", scope, run_id=run_id, plan_spec_id=core_plan["plan_spec_id"], check_spec_id=core_check["check_spec_id"], graph_node_key="dependencies", deadline_at=deadline)
                operation_id = uid()
                attempt = self._insert(db, "Attempt", "orchestrator", scope, task_id=task["task_id"], attempt_no=1, operation_id=operation_id, deadline_at=deadline)
                # 只有独占准入成功后才分配下一世代，新世代不代表拥有清理旧未知任务的权限。
                control = db.execute("SELECT generation FROM d12_core.controller WHERE profile=%s FOR UPDATE", (PROFILE,)).fetchone()
                generation = control["generation"] + 1 if control else 1
                db.execute("INSERT INTO d12_core.controller VALUES(%s,%s,%s,%s,%s) ON CONFLICT(profile) DO UPDATE SET generation=EXCLUDED.generation,holder_ref=EXCLUDED.holder_ref,pid=EXCLUDED.pid,create_time=EXCLUDED.create_time", (PROFILE, generation, self.holder_ref, self.pid, self.create_time))
                holder = self._support(db, "PrincipalRef", scope, {"role": "supervisor", "profile": PROFILE}, id=self.holder_ref, owner="identity_service")
                lease = self._support(db, "JobLeaseKey", scope, {"attempt_id": attempt["attempt_id"], "holder_ref": holder, "generation": generation, "expires_at": (now + timedelta(seconds=RUN_SECONDS + 45)).isoformat(), "state": "active"}, owner="orchestrator")
                m = {"profile": PROFILE, "workspace_id": ws, "scope_id": scope, "run_id": run_id, "task_id": task["task_id"], "attempt_id": attempt["attempt_id"], "operation_id": operation_id, "target_snapshot_id": snap["target_snapshot_id"], "assessment_id": assessment["assessment_id"], "plan_spec_id": core_plan["plan_spec_id"], "check_spec_id": core_check["check_spec_id"], "generation": generation, "holder_ref": holder, "lease_ref": lease, "identity_ref": identity, "provenance_ref": provenance, "source_assurance_ref": assurance, "driver_revision": revisions["driver"], "deadline_at": deadline, "source_request_limit": SOURCE_LIMIT, "evidence_limits": {"files": 8192, "total_bytes": 256 * 1024 * 1024, "member_bytes": 16 * 1024 * 1024}, "target_key": payload["target_key"], "target": target, "product_binding": payload, "core_contract_sha256": self.contract_hashes, "formal_verdict": None}
                m.update(execution_platform_version=__version__, execution_baseline_sha256=execution_baseline_sha256,
                         tool_version=target["matcher_version"], tool_baseline_sha256=target["matcher_baseline_sha256"],
                         adapter_version=target["adapter_version"], adapter_source_sha256=sha256(working_path(self.root, "product_console/execution_adapter.py").read_bytes()).hexdigest())
                manifest_ref = self._support(db, "ExecutionManifestKey", scope, {"manifest": m, "manifest_digest": digest(m)}, owner="compiler")
                proxy = self._support(db, "ProxyPolicyBindingKey", scope, {"host": "api.osv.dev", "port": 443, "tls_verify": True, "redirects": False}, owner="compiler")
                quota = self._support(db, "QuotaKey", scope, {"http_request_unit": SOURCE_LIMIT, "start_unit": START_LIMIT}, owner="grant_service")
                reservation = self._support(db, "BudgetReservationKey", scope, {"run_id": run_id, "units": {"http_request_unit": SOURCE_LIMIT, "start_unit": START_LIMIT}}, owner="budget_service")
                grant = self._insert(db, "ExecutionGrant", "grant_service", scope, attempt_id=attempt["attempt_id"], manifest_ref=manifest_ref, manifest_digest=digest(m), proxy_policy_binding_id=proxy, holder_ref=holder, control_generation=generation, not_before=now.isoformat(), expires_at=deadline, quota_ref=quota, budget_reservation_ref=reservation, idempotency_key=operation_id)
                backend = self._support(db, "ExecutionBackendKey", scope, {"profile": PROFILE, "no_takeover": True, "parent_pid": self.pid, "parent_create_time": self.create_time}, owner="supervisor")
                self._insert(db, "ExecutionOperation", "supervisor", scope, operation_id=operation_id, attempt_id=attempt["attempt_id"], backend_binding_ref=backend, manifest_ref=manifest_ref, manifest_digest=digest(m), execution_state="preparing", start_requested_at=timestamp())
                db.execute("INSERT INTO d12_core.operations(run_id,workspace,workspace_id,scope_id,manifest) VALUES(%s,%s,%s,%s,%s)", (run_id, self.store.workspace, ws, scope, Jsonb(m)))
                db.execute("INSERT INTO d12_core.locks VALUES(%s,%s,false)", (PROFILE, run_id))
                # 五层各有start／http两类预留，工具启动和源helper启动分别消费对应动作额度。
                for level, account in (("Task", task["task_id"]), ("Run", run_id), ("Assessment", assessment["assessment_id"]), ("Scope", scope), ("Workspace", ws)):
                    for unit, ceiling in (("start_unit", START_LIMIT), ("http_request_unit", SOURCE_LIMIT)):
                        db.execute("INSERT INTO d12_core.budgets VALUES(%s,%s,%s,%s,%s,%s,0,false)", (run_id, level, account, unit, ceiling, ceiling))
                attempt = self._update(db, "Attempt", attempt, "EXQ_preparing", {"server_admission": True}, execution_state="preparing", active_grant_id=grant["grant_id"], job_lease_ref=lease)
                task = self._update(db, "Task", task, "EXQ_preparing", {"server_admission": True}, execution_state="preparing", active_attempt_id=attempt["attempt_id"])
                run = self._update(db, "Run", run, "EXRUN_preparing", {"unique_task_ids": [task["task_id"]]}, execution_state="preparing")
                for kind, body in (("Attempt", attempt), ("Task", task), ("Run", run)):
                    self._update(db, kind, body, "CL_need", {"native_manifest_ref": manifest_ref}, cleanup_state="pending")
                db.execute("INSERT INTO d12_core.outbox VALUES(%s,%s,false)", (run_id, Jsonb({"manifest_digest": digest(m), "operation_id": operation_id})))
                return {"run_id": run_id}
            saved = self._command(db, key, "native.admit", payload, operation)
        return self.detail(saved["run_id"])

    # 对同Scope的Attempt／Task／Run加锁返回，后续转换须分别符合各自冻结状态边。
    def _bodies(self, db, m):
        return [(kind, self._entity(db, kind, m[field], scope=m["scope_id"], lock=True)) for kind, field in (("Attempt", "attempt_id"), ("Task", "task_id"), ("Run", "run_id"))]

    # 把Attempt执行状态同步到原ExecutionOperation，并保留终态结束事实；不是由进度直接推断完成。
    def _mirror(self, db, m, fact):
        attempt = self._entity(db, "Attempt", m["attempt_id"], scope=m["scope_id"])
        operation = self._entity(db, "ExecutionOperation", m["operation_id"], scope=m["scope_id"], lock=True)
        if operation["execution_state"] != attempt["execution_state"]:
            changes = {"execution_state": attempt["execution_state"]}
            if attempt["execution_state"] in TERMINALS:
                changes["confirmed_ended_at"] = attempt["ended_at"]
            self._update(db, "ExecutionOperation", operation, "supervisor_receipt", fact, **changes)

    # operation只能领取一次，且仅原持有者进程可领取；已claimed重读不会触发第二次启动。
    # 启动前取消／到期只领取无启动收尾责任；后续动作准入仍会拒绝，不据领取回执宣称工具已运行。
    def claim(self, run_id, identity=None, expected_version=None):
        with self.store.connect() as db:
            prior = self._operation(db, run_id)
            if prior["claimed"]:
                return {"claimed": False, "manifest": prior["manifest"]}
            row, run, _ = self._guard(db, run_id, identity, expected_version, active=False, executor=True)
            if row["claimed"]:
                return {"claimed": False, "manifest": row["manifest"]}
            m = row["manifest"]
            expired = db.execute("SELECT clock_timestamp() AS now").fetchone()["now"] >= datetime.fromisoformat(m["deadline_at"])
            if row["cancel_reason"] or run["execution_state"] == "cancel_requested" or expired:
                # This operation has never been claimed: no Popen can have
                # happened through this sole dispatch path. Claim only the
                # no-start closeout duty; the action gate still refuses start.
                for kind, body in self._bodies(db, m):
                    fact = {"no_start_claim": True, "deadline_before_start": expired}
                    if expired and not body.get("deadline_exceeded_at"):
                        body = self._update(db, kind, body, "DL_mark", fact, deadline_exceeded_at=timestamp())
                    if body["execution_state"] != "cancel_requested":
                        self._update(db, kind, body, "EX_cancel_request", fact, execution_state="cancel_requested")
                self._mirror(db, m, {"no_start_claim": True})
                db.execute("UPDATE d12_core.operations SET claimed=true,cancel_reason=COALESCE(cancel_reason,'deadline_before_start'),progress=progress || %s WHERE run_id=%s", (Jsonb({"phase": "preparing_closeout", "cancel_requested_at": row["progress"].get("cancel_requested_at", timestamp()), "message": "未启动工具；仅封存取消／到期的本次输入及无启动事实。"}), run_id))
                db.execute("UPDATE d12_core.outbox SET dispatched=true WHERE run_id=%s", (run_id,))
                return {"claimed": True, "manifest": m, "no_start": True}
            self._guard(db, run_id, identity, expected_version, executor=True)
            for kind, body in self._bodies(db, m):
                self._update(db, kind, body, "EXRUN_running" if kind == "Run" else "EXP_running", {"operation_claimed_once": m["operation_id"]}, execution_state="running", **({"started_at": timestamp()} if kind == "Attempt" else {}))
            self._mirror(db, m, {"operation_claimed_once": m["operation_id"]})
            db.execute("UPDATE d12_core.operations SET claimed=true,progress=%s WHERE run_id=%s", (Jsonb({"phase": "running", "updated_at": timestamp()}), run_id))
            db.execute("UPDATE d12_core.outbox SET dispatched=true WHERE run_id=%s", (run_id,))
            return {"claimed": True, "manifest": m}

    # 封闭动作只含tool_start或固定OSV查询／详情，原operation领取和当前执行门通过后才消费额度。
    # 每次新源动作原子消费五层start和http额度并追加账本；原样重放返回execute=false，不再次派发或计费。
    def authorize_exchange(self, run_id, action, identity=None, expected_version=None):
        if type(action) is not dict or set(action) != {"key", "kind", "stage", "host", "path", "method"}:
            raise StoreError("NATIVE_ACTION_FIELDS", "动作字段不符合固定源协议。")
        if action["stage"] not in {"positive", "pilot", "formal"} or not isinstance(action["key"], str) or len(action["key"]) > 256:
            raise StoreError("NATIVE_ACTION_FIELDS", "动作不属于本次固定阶段。")
        if action["kind"] == "tool_start":
            if any(action[field] is not None for field in ("host", "path", "method")):
                raise StoreError("NATIVE_SOURCE_DENIED", "工具启动不能携带源地址。")
            units = ("start_unit",)
        elif action["kind"] in {"osv_query", "osv_detail"}:
            if action["host"] != "api.osv.dev" or not isinstance(action["path"], str):
                raise StoreError("NATIVE_SOURCE_DENIED", "仅允许固定OSV公告源。")
            if action["kind"] == "osv_query":
                valid = action["method"] == "POST" and action["path"] == "/v1/query"
            else:
                import re
                valid = action["method"] == "GET" and re.fullmatch(r"/v1/vulns/[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}", action["path"])
            if not valid:
                raise StoreError("NATIVE_SOURCE_DENIED", "不支持该源动作或路径。")
            units = ("start_unit", "http_request_unit")
        else:
            raise StoreError("NATIVE_SOURCE_DENIED", "未开放该动作类型。")
        with self.store.connect() as db:
            row, _, _ = self._guard(db, run_id, identity, expected_version, executor=True)
            m = row["manifest"]
            if not row["claimed"] or not action["key"].startswith(m["operation_id"] + ":"):
                raise StoreError("NATIVE_OPERATION_NOT_CLAIMED", "动作未绑定已领取的operation。", 409)
            old = db.execute("SELECT * FROM d12_core.actions WHERE operation_id=%s AND key=%s", (m["operation_id"], action["key"])).fetchone()
            if old:
                if old["body"] != action:
                    raise StoreError("NATIVE_ACTION_REPLAY_MISMATCH", "动作幂等键不能改变内容。", 409)
                return {"execute": False, "action_id": str(old["action_id"])}
            if action["kind"] == "tool_start" and db.execute("SELECT 1 FROM d12_core.actions WHERE operation_id=%s AND body->>'kind'='tool_start'", (m["operation_id"],)).fetchone():
                raise StoreError("NATIVE_SECOND_START_DENIED", "同一Attempt不允许再次启动。", 409)
            # 先锁并核齐五个账户，再扣相同单位；任一不足整笔事务回滚，不能部分层消费。
            for unit in units:
                accounts = db.execute("SELECT * FROM d12_core.budgets WHERE run_id=%s AND unit=%s ORDER BY level FOR UPDATE", (run_id, unit)).fetchall()
                if len(accounts) != 5 or any(item["reserved"] < 1 or item["settled"] for item in accounts):
                    raise StoreError("NATIVE_BUDGET_EXHAUSTED", "本次五层额度已不足，不能发送源请求。", 409)
                db.execute("UPDATE d12_core.budgets SET reserved=reserved-1,consumed=consumed+1 WHERE run_id=%s AND unit=%s", (run_id, unit))
            action_id = uid()
            db.execute("INSERT INTO d12_core.actions VALUES(%s,%s,%s,%s,%s)", (m["operation_id"], action["key"], action_id, Jsonb(action), timestamp()))
            return {"execute": True, "action_id": action_id}

    # 进度只作有界观察，终态不回滚；unknown没有迟到进度覆盖入口，collecting仍核原执行身份。
    def progress(self, run_id, payload, identity=None, expected_version=None):
        allowed = {"phase", "stage", "message", "completed", "total"}
        if type(payload) is not dict or set(payload) - allowed or len(canonical(payload)) > 8192:
            raise StoreError("NATIVE_PROGRESS_FIELDS", "阶段观察字段不受支持。")
        with self.store.connect() as db:
            _, run, _ = self._guard(db, run_id, identity, expected_version, active=payload.get("phase") != "collecting", executor=True)
            if run["execution_state"] in TERMINALS:
                return
            if run["execution_state"] == "execution_unknown":
                raise StoreError("NATIVE_UNKNOWN_RETAINED", "未知运行没有迟到进度覆盖入口。", 409)
            db.execute("UPDATE d12_core.operations SET progress=progress || %s WHERE run_id=%s", (Jsonb({**payload, "updated_at": timestamp()}), run_id))

    # 取消先持久锁存原因和时间，再以合法状态边同步三层对象及operation；不会在此声称进程已经停止。
    def cancel(self, run_id, key, reason="user_cancel"):
        if not self.contract.valid_uuid(run_id):
            raise StoreError("NATIVE_RUN_NOT_FOUND", "原生运行标识无效。", 404)
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 512 or "\x00" in reason:
            raise StoreError("NATIVE_CANCEL_REASON", "取消原因需要1至512字符。")
        with self.store.connect() as db:
            # 终态或已有取消原因保持首次事实，重复命令不重写取消时刻。
            def operation():
                prior = self._operation(db, run_id)
                if self._entity(db, "Run", run_id)["execution_state"] in TERMINALS:
                    return {"run_id": run_id}
                row, run, _ = self._guard(db, run_id, active=False)
                if run["execution_state"] in TERMINALS or row["cancel_reason"]:
                    return {"run_id": run_id}
                m = row["manifest"]
                now = timestamp()
                db.execute("UPDATE d12_core.operations SET cancel_reason=%s,progress=progress || %s WHERE run_id=%s", (reason.strip(), Jsonb({"cancel_requested_at": now, "message": "已请求取消，等待真实停止证明。"}), run_id))
                for kind, body in self._bodies(db, m):
                    self._update(db, kind, body, "EX_cancel_request", {"reason": reason, "cancel_requested_at": now}, execution_state="cancel_requested")
                self._mirror(db, m, {"reason": reason, "cancel_requested_at": now})
                return {"run_id": run_id}
            self._command(db, key, "native.cancel:" + run_id, {"reason": reason}, operation)
        return self.detail(run_id)

    # 给自有执行线程读取取消或截止信号；它不是退出证明，也不负责释放资源。
    def cancel_requested(self, run_id):
        with self.store.connect() as db:
            row = self._operation(db, run_id)
            return bool(row["cancel_reason"]) or datetime.now(timezone.utc) >= datetime.fromisoformat(row["manifest"]["deadline_at"])

    # 用本机受信共享密钥给监督回执做HMAC，key_ref仅为密钥摘要；不称独立第三方签名。
    def _sign(self, receipt):
        key = (self.root / "runtime/d12/private/receipt.key").read_bytes()
        return {"receipt": receipt, "signature": hmac.new(key, canonical(receipt).encode(), "sha256").hexdigest(), "key_ref": sha256(key).hexdigest()}

    # 先核封套字段与恒时签名，再核本次完整身份；签名通过不代替后续停止／账本／证据核验。
    def _verify_receipt(self, envelope, m):
        if type(envelope) is not dict or set(envelope) != {"receipt", "signature", "key_ref"}:
            raise StoreError("NATIVE_RECEIPT_REQUIRED", "需要监督者签名的真实收尾事实。")
        expected = self._sign(envelope["receipt"])
        if not isinstance(envelope["signature"], str) or not hmac.compare_digest(expected["signature"], envelope["signature"]) or expected["key_ref"] != envelope["key_ref"]:
            raise StoreError("NATIVE_RECEIPT_SIGNATURE", "收尾事实签名无效。", 409)
        receipt = envelope["receipt"]
        if receipt.get("schema") != "d12-supervised-execution-receipt/v1" or any(receipt.get("identity", {}).get(key) != m[key] for key in IDENTITY):
            raise StoreError("NATIVE_RECEIPT_BINDING", "收尾事实不属于这次原生Attempt。", 409)
        return receipt

    # 父侧源动作计数须等于已准入action行数；这是动作尝试账，不证明每次都取得完整HTTP响应。
    def _assert_source_ledger(self, db, row, receipt):
        m = row["manifest"]
        expected = receipt.get("parent_observation", {}).get("source_requests")
        admitted = db.execute("SELECT count(*) AS n FROM d12_core.actions WHERE operation_id=%s AND body->>'kind' IN('osv_query','osv_detail')", (m["operation_id"],)).fetchone()["n"]
        if type(expected) is not int or expected != admitted:
            raise StoreError("NATIVE_SOURCE_LEDGER_MISMATCH", "监督者源动作数量与当前五层授权账本不一致。", 409)

    # 对未终结的对象追加未知状态，隔离profile锁并保留原预留，不将协调异常当资源已释放。
    def _unknown(self, db, row, reason):
        m = row["manifest"]
        if self._entity(db, "Run", m["run_id"])["execution_state"] in TERMINALS:
            return
        for kind, body in self._bodies(db, m):
            if body["execution_state"] not in TERMINALS and body["execution_state"] != "execution_unknown":
                self._update(db, kind, body, "EX_unknown", {"reason": reason, "retained_responsibility": True}, execution_state="execution_unknown")
        self._mirror(db, m, {"reason": reason})
        db.execute("UPDATE d12_core.locks SET quarantined=true WHERE run_id=%s", (m["run_id"],))
        db.execute("UPDATE d12_core.operations SET progress=progress || %s WHERE run_id=%s", (Jsonb({"phase": "execution_unknown", "message": reason, "updated_at": timestamp()}), m["run_id"]))

    # 原执行者通过身份门后登记未知，不重发旧业务或为未知另建成功回执。
    def mark_unknown(self, run_id, reason):
        with self.store.connect() as db:
            row, _, _ = self._guard(db, run_id, active=False, executor=True)
            self._unknown(db, row, reason)
        return self.detail(run_id)

    # 收尾封套同operation只存一次且不可替换；未确认所有子进程退出时继续标未知，不放行证据终结。
    def closeout(self, run_id, envelope):
        with self.store.connect() as db:
            row, _, _ = self._guard(db, run_id, active=False, executor=True)
            m = row["manifest"]
            receipt = self._verify_receipt(envelope, m)
            if row["receipt"]:
                if row["receipt_sha256"] != digest(envelope):
                    raise StoreError("NATIVE_RECEIPT_IMMUTABLE", "同一operation的收尾原件不可替换。", 409)
                return {"run_id": run_id, "replayed": True}
            db.execute("UPDATE d12_core.operations SET receipt=%s,receipt_sha256=%s WHERE run_id=%s", (Jsonb(envelope), digest(envelope), run_id))
            proof = receipt.get("parent_observation", {})
            self._assert_source_ledger(db, row, receipt)
            if receipt.get("responsibility_retained") is not False or proof.get("exit_confirmed") is not True or proof.get("no_live_children") is not True or receipt.get("execution_state") == "execution_unknown":
                self._unknown(db, row, "监督者未确认全部本次进程结束；占用和预留继续保留。")
        return {"run_id": run_id, "receipt_saved": True}

    # 正常提交仍要求原持有者／PID身份，只有独立具名证据终结路径可使用不同finalizer身份。
    def commit(self, run_id):
        """Normal execution-owner commit; its holder/PID fencing stays enabled."""
        return self._commit_closed_receipt(run_id)

    # 证据终结再按原PID及owned-handle创建时间核世代缺席；权限拒绝保持未知，PID复用不误认旧进程仍活。
    # PID为空时，现有判据要求started不为True且started_at为空；否则拒绝缺失进程身份，不补造PID。
    def _original_processes_absent(self, receipt, manifest):
        proof = receipt.get("parent_observation", {})
        if receipt.get("responsibility_retained") is not False or proof.get("exit_confirmed") is not True or proof.get("no_live_children") is not True:
            raise StoreError("NATIVE_STOP_UNCONFIRMED", "原监督收尾未确认，不能证据服务finalize。", 409)
        facts = [proof, *proof.get("child_facts", [])]
        observations = []
        for fact in facts:
            if fact.get("exit_confirmed") is not True or fact.get("generation") != manifest["generation"]:
                raise StoreError("NATIVE_PROCESS_IDENTITY_REQUIRED", "原进程退出或generation事实不完整。", 409)
            pid, created = fact.get("pid"), fact.get("process_create_time_utc")
            if pid is None:
                if fact.get("started") is True or fact.get("started_at") is not None:
                    raise StoreError("NATIVE_PROCESS_IDENTITY_REQUIRED", "已启动的原进程缺少PID世代。", 409)
                observations.append({"state": "never_started", "pid": None, "generation": manifest["generation"]})
                continue
            try:
                if type(pid) is not int or pid < 1 or not isinstance(created, str):
                    raise ValueError
                original_time = datetime.fromisoformat(created)
                if original_time.utcoffset() is None or fact.get("handle_owned") is not True:
                    raise ValueError
            except (TypeError, ValueError):
                raise StoreError("NATIVE_PROCESS_IDENTITY_REQUIRED", "需要原owned handle取得的PID与创建时间。", 409) from None
            observation = {"pid": pid, "original_create_time_utc": created, "generation": manifest["generation"]}
            try:
                current_time = psutil.Process(pid).create_time()
            except psutil.NoSuchProcess:
                observation["state"] = "original_generation_absent"
            except (psutil.AccessDenied, OSError):
                raise StoreError("NATIVE_PROCESS_INSPECTION_UNKNOWN", "无法独立核原进程世代，停止证明保持未知。", 409) from None
            else:
                if abs(current_time - original_time.timestamp()) < .001:
                    raise StoreError("NATIVE_PROCESS_STILL_ALIVE", "原执行进程世代仍存在，拒绝finalize。", 409)
                observation.update(state="PID_reused_original_generation_absent", current_create_time_utc=datetime.fromtimestamp(current_time, timezone.utc).isoformat())
            observations.append(observation)
        return observations

    # 只终结已有不可变签名且已停止的原回执，不claim、不续租、不改generation，也不恢复unknown。
    # 记录实际finalizer代码／基线和原进程复核事实，之后再进最终事务重核，不以审计字典充当授权通行证。
    def finalize_closed_receipt(self, run_id):
        """Evidence-owner finalization, never an execution/holder takeover.

        Only an already immutable, signed closed receipt can enter this path.
        It does not claim, start, renew a lease, change generation or impersonate
        the original coordinator. The caller process is recorded as finalizer.
        """
        if not self.contract.valid_uuid(run_id):
            raise StoreError("NATIVE_RUN_NOT_FOUND", "原生运行标识无效。", 404)
        with self.store.connect() as db:
            row = self._operation(db, run_id)
            if row["observation_id"]:
                return self._detail(db, run_id)
            run = self._entity(db, "Run", run_id)
            if run["execution_state"] == "execution_unknown":
                raise StoreError("NATIVE_UNKNOWN_RETAINED", "该路径不恢复未知执行。", 409)
            if not row["receipt"]:
                raise StoreError("NATIVE_RECEIPT_REQUIRED", "没有原始签名收尾，不能finalize。", 409)
            if digest(row["receipt"]) != row["receipt_sha256"]:
                raise StoreError("NATIVE_RECEIPT_DIGEST", "持久收尾摘要不一致。", 409)
            receipt = self._verify_receipt(row["receipt"], row["manifest"])
            expected_version = run["row_version"]
            manifest = row["manifest"]
        from . import __version__
        from .execution_activation import require_execution
        if self.store.workspace.startswith("engineering-"):
            baseline_sha256 = "engineering-unfrozen-finalization-fixture"
        else:
            baseline_sha256 = require_execution(self.root)["execution_baseline_sha256"]
        observations = self._original_processes_absent(receipt, manifest)
        finalizer = {"authority": "evidence_service.closed_receipt_finalize", "logical_owner": "evidence_service",
                     "pid": os.getpid(), "process_create_time": psutil.Process().create_time(),
                     "actor": self.store.actor, "version": __version__, "recorded_at": timestamp(),
                     "source_sha256": sha256(Path(__file__).read_bytes()).hexdigest(),
                     "core_contract_source_sha256": sha256(Path(__file__).with_name("core_contract.py").read_bytes()).hexdigest(),
                     "finalizer_baseline_sha256": baseline_sha256,
                     "original_execution_baseline_sha256": manifest["execution_baseline_sha256"],
                     "receipt_sha256": row["receipt_sha256"], "original_process_checks": observations}
        return self._commit_closed_receipt(run_id, finalizer=finalizer, expected_version=expected_version)

    # 先核停止及封存文件集合，再在同事务重核原世代／回执／动作账本，提交Artifact与Observation。
    # 只有证据、状态转换和五层结算全部成功才删除profile锁；Observation保留formal_verdict=None，不写正式安全结论。
    def _commit_closed_receipt(self, run_id, *, finalizer=None, expected_version=None):
        with self.store.connect() as db:
            row = self._operation(db, run_id)
            if row["observation_id"]:
                return self.detail(run_id)
            if not row["receipt"]:
                raise StoreError("NATIVE_RECEIPT_REQUIRED", "尚无真实收尾事实。", 409)
            m = row["manifest"]
            receipt = self._verify_receipt(row["receipt"], m)
        proof, evidence = receipt.get("parent_observation", {}), receipt.get("evidence", {})
        if receipt.get("responsibility_retained") is not False or proof.get("exit_confirmed") is not True or proof.get("no_live_children") is not True:
            raise StoreError("NATIVE_STOP_UNCONFIRMED", "执行停止未确认，不能提交终态或释放占用。", 409)
        if not evidence.get("sealed"):
            raise StoreError("NATIVE_EVIDENCE_UNCOMMITTED", "本次证据尚未封存，运行保留责任及占用。", 409)
        from .execution_evidence import verify_evidence
        try:
            verify_evidence(self.root, m, evidence)
        except (ValueError, OSError):
            raise StoreError("NATIVE_EVIDENCE_INVALID", "本次证据文件集合或摘要不匹配，未提交Observation。", 409) from None
        with self.store.connect() as db:
            row, run, _ = self._guard(db, run_id, expected_version=expected_version, active=False, executor=finalizer is None)
            if row["observation_id"]:
                return self._detail(db, run_id)
            if run["execution_state"] == "execution_unknown":
                raise StoreError("NATIVE_UNKNOWN_RETAINED", "未知执行没有自动恢复或释放入口。", 409)
            m = row["manifest"]
            scope = m["scope_id"]
            self._assert_source_ledger(db, row, receipt)
            finalization_audit = None
            if finalizer is not None:
                # The fresh guard above still locks the ORIGINAL controller,
                # generation, holder and lease. Only evidence ownership differs.
                if row["receipt_sha256"] != finalizer.get("receipt_sha256") or digest(row["receipt"]) != row["receipt_sha256"]:
                    raise StoreError("NATIVE_RECEIPT_DIGEST", "原始收尾已不一致，拒绝finalize。", 409)
                from . import __version__
                if (finalizer.get("authority") != "evidence_service.closed_receipt_finalize"
                        or finalizer.get("logical_owner") != "evidence_service"
                        or finalizer.get("pid") != os.getpid()
                        or abs(finalizer.get("process_create_time", 0) - psutil.Process().create_time()) >= .001
                        or finalizer.get("version") != __version__
                        or finalizer.get("source_sha256") != sha256(Path(__file__).read_bytes()).hexdigest()
                        or finalizer.get("original_execution_baseline_sha256") != m["execution_baseline_sha256"]):
                    raise StoreError("NATIVE_FINALIZER_IDENTITY", "证据服务finalizer身份或实际代码不匹配。", 409)
                if not self.store.workspace.startswith("engineering-"):
                    from .execution_activation import require_execution
                    if require_execution(self.root)["execution_baseline_sha256"] != finalizer.get("finalizer_baseline_sha256"):
                        raise StoreError("NATIVE_FINALIZER_IDENTITY", "finalizer冻结基线不匹配。", 409)
                # Do not rely on an audit dict as a bypass capability: repeat
                # the independent process-generation check under the final CAS.
                current_process_checks = self._original_processes_absent(receipt, m)
                owner = db.execute("SELECT current_user AS role").fetchone()["role"]
                full = {**finalizer, "original_process_checks": current_process_checks, "recorded_at": timestamp(), "database_role": owner}
                audit_ref = self._support(db, "EvidenceFinalizationKey", scope, full, owner="evidence_service")
                finalization_audit = {key: value for key, value in full.items() if key != "original_process_checks"}
                finalization_audit.update(audit_ref=audit_ref, original_process_checks_sha256=digest(full["original_process_checks"]), checked_original_process_count=len(full["original_process_checks"]))
            retention = db.execute("SELECT id FROM d12_core.entities WHERE kind='RegisteredRevisionKey' AND workspace_id=%s AND scope_id=%s AND body->>'definition_kind'='retention'", (self.workspace_id, scope)).fetchone()["id"]
            artifact_ids = []
            for entry in evidence["files"]:
                version = self._object_version(db, scope, evidence["relative_root"], entry)
                upload = self._support(db, "UploadSessionKey", scope, {"run_id": run_id, "receipt_sha256": row["receipt_sha256"]}, owner="evidence_service")
                artifact = self._insert(db, "Artifact", "evidence_service", scope, artifact_state="committed", object_version_ref=version, upload_session_ref=upload, sha256=entry["sha256"], size_bytes=entry["size"], media_type="application/octet-stream", provenance_ref=m["provenance_ref"], retention_policy_ref=str(retention), committed_at=timestamp())
                artifact_ids.append(artifact["artifact_id"])
            aset = self._support(db, "ArtifactSetKey", scope, {"artifact_ids": artifact_ids, "evidence": evidence}, owner="evidence_service")
            observer = self._support(db, "PrincipalRef", scope, {"role": "supervisor", "profile": PROFILE}, id=m["holder_ref"], owner="identity_service")
            observation_schema = db.execute("SELECT id FROM d12_core.entities WHERE kind='RegisteredRevisionKey' AND workspace_id=%s AND scope_id=%s AND body->>'definition_kind'='observation_schema'", (self.workspace_id, scope)).fetchone()["id"]
            observation = self._insert(db, "Observation", "evidence_service", scope, origin_kind="platform_execution", attempt_id=m["attempt_id"], related_task_id=m["task_id"], target_snapshot_id=m["target_snapshot_id"], observed_by_ref=observer, occurred_at=proof.get("finished_at") or timestamp(), committed_at=timestamp(), observation_schema_ref=str(observation_schema), payload={"tool_result": receipt.get("result"), "supervisor_receipt_sha256": row["receipt_sha256"], "execution_outcome": receipt.get("execution_state"), "formal_verdict": None, "independently_reviewed": False, **({"evidence_finalization": finalization_audit} if finalization_audit else {})}, artifact_set_ref=aset, provenance_ref=m["provenance_ref"], source_assurance_ref=m["source_assurance_ref"])
            completion = self._support(db, "CompletionManifestKey", scope, {"attempt_id": m["attempt_id"], "operation_id": m["operation_id"], "artifact_ids": artifact_ids, "observation_id": observation["observation_id"], "receipt_sha256": row["receipt_sha256"], "cleanup_confirmed": True, **({"evidence_finalization": finalization_audit} if finalization_audit else {})}, owner="evidence_service")
            state = receipt.get("execution_state")
            outcome = "completed" if state == "completed" else "cancelled" if state in {"cancelled", "timed_out"} else "error"
            finished = proof.get("finished_at") or timestamp()
            # 取消与结束裁决使用持久取消时间和监督回执结束时间；不能由前端进度到达先后改判。
            cancellation_at = row["progress"].get("cancel_requested_at")
            if cancellation_at and finished >= cancellation_at:
                outcome = "cancelled"
            for kind, body in self._bodies(db, m):
                fact = {"receipt_sha256": row["receipt_sha256"], "observation_id": observation["observation_id"], "actual_stop_confirmed": True, "cleanup_confirmed": True, "execution_outcome": outcome, **({"evidence_finalization": finalization_audit} if finalization_audit else {})}
                if state == "timed_out" and not body.get("deadline_exceeded_at"):
                    body = self._update(db, kind, body, "DL_mark", fact, deadline_exceeded_at=finished)
                if body["cleanup_state"] != "cleaned":
                    body = self._update(db, kind, body, "CL_done", fact, cleanup_state="cleaned")
                current = body["execution_state"]
                if outcome == "completed":
                    if current in {"cancel_requested", "cancel_pending"}:
                        edge = "EX_cancel_completed"
                    else:
                        if current != "collecting":
                            body = self._update(db, kind, body, "EXRUN_collecting" if kind == "Run" else "EXR_collect", fact, execution_state="collecting")
                        if kind == "Attempt":
                            self._mirror(db, m, fact)
                        edge = "EXC_complete"
                elif outcome == "cancelled":
                    if current not in {"cancel_requested", "cancel_pending"}:
                        body = self._update(db, kind, body, "EX_cancel_request", fact, execution_state="cancel_requested")
                    edge = "EX_cancel_stopped"
                else:
                    edge = "EXP_error" if current == "preparing" else "EXR_error"
                self._update(db, kind, body, edge, fact, execution_state=outcome, ended_at=finished, **({"completion_manifest_ref": completion} if kind == "Attempt" else {}))
            self._mirror(db, m, {"trusted_closed_receipt": row["receipt_sha256"], **({"evidence_finalization": finalization_audit} if finalization_audit else {})})
            db.execute("UPDATE d12_core.operations SET observation_id=%s,files=%s,progress=progress || %s WHERE run_id=%s", (observation["observation_id"], Jsonb(evidence["files"]), Jsonb({"phase": outcome, "updated_at": timestamp()}), run_id))
            # 提交终态后才在同事务结清剩余预留及移除锁，失败不会提前释放责任。
            db.execute("UPDATE d12_core.budgets SET reserved=0,settled=true WHERE run_id=%s", (run_id,))
            db.execute("DELETE FROM d12_core.locks WHERE run_id=%s", (run_id,))
            return self._detail(db, run_id)

    # 仅把已提交Observation关联的文件暴露给下载；组件统计取本次formal结果，正例／校准单列。
    def _detail(self, db, run_id):
        row = self._operation(db, run_id)
        m = row["manifest"]
        run = self._entity(db, "Run", run_id)
        task = self._entity(db, "Task", m["task_id"])
        attempt = self._entity(db, "Attempt", m["attempt_id"])
        receipt = row["receipt"]["receipt"] if row["receipt"] else {}
        complete_result = receipt.get("result") or {}
        result = deepcopy(complete_result.get("formal") or {})
        result["conclusion_counts"] = result.get("counts", result.get("conclusion_counts", {}))
        files = row["files"] if row["observation_id"] else []
        return {"run_id": run_id, "task_id": m["task_id"], "attempt_id": m["attempt_id"], "operation_id": m["operation_id"], "execution_state": run["execution_state"], "cleanup_state": run["cleanup_state"], "row_version": run["row_version"], "phase": run["execution_state"] if run["execution_state"] in TERMINALS | {"execution_unknown"} else row["progress"].get("stage", row["progress"].get("phase", run["execution_state"])), "progress": row["progress"], "created_at": run["created_at"], "deadline_at": run["deadline_at"], "ended_at": run["ended_at"], "source_kind": "native_run", "profile": PROFILE, "formal_verdict": None,
                "bindings": {**m["product_binding"], **{key: m[key] for key in IDENTITY}, "target": m["target"], "input_sha256": m["target"]["input_sha256"]}, "result": result, "components": result.get("components", []), "conclusion_counts": result["conclusion_counts"], "stages": complete_result.get("stages", []), "blocked_reason": complete_result.get("blocked_reason") or receipt.get("failure"), "source_requests": receipt.get("parent_observation", {}).get("source_requests"), "files": files, "report_file_id": receipt.get("report_file_id") if files else None, "evidence": receipt.get("evidence"), "parent_observation": receipt.get("parent_observation"),
                "run": run, "task": task, "attempt": attempt, "operation": self._entity(db, "ExecutionOperation", m["operation_id"]), "scope": self._entity(db, "Scope", m["scope_id"]), "target_snapshot": self._entity(db, "TargetSnapshot", m["target_snapshot_id"]), "plan_spec": self._entity(db, "PlanSpec", m["plan_spec_id"]), "observation": self._entity(db, "Observation", str(row["observation_id"])) if row["observation_id"] else None,
                "budgets": db.execute("SELECT level,account_id::text,unit,ceiling,reserved,consumed,settled FROM d12_core.budgets WHERE run_id=%s ORDER BY level,unit", (run_id,)).fetchall(),
                "warnings": ["公告命中不等于可利用，未命中不等于安全。", "本次为原生执行观察，未经独立复核；无正式Evaluation。"]}

    # 具名运行必须是UUID且属于当前工作区，不按无效ID返回空成功。
    def detail(self, run_id):
        if not self.contract.valid_uuid(run_id):
            raise StoreError("NATIVE_RUN_NOT_FOUND", "原生运行标识无效。", 404)
        with self.store.connect() as db:
            return self._detail(db, run_id)

    # 从真实Run／operation关联投影列表，产品计划不维护第二套运行状态。
    def list(self):
        with self.store.connect() as db:
            rows = db.execute("SELECT o.run_id FROM d12_core.operations o JOIN d12_core.entities e ON e.kind='Run' AND e.id=o.run_id AND e.workspace_id=o.workspace_id AND e.scope_id=o.scope_id WHERE o.workspace=%s ORDER BY e.body->>'created_at' DESC,o.run_id DESC", (self.store.workspace,)).fetchall()
            return [{key: value for key, value in self._detail(db, str(row["run_id"])).items() if key in {"run_id", "task_id", "attempt_id", "operation_id", "execution_state", "cleanup_state", "phase", "row_version", "progress", "created_at", "deadline_at", "ended_at", "bindings", "conclusion_counts", "source_kind", "formal_verdict"}} for row in rows]

    # 必须已有Observation且成员ID属于本Run，再交证据读取器核当前原字节，缺失／摘要变化暂停提供。
    def read_file(self, run_id, file_id):
        if not self.contract.valid_uuid(run_id):
            raise StoreError("NATIVE_RUN_NOT_FOUND", "原生运行标识无效。", 404)
        with self.store.connect() as db:
            row = self._operation(db, run_id)
            if not row["observation_id"]:
                raise StoreError("NATIVE_EVIDENCE_UNCOMMITTED", "本次运行尚无已提交证据。", 409)
            entry = next((entry for entry in row["files"] if entry["id"] == file_id), None)
            if not entry:
                raise StoreError("NATIVE_FILE_NOT_FOUND", "本次运行没有这个证据成员。", 404)
            evidence = row["receipt"]["receipt"]["evidence"]
        from .execution_evidence import read_file
        try:
            raw = read_file(self.root, run_id, {**entry, "_evidence_root": evidence["relative_root"]})
        except (ValueError, OSError):
            raise StoreError("NATIVE_EVIDENCE_INVALID", "证据当前缺失或摘要不一致。", 409) from None
        return entry, raw


class ExecutionManager:
    # 创建管理器会检查原协调器责任；不是纯只读构造，也不自动恢复旧任务执行。
    def __init__(self, repo):
        self.repo = repo
        self._lock = threading.Lock()
        self._threads = {}
        self.recover_unknown()

    # 以数据库profile锁判断活动或残留责任，不能因线程列表为空就说可以退出。
    def has_active(self):
        with self.repo.store.connect() as db:
            return db.execute("SELECT 1 FROM d12_core.locks WHERE resource_key=%s", (PROFILE,)).fetchone() is not None

    # 允许服务退出的依据是无保留profile责任，而不是仅收到停止请求。
    def shutdown_ready(self):
        return not self.has_active()

    # 原协调器精确PID世代确认缺席才追加unknown；无法检查或仍活时不作死亡推断，不接管／重发。
    def recover_unknown(self):
        with self.repo.store.connect() as db:
            control = db.execute("SELECT * FROM d12_core.controller WHERE profile=%s FOR UPDATE", (PROFILE,)).fetchone()
            if not control:
                return []
            try:
                alive = abs(psutil.Process(control["pid"]).create_time() - control["create_time"]) < .001
            except psutil.NoSuchProcess:
                alive = False
            except (psutil.AccessDenied, OSError):
                # Inability to inspect is not proof of process death.
                return []
            if alive:
                return []
            rows = db.execute("SELECT o.* FROM d12_core.operations o JOIN d12_core.locks l ON l.run_id=o.run_id WHERE o.workspace=%s", (self.repo.store.workspace,)).fetchall()
            result = []
            for row in rows:
                self.repo._unknown(db, row, "原协调器精确PID／创建时间已不存在；未重发，旧进程及证据责任保留待核。")
                result.append(str(row["run_id"]))
            return result

    # 仅原持有者、未领取且处于可领取状态才启协调线程；线程存在不等于工具已获准启动。
    def start(self, run_id):
        with self._lock:
            thread = self._threads.get(run_id)
            if thread and thread.is_alive():
                return False
            current = self.repo.detail(run_id)
            if current["execution_state"] not in {"preparing", "cancel_requested"}:
                return False
            if current["bindings"]["holder_ref"] != self.repo.holder_ref:
                return False
            with self.repo.store.connect() as db:
                if self.repo._operation(db, run_id)["claimed"]:
                    return False
            thread = threading.Thread(target=self._execute, args=(run_id,), name="d12-" + run_id, daemon=True)
            self._threads[run_id] = thread
            thread.start()
            return True

    # 严格顺序为领取→适配器监督→签名收尾→无保留责任才提交；执行动作每次仍走仓库准入回调。
    # 已确认停止但证据提交故障记evidence_pending并留锁，其余异常保留unknown，均不自动重跑。
    def _execute(self, run_id):
        from .execution_adapter import run_worker
        try:
            claimed = self.repo.claim(run_id)
            if not claimed["claimed"]:
                return
            manifest = claimed["manifest"]
            receipt = run_worker(self.repo.root, manifest,
                lambda action: self.repo.authorize_exchange(run_id, action, identity=manifest),
                lambda progress: self.repo.progress(run_id, progress, identity=manifest),
                lambda: self.repo.cancel_requested(run_id))
            self.repo.closeout(run_id, self.repo._sign(receipt))
            if receipt.get("responsibility_retained") is False:
                self.repo.commit(run_id)
        except Exception as exc:
            try:
                if "receipt" in locals() and receipt.get("responsibility_retained") is False and receipt.get("parent_observation", {}).get("no_live_children") is True:
                    with self.repo.store.connect() as db:
                        self.repo._guard(db, run_id, active=False, executor=True)
                        db.execute("UPDATE d12_core.operations SET progress=progress || %s WHERE run_id=%s", (Jsonb({"phase": "evidence_pending", "message": "本次进程已确认停止，但证据提交未完成：" + type(exc).__name__ + "；占用和预留保留，未自动重跑。", "updated_at": timestamp()}), run_id))
                else:
                    self.repo.mark_unknown(run_id, "原生执行协调异常：" + type(exc).__name__ + "；未自动重跑，责任保留。")
            except Exception:
                pass
