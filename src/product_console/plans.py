# 产品层计划草稿：正文版本只追加，计划头部以 row_version 控制并发更新。
# 登记快照、内容审阅与核心执行授权是三件事；本仓库的保存／审阅操作不创建 Run。
"""Product plan drafts, append-only content versions and local content reviews.

These records are never core PlanSpec, CompiledPlan, Scope or execution objects.
Every revision binds registration data and capability descriptions as observed
when it was saved. A review records reading, not execution authorization.
"""
from __future__ import annotations

from copy import deepcopy
from hashlib import sha256
import re
import uuid

import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb

from .store import SCHEMA, StoreError, canonical, timestamp


PLAN_FIELDS = {"subject_id", "kind", "title", "purpose", "scope", "exclusions", "constraints", "checks"}
CHECK_FIELDS = {"id", "capability_id", "selection_reason", "target", "expected", "expected_source", "evidence_required", "unknowns"}
_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")


# 显式初始化产品计划表及最小写权限；迁移锁避免并发建表，版本与审阅表禁止覆盖／删除。
def initialize_plans(admin, app_role="d9_console"):
    """Append the product-only schema without modifying the D9 data tables."""
    with psycopg.connect(**admin) as db:
        db.execute(sql.SQL("SET LOCAL search_path TO {}").format(sql.Identifier(SCHEMA)))
        db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", ("d10_product.plans.v1",))
        db.execute("SET LOCAL lock_timeout TO '5s'")
        before = db.execute("SELECT to_regclass(%s)", (SCHEMA + ".product_plans",)).fetchone()[0]
        db.execute("""
            CREATE TABLE IF NOT EXISTS product_plans (
                workspace text NOT NULL, id text NOT NULL, subject_id text NOT NULL,
                kind text NOT NULL CHECK(kind IN ('quality','security')),
                title text NOT NULL, current_revision integer NOT NULL CHECK(current_revision > 0),
                row_version integer NOT NULL CHECK(row_version > 0),
                created_at text NOT NULL, updated_at text NOT NULL,
                PRIMARY KEY(workspace,id),
                FOREIGN KEY(workspace,subject_id) REFERENCES subjects(workspace,id)
            );
            CREATE TABLE IF NOT EXISTS product_plan_revisions (
                workspace text NOT NULL, plan_id text NOT NULL,
                revision integer NOT NULL CHECK(revision > 0), body jsonb NOT NULL,
                body_sha256 text NOT NULL CHECK(body_sha256 ~ '^[0-9a-f]{64}$'),
                subject_snapshot jsonb NOT NULL, capability_snapshots jsonb NOT NULL,
                created_at text NOT NULL,
                PRIMARY KEY(workspace,plan_id,revision),
                UNIQUE(workspace,plan_id,revision,body_sha256),
                FOREIGN KEY(workspace,plan_id) REFERENCES product_plans(workspace,id)
            );
            CREATE TABLE IF NOT EXISTS product_plan_reviews (
                workspace text NOT NULL, id text NOT NULL, plan_id text NOT NULL,
                revision integer NOT NULL, body_sha256 text NOT NULL,
                comment text NOT NULL, actor text NOT NULL, created_at text NOT NULL,
                PRIMARY KEY(workspace,id),
                FOREIGN KEY(workspace,plan_id,revision,body_sha256)
                    REFERENCES product_plan_revisions(workspace,plan_id,revision,body_sha256)
            );
        """)
        db.execute(sql.SQL("GRANT SELECT,INSERT,UPDATE ON {}.product_plans TO {}").format(sql.Identifier(SCHEMA), sql.Identifier(app_role)))
        for table in ("product_plan_revisions", "product_plan_reviews"):
            db.execute(sql.SQL("GRANT SELECT,INSERT ON {}.{} TO {}").format(sql.Identifier(SCHEMA), sql.Identifier(table), sql.Identifier(app_role)))
            db.execute(sql.SQL("REVOKE UPDATE,DELETE ON {}.{} FROM {}").format(sql.Identifier(SCHEMA), sql.Identifier(table), sql.Identifier(app_role)))
        db.execute(sql.SQL("REVOKE DELETE ON {}.product_plans FROM {}").format(sql.Identifier(SCHEMA), sql.Identifier(app_role)))
        if before is None:
            db.execute("INSERT INTO audit(workspace,actor,action,subject,recorded_at) VALUES ('schema',current_user,'migration.0003_product_plans','product-only drafts/revisions/reviews',%s)", (timestamp(),))
    return {"migration": "0003_product_plans", "changed": before is None, "core_plan_objects_written": False}


# 先核类型、长度及 NUL，再去首尾空白；必填约束针对归一化后的文本。
def _text(value, field, maximum, *, required=False):
    if not isinstance(value, str) or len(value) > maximum or "\x00" in value:
        raise StoreError("PLAN_FIELD_INVALID", f"{field} 的类型或长度不符合要求。")
    value = value.strip()
    if required and not value:
        raise StoreError("PLAN_FIELD_REQUIRED", f"请填写{field}。")
    return value


# 使用精确 int 类型排除 Python 中同属整数的 bool，避免 True 被当成版本1。
def _positive(value, field):
    if type(value) is not int or value < 1:
        raise StoreError("PLAN_VERSION_REQUIRED", f"{field}需要正整数。")
    return value


# 管理一个 Store 工作区的计划；能力目录在构造时深拷贝，避免外部对象随后变更。
class PlanRepository:
    # 能力按 ID 索引；之后保存版本时会再复制该版本所选能力。
    def __init__(self, store, capabilities):
        self.store = store
        self.capabilities = {item["id"]: deepcopy(item) for item in capabilities}

    # 字段集合封闭校验，检查项限定1–20个且 ID 唯一；质量／安全能力不能跨专业混选。
    # 允许预期等描述暂缺，但缺口由详情明确列出，不能因草稿保存成功就视为可执行。
    def _payload(self, payload):
        if type(payload) is not dict or set(payload) != PLAN_FIELDS:
            raise StoreError("PLAN_FIELDS", "计划字段不完整或包含未知字段。")
        body = {"subject_id": _text(payload["subject_id"], "关联对象", 128, required=True),
                "kind": _text(payload["kind"], "专业类型", 16, required=True),
                "title": _text(payload["title"], "计划名称", 160, required=True),
                "purpose": _text(payload["purpose"], "计划目的", 3000, required=True),
                "scope": _text(payload["scope"], "检查范围", 4000),
                "exclusions": _text(payload["exclusions"], "排除范围", 4000),
                "constraints": _text(payload["constraints"], "运行限制", 4000)}
        if body["kind"] not in ("quality", "security"):
            raise StoreError("PLAN_KIND_INVALID", "计划类型只能是质量或安全。")
        checks = payload["checks"]
        if type(checks) is not list or not 1 <= len(checks) <= 20:
            raise StoreError("PLAN_CHECK_COUNT", "计划需要1至20个检查项。")
        normalized, seen = [], set()
        for check in checks:
            if type(check) is not dict or set(check) != CHECK_FIELDS:
                raise StoreError("PLAN_CHECK_FIELDS", "检查项字段不完整或包含未知字段。")
            item = {"id": _text(check["id"], "检查项标识", 128, required=True),
                    "capability_id": _text(check["capability_id"], "能力标识", 128, required=True)}
            if not _KEY.fullmatch(item["id"]) or item["id"] in seen:
                raise StoreError("PLAN_CHECK_ID", "检查项需要不重复的规范标识。")
            seen.add(item["id"])
            capability = self.capabilities.get(item["capability_id"])
            if capability is None:
                raise StoreError("PLAN_CAPABILITY_UNKNOWN", "选中的能力未登记。")
            if capability.get("domain") != body["kind"]:
                raise StoreError("PLAN_CAPABILITY_KIND", "检查能力与计划专业类型不匹配。")
            for field, maximum in (("selection_reason", 2000), ("target", 2048), ("expected", 3000),
                                   ("expected_source", 2048), ("unknowns", 3000)):
                item[field] = _text(check[field], field, maximum)
            evidence = check["evidence_required"]
            if type(evidence) is not list or len(evidence) > 20:
                raise StoreError("PLAN_EVIDENCE_INVALID", "证据要求需要最多20条文本。")
            item["evidence_required"] = [_text(value, "证据要求", 512, required=True) for value in evidence]
            normalized.append(item)
        body["checks"] = normalized
        return body

    # 仅在当前工作区读计划头；写事务可要求 FOR UPDATE，读详情不取得更新锁。
    def _head(self, db, plan_id, *, lock=False):
        suffix = " FOR UPDATE" if lock else ""
        row = db.execute("SELECT * FROM product_plans WHERE workspace=%s AND id=%s" + suffix,
                         (self.store.workspace, plan_id)).fetchone()
        if row is None:
            raise StoreError("PLAN_NOT_FOUND", "当前工作区中没有这个计划。", 404)
        return row

    # 质量计划绑定项目、安全计划绑定资产组；这里复制的是产品登记资料，不是核心 TargetSnapshot。
    def _snapshots(self, db, body):
        subject = self.store._subject(db, body["subject_id"])
        required_kind = "project" if body["kind"] == "quality" else "asset_group"
        if subject["kind"] != required_kind:
            raise StoreError("PLAN_SUBJECT_KIND", "质量计划需关联项目，安全计划需关联独立资产组。")
        # These are product-registration fields, not a core TargetSnapshot.
        subject_snapshot = deepcopy(dict(subject))
        subject_snapshot["snapshot_kind"] = "registration_snapshot"
        capabilities = [deepcopy(self.capabilities[item["capability_id"]]) for item in body["checks"]]
        return subject_snapshot, capabilities

    # 正文、关联对象快照和能力快照共同参与摘要，不能仅凭标题或正文相同视为同一版本。
    @staticmethod
    def _digest(body, subject_snapshot, capabilities):
        value = {"body": body, "subject_snapshot": subject_snapshot, "capability_snapshots": capabilities}
        return sha256(canonical(value).encode("utf-8")).hexdigest()

    # 在调用方事务内追加完整内容版本；生成摘要所用资料与实际插入资料来自同次快照。
    def _insert_revision(self, db, plan_id, number, body):
        subject, capabilities = self._snapshots(db, body)
        digest = self._digest(body, subject, capabilities)
        db.execute("INSERT INTO product_plan_revisions VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                   (self.store.workspace, plan_id, number, Jsonb(body), digest, Jsonb(subject), Jsonb(capabilities), timestamp()))

    # 把缺预期、未知项及保存时能力未开放转换为可见缺口；不追改历史能力快照。
    def _gaps(self, revision):
        body, snapshots = revision["body"], revision["capability_snapshots"]
        gaps = ["保存／审阅不触发执行；固定依赖清单需另行创建原生任务，其他方法仍未开放。"]
        if not body["scope"]:
            gaps.append("计划尚未填写检查范围。")
        if not body["constraints"]:
            gaps.append("计划尚未填写运行限制与停止／清理要求。")
        for index, check in enumerate(body["checks"]):
            label = f"检查项{index + 1}（{check['id']}）"
            for field, name in (("selection_reason", "选择理由"), ("target", "检查目标"),
                                ("expected", "预期"), ("expected_source", "预期来源")):
                if not check[field]:
                    gaps.append(label + "缺少" + name + "。")
            if not check["evidence_required"]:
                gaps.append(label + "尚未列出证据要求。")
            if check["unknowns"]:
                gaps.append(label + "未知项：" + check["unknowns"])
            capability = snapshots[index]
            if "未实现" in capability.get("implementation", ""):
                gaps.append(label + "保存时的能力实现缺口：" + capability["implementation"])
            if capability.get("availability") not in {"可执行", "限定开放"}:
                gaps.append(label + "保存时未开放：" + capability.get("reason", "能力未开放。"))
        return gaps

    # 详情可选历史正文，但头部的审阅状态始终针对当前正文；不可把旧版审阅移给新版。
    # 对象变更只比较登记 row_version，不据此推断实际目标内容是否相同。
    def _detail(self, db, plan_id, revision=None):
        head = self._head(db, plan_id)
        number = head["current_revision"] if revision is None else _positive(revision, "内容版本")
        row = db.execute("SELECT * FROM product_plan_revisions WHERE workspace=%s AND plan_id=%s AND revision=%s",
                         (self.store.workspace, plan_id, number)).fetchone()
        if row is None:
            raise StoreError("PLAN_REVISION_NOT_FOUND", "计划没有这个内容版本。", 404)
        current_reviewed = bool(db.execute("SELECT 1 FROM product_plan_reviews WHERE workspace=%s AND plan_id=%s AND revision=%s LIMIT 1",
                                          (self.store.workspace, plan_id, head["current_revision"])).fetchone())
        plan = {key: head[key] for key in ("id", "title", "kind", "subject_id", "current_revision", "row_version", "created_at", "updated_at")}
        plan["review_state"] = "reviewed" if current_reviewed else "draft"
        plan["execution_enabled"] = False
        content = {"number": row["revision"], "body": row["body"], "body_sha256": row["body_sha256"],
                   "subject_snapshot": row["subject_snapshot"], "capability_snapshots": row["capability_snapshots"], "created_at": row["created_at"]}
        reviews = db.execute("SELECT id,revision,body_sha256,comment,actor,created_at FROM product_plan_reviews WHERE workspace=%s AND plan_id=%s AND revision=%s ORDER BY created_at,id",
                             (self.store.workspace, plan_id, number)).fetchall()
        current_subject = self.store._subject(db, row["subject_snapshot"]["id"])
        changed = current_subject["row_version"] != row["subject_snapshot"]["row_version"]
        return {"id": plan_id, "plan": plan, "revision": content, "reviews": reviews,
                "gaps": self._gaps(content), "execution_enabled": False, "subject_changed": changed}

    # 创建首个正文版本并回读；幂等键、回执和审计由 Store.command 在同一事务处理。
    def create(self, payload, key):
        body = self._payload(payload)
        # 先核对象及能力快照，再写计划头／版本；任一步失败由外层事务整体回滚。
        def operation(db):
            self._snapshots(db, body)
            plan_id, now = str(uuid.uuid4()), timestamp()
            db.execute("INSERT INTO product_plans VALUES (%s,%s,%s,%s,%s,1,1,%s,%s)",
                       (self.store.workspace, plan_id, body["subject_id"], body["kind"], body["title"], now, now))
            self._insert_revision(db, plan_id, 1, body)
            return self._detail(db, plan_id)
        return self.store.command(key, "product_plan.create", body, operation)

    # 更新必须带计划头版本；原专业和关联对象不可换绑，要另建计划。
    def update(self, plan_id, payload, key):
        if type(payload) is not dict:
            raise StoreError("PLAN_FIELDS", "计划数据需要对象。")
        expected = _positive(payload.get("expected_version"), "expected_version")
        body = self._payload({field: value for field, value in payload.items() if field != "expected_version"})
        # 锁定计划头后核 CAS，追加正文并推进版本；不更新或删除先前正文和审阅。
        def operation(db):
            head = self._head(db, plan_id, lock=True)
            if head["row_version"] != expected:
                raise StoreError("PLAN_VERSION_CONFLICT", "计划已更新，请刷新后再编辑。", 409)
            if head["kind"] != body["kind"] or head["subject_id"] != body["subject_id"]:
                raise StoreError("PLAN_BINDING_IMMUTABLE", "已有计划的专业和关联对象不可更换，请另建计划。", 409)
            number = head["current_revision"] + 1
            self._insert_revision(db, plan_id, number, body)
            db.execute("UPDATE product_plans SET title=%s,current_revision=%s,row_version=row_version+1,updated_at=%s WHERE workspace=%s AND id=%s AND row_version=%s",
                       (body["title"], number, timestamp(), self.store.workspace, plan_id, expected))
            return self._detail(db, plan_id)
        return self.store.command(key, "product_plan.update:" + plan_id, payload, operation)

    # 只读连接包装；不给详情查询附带执行或审阅副作用。
    def detail(self, plan_id, revision=None):
        with self.store.connect() as db:
            return self._detail(db, plan_id, revision)

    # 在工作区内列举当前详情，过滤关联对象／专业；显示的缺口仍依据各自保存快照。
    def list(self, subject_id=None, kind=None):
        if kind not in (None, "quality", "security"):
            raise StoreError("PLAN_KIND_INVALID", "请选择质量或安全计划。")
        with self.store.connect() as db:
            if subject_id:
                self.store._subject(db, subject_id)
            heads = db.execute("SELECT id FROM product_plans WHERE workspace=%s ORDER BY updated_at DESC,id", (self.store.workspace,)).fetchall()
            values = []
            for head in heads:
                detail = self._detail(db, head["id"])
                plan, revision = detail["plan"], detail["revision"]
                if (subject_id is None or plan["subject_id"] == subject_id) and (kind is None or plan["kind"] == kind):
                    values.append({**plan, "subject_name": revision["subject_snapshot"]["name"],
                                   "check_count": len(revision["body"]["checks"]), "gaps": detail["gaps"],
                                   "execution_enabled": False, "subject_changed": detail["subject_changed"]})
            return values

    # 历史索引只返回版本号、摘要和保存时间，正文需按具名版本另取。
    def revisions(self, plan_id):
        with self.store.connect() as db:
            self._head(db, plan_id)
            return db.execute("SELECT revision AS number,body_sha256,created_at FROM product_plan_revisions WHERE workspace=%s AND plan_id=%s ORDER BY revision DESC",
                              (self.store.workspace, plan_id)).fetchall()

    # 审阅需同时绑定头版本、正文版本和摘要；只是记录读过当前内容，不授予执行权限。
    def review(self, plan_id, payload, key):
        if type(payload) is not dict or set(payload) != {"expected_version", "revision", "body_sha256", "comment"}:
            raise StoreError("PLAN_REVIEW_FIELDS", "内容审阅需要当前版本、摘要和意见。")
        expected = _positive(payload["expected_version"], "expected_version")
        number = _positive(payload["revision"], "内容版本")
        digest = _text(payload["body_sha256"], "内容摘要", 64, required=True)
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise StoreError("PLAN_DIGEST_INVALID", "内容摘要格式无效。")
        comment = _text(payload["comment"], "审阅意见", 3000)
        # 持头锁再次核当前正文和摘要，再追加审阅、推进头部 CAS；过时页面不能审阅新版。
        def operation(db):
            head = self._head(db, plan_id, lock=True)
            if head["row_version"] != expected or head["current_revision"] != number:
                raise StoreError("PLAN_REVIEW_STALE", "计划内容已改变，不能审阅过时版本。", 409)
            content = self._detail(db, plan_id)["revision"]
            if content["body_sha256"] != digest:
                raise StoreError("PLAN_REVIEW_STALE", "审阅摘要与当前内容不一致。", 409)
            now = timestamp()
            db.execute("INSERT INTO product_plan_reviews VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                       (self.store.workspace, str(uuid.uuid4()), plan_id, number, digest, comment, self.store.actor, now))
            db.execute("UPDATE product_plans SET row_version=row_version+1,updated_at=%s WHERE workspace=%s AND id=%s AND row_version=%s",
                       (now, self.store.workspace, plan_id, expected))
            return self._detail(db, plan_id)
        return self.store.command(key, "product_plan.review:" + plan_id, payload, operation)
