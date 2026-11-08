# 计划历史引用的独立版本轴：绑定某个正文版本，不自动继承到后续正文。
# 历史引用只提供来源和机械比较；既不形成当前结果，也不把字节一致升级为结论已复核。
"""Versioned historical references, independent of plan content and reviews.

These append-only product records never create a Run, Evaluation, approval or
current-plan result. Original history and plan rows are read without rewriting.
"""
from __future__ import annotations

from copy import deepcopy
from hashlib import sha256
from pathlib import Path
import re

import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb

from . import history
from .history_presentation import presentation_for
from .store import SCHEMA, StoreError, canonical, timestamp


METHODS = {
    "d4-pytest": "d4:pytest", "d4-openapi": "d4:openapi", "d4-flow": "d4:flow",
    "d6-dependencies": "pypi-advisory-range", "d7-method": "d7-sqli-boolean-sqlite-v1",
    "d8-method": "d8-server-session-logout-v1",
}
LIMITS = ["历史参考不构成当前计划的执行结果、通过判定或执行授权。", "引用集与计划内容审阅独立；新内容版本不自动继承引用。"]


# 显式追加引用集表；外键同时绑定正文版本和摘要，运行角色只能读／追加。
def initialize_plan_references(admin, app_role="d9_console"):
    with psycopg.connect(**admin) as db:
        db.execute(sql.SQL("SET LOCAL search_path TO {}").format(sql.Identifier(SCHEMA)))
        db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", ("d11_product.references.v1",))
        db.execute("SET LOCAL lock_timeout TO '5s'")
        before = db.execute("SELECT to_regclass(%s)", (SCHEMA + ".product_plan_reference_sets",)).fetchone()[0]
        db.execute("""CREATE TABLE IF NOT EXISTS product_plan_reference_sets (
            workspace text NOT NULL, plan_id text NOT NULL, plan_revision integer NOT NULL,
            plan_body_sha256 text NOT NULL CHECK(plan_body_sha256 ~ '^[0-9a-f]{64}$'),
            reference_version integer NOT NULL CHECK(reference_version > 0),
            refs jsonb NOT NULL CHECK(jsonb_typeof(refs)='array'),
            reference_sha256 text NOT NULL CHECK(reference_sha256 ~ '^[0-9a-f]{64}$'),
            actor text NOT NULL, created_at text NOT NULL,
            PRIMARY KEY(workspace,plan_id,plan_revision,reference_version),
            FOREIGN KEY(workspace,plan_id,plan_revision,plan_body_sha256)
                REFERENCES product_plan_revisions(workspace,plan_id,revision,body_sha256)
        )""")
        db.execute(sql.SQL("GRANT SELECT,INSERT ON {}.product_plan_reference_sets TO {}").format(sql.Identifier(SCHEMA), sql.Identifier(app_role)))
        db.execute(sql.SQL("REVOKE UPDATE,DELETE ON {}.product_plan_reference_sets FROM {}").format(sql.Identifier(SCHEMA), sql.Identifier(app_role)))
        if before is None:
            db.execute("INSERT INTO audit(workspace,actor,action,subject,recorded_at) VALUES ('schema',current_user,'migration.0004_product_plan_references','append-only historical references',%s)", (timestamp(),))
    return {"migration": "0004_product_plan_references", "changed": before is None, "core_execution_objects_written": False}


# 拒绝未知类型、NUL及过长文本，统一去空白后核必填字段。
def _text(value, field, maximum=128, *, required=True):
    if not isinstance(value, str) or len(value) > maximum or "\x00" in value:
        raise StoreError("REFERENCE_FIELDS", field + "的类型或长度不符合要求。")
    value = value.strip()
    if required and not value:
        raise StoreError("REFERENCE_FIELDS", "请填写" + field + "。")
    return value


# 版本必须是精确整数；仅在调用方明确允许时接受0，表示尚无引用集。
def _version(value, *, zero=False):
    if type(value) is not int or value < (0 if zero else 1):
        raise StoreError("REFERENCE_VERSION_REQUIRED", "引用版本需要有效整数。")
    return value


# 所有引用摘要统一使用 Store 的规范 JSON，避免键顺序和空格影响身份。
def _hash(value):
    return sha256(canonical(value).encode("utf-8")).hexdigest()


# 输出已登记值的 same／different／missing 等状态；空值保留缺事实，不补成相同。
def _comparison(planned, historical, *, state=None, reason=""):
    if state is None:
        state = "missing" if not planned or not historical else "same" if planned == historical else "different"
    if not reason:
        reason = {"missing": "至少一侧未登记可核对值，不能据此认定适用。", "same": "登记文本值一致；不证明当前目标状态或当前计划通过。",
                  "different": "登记文本值不同，未推断业务等价或适用性。"}.get(state, "无法机械比较。")
    return {"state": state, "planned": planned or None, "historical": historical or None, "reason": reason}


# 只使用具名方法映射及登记文本核对方法、目标、版本与环境；标题相似不推定适用。
# 不熟悉的版本表述保留 not_comparable，不用包含关系或服务名猜测等价。
def comparisons(check, subject, snapshot):
    """Compare only recorded values; equal strings never become a verdict."""
    mapped = METHODS.get(check["capability_id"])
    method = _comparison(mapped or check["capability_id"], snapshot.get("method"),
                         state=None if mapped else "not_comparable",
                         reason="" if mapped else "该能力尚无具名历史方法映射，不能按标题推定适用。")
    planned_target = check.get("target") or subject.get("target")
    target = _comparison(planned_target, snapshot.get("target"))
    target["registration_target"] = subject.get("target") or None
    if check.get("target") and subject.get("target") and check["target"] != subject["target"]:
        target["reason"] += " 检查项目标与关联对象登记目标也不同，需人工说明对应关系。"
        if target["state"] == "same":
            target["state"] = "different"
    fields = snapshot.get("presentation", {}).get("fields", {})
    values = {}
    for name, subject_key in (("target_version", "revision"), ("profile", "profile")):
        field = fields.get(name, {})
        planned, historical = subject.get(subject_key), field.get("value")
        if field.get("state") == "not_applicable":
            values[name] = _comparison(planned, historical, state="not_applicable", reason=field.get("reason", "该历史方法不适用此字段。"))
        elif field.get("state") != "known" or not historical:
            values[name] = _comparison(planned, historical, state="missing", reason=field.get("reason", "历史材料未登记可核对值。"))
        elif not planned:
            values[name] = _comparison(planned, historical)
        elif planned == historical:
            values[name] = _comparison(planned, historical)
        elif name == "target_version":
            # Free-form registration text is not a version parser.  Only two
            # digests, source references or plain release versions are comparable.
            digest = r"(?:sha256:)?[0-9a-f]{40,64}"
            release = r"v?\d+(?:\.\d+){1,3}(?:[-+a-zA-Z0-9.]*)"
            comparable = ((re.fullmatch(digest, planned) and re.fullmatch(digest, historical)) or
                          (planned.startswith("source:") and historical.startswith("source:")) or
                          (re.fullmatch(release, planned) and re.fullmatch(release, historical)))
            values[name] = _comparison(planned, historical, state="different" if comparable else "not_comparable",
                                       reason="版本登记值不同。" if comparable else "登记值与历史摘要／版本表述不同，未用包含关系猜测等价；需人工核对。")
        else:
            values[name] = _comparison(planned, historical)
    return {"method": method, "target": target, **values}


# 在产品数据库中追加历史引用快照；读取时重新核对本机冻结来源，不缓存永久有效徽章。
class PlanReferenceRepository:
    # Store 提供工作区边界，root 用于定位已登记的历史包。
    def __init__(self, store, root):
        self.store, self.root = store, Path(root)

    # 正文按工作区和明确版本取得；省略版本才取当前，不把不存在版本静默降级。
    def _plan(self, db, plan_id, revision):
        head = db.execute("SELECT * FROM product_plans WHERE workspace=%s AND id=%s", (self.store.workspace, plan_id)).fetchone()
        if head is None:
            raise StoreError("PLAN_NOT_FOUND", "当前工作区中没有这个计划。", 404)
        number = head["current_revision"] if revision is None else _version(revision)
        content = db.execute("SELECT * FROM product_plan_revisions WHERE workspace=%s AND plan_id=%s AND revision=%s", (self.store.workspace, plan_id, number)).fetchone()
        if content is None:
            raise StoreError("PLAN_REVISION_NOT_FOUND", "计划没有这个内容版本。", 404)
        return head, content

    # 历史记录必须与同工作区来源登记关联，防止同名记录跨工作区串用。
    def _history(self, db, record_id):
        row = db.execute("SELECT h.body,s.body AS source_body FROM history h JOIN sources s ON h.workspace=s.workspace AND h.source_id=s.id WHERE h.workspace=%s AND h.id=%s", (self.store.workspace, record_id)).fetchone()
        if row is None:
            raise StoreError("HISTORY_NOT_FOUND", "当前工作区中没有这条历史记录。", 404)
        return row["body"], row["source_body"]

    # 选取参与引用集摘要的封闭持久字段；查询附带的展示列不参与身份。
    @staticmethod
    def _fixed(row):
        return {key: deepcopy(row[key]) for key in ("workspace", "plan_id", "plan_revision", "plan_body_sha256", "reference_version", "refs", "actor", "created_at")}

    # 0明确表示无引用；指定非零版本缺失则拒绝，每次读到记录都先核元数据摘要。
    def _row(self, db, plan_id, revision, version=None):
        if version == 0:
            return None
        clause, params = ("", ()) if version is None else (" AND reference_version=%s", (_version(version),))
        row = db.execute("SELECT * FROM product_plan_reference_sets WHERE workspace=%s AND plan_id=%s AND plan_revision=%s" + clause + " ORDER BY reference_version DESC LIMIT 1", (self.store.workspace, plan_id, revision, *params)).fetchone()
        if row is None and version is not None:
            raise StoreError("REFERENCE_SET_NOT_FOUND", "没有这个引用集版本。", 404)
        if row is not None and _hash(self._fixed(row)) != row["reference_sha256"]:
            raise StoreError("REFERENCE_SET_DIGEST_MISMATCH", "引用集元数据摘要不一致，不能将其作为有效引用。", 409)
        return row

    # 核专业及文件归属，复制记录、来源摘要、展示解释与所选文件元数据；不改历史原件。
    def _snapshot(self, db, ref, kind, cache):
        record, source = self._history(db, ref["record_id"])
        if record.get("domain") != kind:
            raise StoreError("REFERENCE_DOMAIN_MISMATCH", "质量计划只能引用质量历史，安全计划只能引用安全历史。")
        indexed = {entry["id"]: entry for entry in record.get("files", [])}
        if any(file_id not in indexed for file_id in ref["file_ids"]):
            raise StoreError("REFERENCE_FILE_NOT_FOUND", "所选证据文件不属于这条历史记录。", 404)
        view = presentation_for(self.root, record, cache)
        snap = {key: deepcopy(record.get(key)) for key in ("id", "domain", "title", "method", "target", "version", "executed_at", "native_run_id", "report_file_id", "verdict")}
        snap.update({"display_title": view["title"], "record_sha256": _hash(record), "source_id": record["source_id"],
                     "source_sha256": source["sha256"], "evidence_grade": view["evidence_grade"], "presentation": deepcopy(view)})
        return {**ref, "record_snapshot": snap, "file_snapshots": [deepcopy(indexed[file_id]) for file_id in ref["file_ids"]]}

    # 将当前登记、冻结 ZIP 和所选文件大小／摘要逐层与保存快照对照。
    # 缺失、摘要不符和不支持分别呈现；verified 仅表示这些字节一致，不是业务结论通过。
    def _integrity(self, db, ref, cache):
        snap = ref["record_snapshot"]
        try:
            record, source = self._history(db, ref["record_id"])
            if _hash(record) != snap["record_sha256"] or source["sha256"] != snap["source_sha256"]:
                return {"status": "digest_mismatch", "reason": "当前历史登记内容或来源摘要与保存引用时不同。"}
            source_id = snap["source_id"]
            if source_id not in cache:
                try:
                    definition, _, payload = history._verified(self.root, source_id)
                    cache[source_id] = (definition, payload, None)
                except history.HistoryError as exc:
                    cache[source_id] = ({}, {}, exc)
            definition, payload, error = cache[source_id]
            if error:
                status = "missing" if "missing" in error.code else "digest_mismatch" if "digest" in error.code else "unsupported"
                return {"status": status, "reason": error.message}
            if definition["sha256"] != snap["source_sha256"]:
                return {"status": "digest_mismatch", "reason": "当前冻结来源与引用时的包摘要不同。"}
            for entry in ref["file_snapshots"]:
                raw = payload.get(entry["path"])
                if raw is None:
                    return {"status": "missing", "reason": "所引用的原始文件当前缺失。"}
                if len(raw) != entry["size"] or sha256(raw).hexdigest() != entry["sha256"]:
                    return {"status": "digest_mismatch", "reason": "所引用的原始文件与保存时的摘要不一致。"}
            return {"status": "verified", "reason": "当前冻结ZIP与所选文件字节一致；不等于结论复核或计划通过。"}
        except StoreError as exc:
            return {"status": "missing", "reason": exc.message}

    # 每次投影重新评估材料完整性和登记值差异，按检查项列缺口；不回写引用快照。
    def _get(self, db, plan_id, revision, reference_version=None):
        head, content = self._plan(db, plan_id, revision)
        row = self._row(db, plan_id, content["revision"], reference_version)
        refs, checks, cache = [], [], {}
        check_map = {entry["id"]: entry for entry in content["body"]["checks"]}
        for fixed in row["refs"] if row else []:
            item = deepcopy(fixed)
            item["integrity"] = self._integrity(db, fixed, cache)
            item["comparisons"] = comparisons(check_map[item["check_id"]], content["subject_snapshot"], item["record_snapshot"])
            refs.append(item)
        for check in content["body"]["checks"]:
            selected = [ref for ref in refs if ref["check_id"] == check["id"]]
            gaps = [] if selected else ["该检查项尚未登记历史参考。"]
            for ref in selected:
                if not ref["file_ids"]:
                    gaps.append("仅引用历史记录，未指定证据文件；不能视作已满足计划证据要求。")
                if ref["integrity"]["status"] != "verified":
                    gaps.append("当前材料缺口：" + ref["integrity"]["reason"])
                gaps.extend(value["reason"] for value in ref["comparisons"].values() if value["state"] in {"different", "missing", "not_comparable"})
            checks.append({"check_id": check["id"], "reference_count": len(selected), "gaps": list(dict.fromkeys(gaps))})
        return {"plan": {"id": plan_id, "title": content["body"]["title"], "kind": head["kind"], "revision": content["revision"],
                         "body_sha256": content["body_sha256"], "current_revision": head["current_revision"]},
                "reference_version": row["reference_version"] if row else 0,
                "reference_sha256": row["reference_sha256"] if row else None,
                "actor": row["actor"] if row else None, "created_at": row["created_at"] if row else None,
                "refs": refs, "checks": checks, "warnings": list(LIMITS), "reference_only": True, "execution_enabled": False}

    # 公开只读入口允许显式版本0，并把其他版本类型错误提前拒绝。
    def get(self, plan_id, revision=None, reference_version=None):
        if reference_version is not None:
            _version(reference_version, zero=True)
        with self.store.connect() as db:
            return self._get(db, plan_id, revision, reference_version)

    # 封闭输入和数量上限校验后追加整套引用；同检查项／记录对及所选文件都不得重复。
    def put(self, plan_id, revision, payload, key):
        revision = _version(revision)
        if type(payload) is not dict or set(payload) != {"plan_body_sha256", "expected_reference_version", "refs"}:
            raise StoreError("REFERENCE_FIELDS", "引用集字段不完整或包含未知字段。")
        expected = _version(payload["expected_reference_version"], zero=True)
        digest = _text(payload["plan_body_sha256"], "计划摘要", 64)
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise StoreError("REFERENCE_PLAN_DIGEST", "计划内容摘要格式无效。")
        if type(payload["refs"]) is not list or len(payload["refs"]) > 40:
            raise StoreError("REFERENCE_COUNT", "每个引用集最多40条历史参考。")
        refs, seen = [], set()
        for item in payload["refs"]:
            if type(item) is not dict or set(item) != {"check_id", "record_id", "file_ids", "reason"}:
                raise StoreError("REFERENCE_FIELDS", "每条引用需要检查项、记录、文件列表和理由。")
            normalized = {field: _text(item[field], field, 2000 if field == "reason" else 128) for field in ("check_id", "record_id", "reason")}
            files = item["file_ids"]
            if type(files) is not list or len(files) > 10:
                raise StoreError("REFERENCE_FILE_COUNT", "每条引用最多选择10个证据文件。")
            normalized["file_ids"] = [_text(value, "文件标识") for value in files]
            pair = (normalized["check_id"], normalized["record_id"])
            if pair in seen or len(set(normalized["file_ids"])) != len(files):
                raise StoreError("REFERENCE_DUPLICATE", "同检查项的记录或证据文件不能重复。")
            seen.add(pair)
            refs.append(normalized)
        command_body = {"plan_body_sha256": digest, "expected_reference_version": expected, "refs": refs}

        # 按工作区、计划和正文版本取事务锁，以独立引用版本 CAS 防止两个页面互相覆盖。
        # 幂等回执只保存稳定身份；事务后 get 会重新读原件，不重放保存时的完整性判断。
        def operation(db):
            db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", (canonical(["plan.references", self.store.workspace, plan_id, revision]),))
            head, content = self._plan(db, plan_id, revision)
            if content["body_sha256"] != digest:
                raise StoreError("REFERENCE_PLAN_DIGEST", "引用所绑定的计划版本摘要不一致。", 409)
            prior = self._row(db, plan_id, revision)
            if (prior["reference_version"] if prior else 0) != expected:
                raise StoreError("REFERENCE_VERSION_CONFLICT", "引用集已更新，请刷新后再保存。", 409)
            checks = {item["id"] for item in content["body"]["checks"]}
            if any(ref["check_id"] not in checks for ref in refs):
                raise StoreError("REFERENCE_CHECK_NOT_FOUND", "引用的检查项不属于这个计划内容版本。")
            cache = {}
            fixed = {"workspace": self.store.workspace, "plan_id": plan_id, "plan_revision": revision,
                     "plan_body_sha256": digest, "reference_version": expected + 1,
                     "refs": [self._snapshot(db, ref, head["kind"], cache) for ref in refs],
                     "actor": self.store.actor, "created_at": timestamp()}
            db.execute("INSERT INTO product_plan_reference_sets(workspace,plan_id,plan_revision,plan_body_sha256,reference_version,refs,reference_sha256,actor,created_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                       (self.store.workspace, plan_id, revision, digest, expected + 1, Jsonb(fixed["refs"]), _hash(fixed), fixed["actor"], fixed["created_at"]))
            # Store only stable command identity. A replay rechecks the current
            # source bytes instead of replaying an import-time integrity badge.
            return {"id": plan_id, "plan_revision": revision, "reference_version": expected + 1}
        saved = self.store.command(key, "product_plan.references:" + plan_id + ":" + str(revision), command_body, operation)
        return self.get(saved["id"], saved["plan_revision"], saved["reference_version"])

    # 同一正文版本内列举所有引用版本，不把引用版本与计划 row_version 混用。
    def versions(self, plan_id, revision=None):
        with self.store.connect() as db:
            _, content = self._plan(db, plan_id, revision)
            return db.execute("SELECT reference_version,reference_sha256,actor,created_at,jsonb_array_length(refs) AS reference_count FROM product_plan_reference_sets WHERE workspace=%s AND plan_id=%s AND plan_revision=%s ORDER BY reference_version DESC", (self.store.workspace, plan_id, content["revision"])).fetchall()

    # 反查各正文版本的最新引用集并重核元数据；已被新引用集移除的引用不当当前引用。
    def reverse(self, record_id):
        with self.store.connect() as db:
            self._history(db, record_id)
            rows = db.execute("SELECT DISTINCT ON(r.plan_id,r.plan_revision) r.*,c.body->>'title' AS plan_title,p.kind,p.current_revision FROM product_plan_reference_sets r JOIN product_plans p ON r.workspace=p.workspace AND r.plan_id=p.id JOIN product_plan_revisions c ON r.workspace=c.workspace AND r.plan_id=c.plan_id AND r.plan_revision=c.revision AND r.plan_body_sha256=c.body_sha256 WHERE r.workspace=%s ORDER BY r.plan_id,r.plan_revision,r.reference_version DESC", (self.store.workspace,)).fetchall()
            found = []
            for row in rows:
                if _hash(self._fixed(row)) != row["reference_sha256"]:
                    raise StoreError("REFERENCE_SET_DIGEST_MISMATCH", "引用集元数据摘要不一致，不能将其作为有效引用。", 409)
                selected = [{key: deepcopy(ref[key]) for key in ("check_id", "file_ids", "reason")} for ref in row["refs"] if ref["record_id"] == record_id]
                if selected:
                    found.append({"plan_id": row["plan_id"], "plan_title": row["plan_title"], "kind": row["kind"], "plan_revision": row["plan_revision"],
                                  "plan_body_sha256": row["plan_body_sha256"], "current_plan_revision": row["current_revision"],
                                  "reference_version": row["reference_version"], "reference_sha256": row["reference_sha256"],
                                  "actor": row["actor"], "created_at": row["created_at"], "refs": selected, "reference_only": True})
            return found

    # 导出当前只读解释及可复算的摘要载荷；导出时间不是历史执行时间，也不创建新结果。
    def export(self, plan_id, revision=None, reference_version=None):
        result = self.get(plan_id, revision, reference_version)
        with self.store.connect() as db:
            row = self._row(db, plan_id, result["plan"]["revision"], result["reference_version"])
            fixed = self._fixed(row) if row else None
        return {"schema": "plan-historical-reference-manifest/v1", "exported_at": timestamp(), **result,
                "digest_payload": fixed, "digest_algorithm": "SHA256 of UTF-8 canonical JSON; sorted keys, compact separators, ensure_ascii=false"}
