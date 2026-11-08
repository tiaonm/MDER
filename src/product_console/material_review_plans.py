# 正文取材、确定性规划和用户取舍分开追加；确认不能改写原文、分析或缺口。
"""Material intake, deterministic candidate planning, and separate user choices.

Records are appended through existing command transactions. Confirmation fixes
planning choices only; it cannot change the supplied text or the analysis.
"""
from __future__ import annotations

from copy import deepcopy
from hashlib import sha256
import re
import uuid

from .material_analysis import analyze, validate_materials
from .material_reviews import SUBJECT_FIELDS
from .store import StoreError, canonical, timestamp

PLAN_TYPE = "material_review_plan.v2"
CONFIRMATION_TYPE = "material_review_confirmation.v2"
PLAN_ID = re.compile(r"mp-[0-9a-f]{32}\Z")
CONFIRMATION_ID = re.compile(r"mc-[0-9a-f]{32}\Z")
NOTICE = "本次确认只记录候选的取舍；材料、平台分析及缺口保持原样，不代表事实已核实、检查通过或执行获准。"
PLAN_FIELDS = {"record_type", "id", "created_at", "subject", "materials", "analysis", "integrity_sha256"}
CONFIRMATION_FIELDS = {"record_type", "id", "created_at", "plan_id", "plan_sha256", "subject_id", "decisions", "notice", "integrity_sha256"}
MAX_RECORDS = 20


# 统一产品错误出口，调用处保留具体缺口与冲突状态。
def fail(code, message, status=422):
    raise StoreError(code, message, status)


# 摘要绑定规范JSON，包括原材料和确定性分析的完整内容。
def _digest(value):
    return sha256(canonical(value).encode("utf-8")).hexdigest()


# 深拷贝再附完整性摘要，避免调用方继续修改原字典影响已构造回执。
def _sealed(value):
    value = deepcopy(value)
    value["integrity_sha256"] = _digest(value)
    return value


# 摘要计算排除摘要字段自身；这里只检字节派生的一致性，不验证陈述真实性。
def _hash_valid(value):
    return value.get("integrity_sha256") == _digest({k: v for k, v in value.items() if k != "integrity_sha256"})


# 仅接有限ASCII资产标识，不把路径或任意文本当查询身份。
def _subject_id(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 128 or not value.isascii() or not re.fullmatch(r"[a-zA-Z0-9_-]+", value):
        fail("MATERIAL_PLAN_SUBJECT", "请选择有效的独立资产。")
    return value


# 创建入口只接资产、登记版本和材料正文；平台分析必须由规则生成，不能由客户端灌入结论。
def _create_input(payload):
    if type(payload) is not dict or set(payload) != {"subject_id", "subject_version", "materials"}:
        fail("MATERIAL_PLAN_FIELDS", "请提交资产、登记版本和材料正文，不接受自行填写的分析结论。")
    _subject_id(payload["subject_id"])
    if type(payload["subject_version"]) is not int or payload["subject_version"] < 1:
        fail("MATERIAL_PLAN_VERSION", "请提供有效的资产登记版本。")
    materials = validate_materials(payload["materials"])
    if not materials:
        fail("MATERIAL_PLAN_EMPTY", "请至少提交一份材料正文，平台才能形成有来源的候选。")
    return {**payload, "materials": materials}


# 读回时重新 analyze 并与已存结果全量相等比较，标签或已存结论不能补足原文。
# 规则源码已变的错误单独透传；不能把旧规则记录假装成当前规则可复算。
def _validate_plan(value):
    try:
        if type(value) is not dict or set(value) != PLAN_FIELDS or value["record_type"] != PLAN_TYPE:
            raise ValueError()
        if not isinstance(value["id"], str) or not PLAN_ID.fullmatch(value["id"]):
            raise ValueError()
        if not isinstance(value["created_at"], str) or not value["created_at"]:
            raise ValueError()
        subject = value["subject"]
        if type(subject) is not dict or set(subject) != set(SUBJECT_FIELDS) or subject["kind"] != "asset_group":
            raise ValueError()
        if any(not isinstance(subject[k], str) for k in SUBJECT_FIELDS if k != "row_version"):
            raise ValueError()
        body = _create_input({"subject_id": subject["id"], "subject_version": subject["row_version"], "materials": value["materials"]})
        if body["materials"] != value["materials"] or not _hash_valid(value):
            raise ValueError()
        if value["analysis"] != analyze(value["materials"]):
            raise ValueError()
    except StoreError as exc:
        if exc.code == "MATERIAL_ANALYSIS_RULE":
            raise
        fail("MATERIAL_PLAN_INTEGRITY", "材料、分析或来源绑定不一致，不能读取为有效计划。", 409)
    except (KeyError, TypeError, ValueError, UnicodeError):
        fail("MATERIAL_PLAN_INTEGRITY", "材料、分析或来源绑定不一致，不能读取为有效计划。", 409)
    return deepcopy(value)


# 每个候选恰好一项取舍，禁止未知／重复ID；绑定计划摘要且不把 include 解释为执行许可。
def _decisions(payload, plan):
    if type(payload) is not dict or set(payload) != {"expected_plan_sha256", "decisions"}:
        fail("MATERIAL_CONFIRM_FIELDS", "确认需要原计划摘要与候选取舍。")
    if payload["expected_plan_sha256"] != plan["integrity_sha256"]:
        fail("MATERIAL_CONFIRM_VERSION", "计划摘要不一致，请重新读取后确认。", 409)
    values = payload["decisions"]
    candidates = {item["id"] for item in plan["analysis"]["candidates"]}
    if type(values) is not list or len(values) != len(candidates):
        fail("MATERIAL_CONFIRM_SELECTION", "请为每个候选保留一项明确取舍。")
    result, seen = [], set()
    for item in values:
        if type(item) is not dict or set(item) != {"candidate_id", "choice", "note"}:
            fail("MATERIAL_CONFIRM_FIELDS", "候选取舍字段不完整或包含未知字段。")
        item_id, choice, note = item["candidate_id"], item["choice"], item["note"]
        if not isinstance(item_id, str) or item_id not in candidates or item_id in seen:
            fail("MATERIAL_CONFIRM_SELECTION", "候选标识未知或重复。")
        if not isinstance(choice, str) or choice not in {"include", "exclude", "defer"}:
            fail("MATERIAL_CONFIRM_SELECTION", "请选择纳入、不纳入或暂缓。")
        if not isinstance(note, str) or len(note) > 2000 or "\x00" in note:
            fail("MATERIAL_CONFIRM_FIELDS", "确认备注最多2000字。")
        try:
            note.encode("utf-8", "strict")
        except UnicodeError:
            fail("MATERIAL_CONFIRM_FIELDS", "确认备注需要有效文本。")
        seen.add(item_id)
        result.append({"candidate_id": item_id, "choice": choice, "note": note})
    return result


# 确认必须闭合到同计划、同资产及同摘要，并使用固定范围声明，不接受自填授权话术。
def _validate_confirmation(value, plan):
    try:
        if type(value) is not dict or set(value) != CONFIRMATION_FIELDS or value["record_type"] != CONFIRMATION_TYPE:
            raise ValueError()
        if not isinstance(value["id"], str) or not CONFIRMATION_ID.fullmatch(value["id"]):
            raise ValueError()
        if not isinstance(value["created_at"], str) or not value["created_at"]:
            raise ValueError()
        if value["plan_id"] != plan["id"] or value["subject_id"] != plan["subject"]["id"] or value["notice"] != NOTICE:
            raise ValueError()
        _decisions({"expected_plan_sha256": value["plan_sha256"], "decisions": value["decisions"]}, plan)
        if not _hash_valid(value):
            raise ValueError()
    except (KeyError, TypeError, ValueError, UnicodeError, StoreError):
        fail("MATERIAL_CONFIRM_INTEGRITY", "确认记录与原计划不一致，不能读取为有效确认。", 409)
    return deepcopy(value)


# 计划与取舍均复用追加型命令回执，各自留存上限，旧材料及确认不覆盖。
class MaterialReviewPlanRepository:
    # 复用工作区Store；本仓库不主动向网络或资产采集事实。
    def __init__(self, store, root):
        self.store, self.root = store, root

    # 查询表达式仅由固定字段枚举构造，所有实际标识走SQL参数；返回顺序按时间与ID稳定。
    def _rows(self, db, record_type, *, subject_id=None, plan_id=None, record_id=None):
        statement = "SELECT response FROM commands WHERE workspace=%s AND response->>'record_type'=%s"
        values = [self.store.workspace, record_type]
        for field, value in (("subject_id", subject_id), ("plan_id", plan_id), ("id", record_id)):
            if value is not None:
                expression = "response->'subject'->>'id'" if field == "subject_id" and record_type == PLAN_TYPE else "response->>'" + field + "'"
                statement += " AND " + expression + "=%s"
                values.append(value)
        statement += " ORDER BY response->>'created_at' DESC, response->>'id' DESC"
        return [row["response"] for row in db.execute(statement, tuple(values)).fetchall()]

    # 写路径可锁住资产行，把计数上限检查和并发登记修改串行到事务结束。
    def _subject(self, db, subject_id, version=None, lock=False):
        if lock:
            # Serialize additions for one asset, including the count limit and
            # concurrent registration edits, until the command commits.
            db.execute("SELECT row_version FROM subjects WHERE workspace=%s AND id=%s FOR UPDATE", (self.store.workspace, subject_id))
        subject = self.store._subject(db, subject_id)
        if subject["kind"] != "asset_group":
            fail("MATERIAL_PLAN_SUBJECT_KIND", "请选择独立资产组。")
        if version is not None and subject["row_version"] != version:
            fail("MATERIAL_PLAN_SUBJECT_VERSION", "资产登记已变化，请根据新版本重新解析材料。", 409)
        return subject

    # 耗时分析先在锁外完成，事务内稳定登记版本并核容量；最终回读仍会重算分析。
    def create(self, payload, key):
        body = _create_input(payload)
        # Compute once before taking the database lock; recompute on validation.
        analysis = analyze(body["materials"])
        # 同资产锁保护20份上限，达到上限拒绝追加而不删除历史记录腾位。
        def operation(db):
            subject = self._subject(db, body["subject_id"], body["subject_version"], lock=True)
            if len(self._rows(db, PLAN_TYPE, subject_id=body["subject_id"])) >= MAX_RECORDS:
                fail("MATERIAL_PLAN_LIMIT", "当前资产已有20份材料计划；扩展留存容量前保留原记录，暂不追加。", 409)
            return _sealed({"record_type": PLAN_TYPE, "id": "mp-" + uuid.uuid4().hex,
                "created_at": timestamp(), "subject": {k: subject[k] for k in SUBJECT_FIELDS},
                "materials": body["materials"], "analysis": analysis})
        return _validate_plan(self.store.command(key, "material_review_plan.create", payload, operation))

    # 必须先指定独立资产；超量历史不是截断展示，而是显式完整性缺口。
    def list(self, subject_id=None):
        if subject_id is None:
            fail("MATERIAL_PLAN_SUBJECT", "请先选择独立资产再读取材料计划。")
        _subject_id(subject_id)
        with self.store.connect() as db:
            self._subject(db, subject_id)
            rows = self._rows(db, PLAN_TYPE, subject_id=subject_id)
        if len(rows) > MAX_RECORDS:
            fail("MATERIAL_PLAN_INTEGRITY", "计划记录数量超出约定，需要核查。", 409)
        return [_validate_plan(row) for row in rows]

    # 按规范ID唯一读取并重验全文及分析，不依据回执存在就信任其内容。
    def _detail(self, db, plan_id):
        if not isinstance(plan_id, str) or not PLAN_ID.fullmatch(plan_id):
            fail("MATERIAL_PLAN_NOT_FOUND", "没有这份材料计划。", 404)
        rows = self._rows(db, PLAN_TYPE, record_id=plan_id)
        if not rows:
            fail("MATERIAL_PLAN_NOT_FOUND", "没有这份材料计划。", 404)
        if len(rows) != 1:
            fail("MATERIAL_PLAN_INTEGRITY", "材料计划标识重复，不能读取。", 409)
        return _validate_plan(rows[0])

    # 公开只读包装，不隐式创建分析或确认。
    def detail(self, plan_id):
        with self.store.connect() as db:
            return self._detail(db, plan_id)

    # 先读并校验取舍，事务中再锁资产和重读计划，防止两步之间换版本。
    def confirm(self, plan_id, payload, key):
        plan = self.detail(plan_id)
        decisions = _decisions(payload, plan)
        # 只有资产版本和计划内容仍相同才追加确认；每计划20次上限不影响原记录保留。
        def operation(db):
            self._subject(db, plan["subject"]["id"], plan["subject"]["row_version"], lock=True)
            current = self._detail(db, plan_id)
            if current != plan:
                fail("MATERIAL_CONFIRM_VERSION", "原计划变化，不能继续确认。", 409)
            if len(self._rows(db, CONFIRMATION_TYPE, plan_id=plan_id)) >= MAX_RECORDS:
                fail("MATERIAL_CONFIRM_LIMIT", "本计划已有20次取舍记录；暂不追加，原记录保留。", 409)
            return _sealed({"record_type": CONFIRMATION_TYPE, "id": "mc-" + uuid.uuid4().hex,
                "created_at": timestamp(), "plan_id": plan_id, "plan_sha256": plan["integrity_sha256"],
                "subject_id": plan["subject"]["id"], "decisions": decisions, "notice": NOTICE})
        response = self.store.command(key, "material_review_plan.confirm", {"plan_id": plan_id, **payload}, operation)
        return _validate_confirmation(response, plan)

    # 确认列表逐项与原计划重新绑定验证，不只核它自己的摘要。
    def confirmations(self, plan_id):
        with self.store.connect() as db:
            plan = self._detail(db, plan_id)
            rows = self._rows(db, CONFIRMATION_TYPE, plan_id=plan_id)
        if len(rows) > MAX_RECORDS:
            fail("MATERIAL_CONFIRM_INTEGRITY", "确认记录数量超出约定，需要核查。", 409)
        return [_validate_confirmation(row, plan) for row in rows]


# GET只读；POST接材料或取舍并受停止锁约束，正文较大的创建请求使用单独字节上限。
def material_review_plan_routes(handler, path, query, key):
    base = "/api/material-review-plans"
    if path != base and not path.startswith(base + "/"):
        return False
    repo = MaterialReviewPlanRepository(handler.server.store, handler.server.root)
    suffix = path[len(base):].strip("/").split("/") if path != base else []
    if handler.command == "GET":
        if not suffix:
            if set(query) != {"subject_id"} or len(query["subject_id"]) != 1:
                fail("MATERIAL_PLAN_QUERY", "请指定一个独立资产。")
            handler.send_json(200, {"items": repo.list(query["subject_id"][0])})
            return True
        if query:
            fail("MATERIAL_PLAN_QUERY", "读取计划或确认记录不接受附加参数。")
        if len(suffix) == 1:
            handler.send_json(200, repo.detail(suffix[0]))
            return True
        if len(suffix) == 2 and suffix[1] == "confirmations":
            handler.send_json(200, {"items": repo.confirmations(suffix[0])})
            return True
    if handler.command == "POST" and (not suffix or len(suffix) == 2 and suffix[1] == "confirm"):
        if query:
            fail("MATERIAL_PLAN_QUERY", "保存时不接受附加参数。")
        payload = handler.read_body(maximum=2 * 1024 * 1024 if not suffix else 32768)
        with handler.server.execution_admission_lock:
            if handler.server.stopping:
                fail("STOPPING", "控制台正在停止，暂不保存材料计划。", 503)
            value = repo.create(payload, key) if not suffix else repo.confirm(suffix[0], payload, key)
        handler.send_json(201, value)
        return True
    fail("MATERIAL_PLAN_ROUTE", "材料规划接口不存在。", 404)
