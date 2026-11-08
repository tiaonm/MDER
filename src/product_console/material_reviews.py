# 材料描述账本：保存的是提供者陈述，不是原件采集、目标执行或独立复核。
"""Append-only, locally recorded defensive material-review summaries.

This is a description and gap ledger, not an evidence acquisition or verdict
service. Existing command transactions provide atomic persistence and audit.
"""
from __future__ import annotations

from copy import deepcopy
from hashlib import sha256
import re
import uuid

from .store import StoreError, canonical, timestamp


RECORD_TYPE = "material_review.v1"
DISCLAIMER = "全部材料描述、适用范围、依据、待确认项和覆盖缺口均为提供者陈述，未经独立核实；本报告不代表目标检查、正式判定或独立复核。"
ALWAYS_GAP = "仅登记材料描述，未取得或核验材料原件。"
SUBJECT_FIELDS = ("id", "kind", "name", "revision", "target", "profile", "row_version")
INPUT_FIELDS = {"subject_id", "subject_version", "scope", "materials", "basis", "pending", "gaps"}
RECORD_FIELDS = {"record_type", "id", "created_at", "subject", "scope", "materials", "basis", "pending", "gaps", "system_gaps", "disclaimer", "integrity_sha256"}
ID = re.compile(r"mr-[0-9a-f]{32}\Z")


# 统一抛产品错误，由HTTP外层按明确状态码返回。
def fail(code, message, status=422):
    raise StoreError(code, message, status)


# 登记文本去首尾空白；允许暂缺内容，由系统缺口补充说明。
def _text(value, field, limit):
    if not isinstance(value, str) or len(value) > limit or "\x00" in value:
        fail("MATERIAL_REVIEW_FIELDS", f"{field}的类型或长度不符合要求。")
    return value.strip()


# 每类说明最多30条；不把空说明自动替换成肯定结论。
def _strings(value, field):
    if type(value) is not list or len(value) > 30:
        fail("MATERIAL_REVIEW_FIELDS", f"{field}最多填写30项。")
    return [_text(item, field, 1000) for item in value]


# 资产版本必须是正整数，材料字段封闭；仅登记名称／来源／描述，不在此取得所述原件。
def _input(payload):
    if type(payload) is not dict or set(payload) != INPUT_FIELDS:
        fail("MATERIAL_REVIEW_FIELDS", "审查字段不完整或包含未知字段。")
    subject_id = _text(payload["subject_id"], "资产标识", 128)
    version = payload["subject_version"]
    if not subject_id or type(version) is not int or version < 1:
        fail("MATERIAL_REVIEW_FIELDS", "请选择资产并提供有效登记版本。")
    materials = payload["materials"]
    if type(materials) is not list or len(materials) > 20:
        fail("MATERIAL_REVIEW_FIELDS", "材料最多填写20项。")
    items = []
    for item in materials:
        if type(item) is not dict or set(item) != {"title", "source", "description"}:
            fail("MATERIAL_REVIEW_FIELDS", "材料字段不完整或包含未知字段。")
        items.append({"title": _text(item["title"], "材料名称", 160),
                      "source": _text(item["source"], "材料来源", 1000),
                      "description": _text(item["description"], "材料描述", 4000)})
    return {"subject_id": subject_id, "subject_version": version,
            "scope": _text(payload["scope"], "适用范围", 4000), "materials": items,
            "basis": _strings(payload["basis"], "依据"),
            "pending": _strings(payload["pending"], "待确认项"),
            "gaps": _strings(payload["gaps"], "覆盖缺口")}


# 自动缺口不能由用户提交的 gaps 清空，始终保留未取得原件及未核适用关系的声明。
def _system_gaps(value):
    gaps = [ALWAYS_GAP]
    if not value["scope"]:
        gaps.append("尚未填写适用范围。")
    if not value["materials"]:
        gaps.append("尚未登记材料。")
    for index, material in enumerate(value["materials"], 1):
        if not material["title"]:
            gaps.append(f"第{index}项材料尚未填写名称。")
        if not material["source"]:
            gaps.append(f"第{index}项材料尚未填写来源。")
        if not material["description"]:
            gaps.append(f"第{index}项材料尚未填写描述。")
    if not any(value["basis"]):
        gaps.append("尚未登记审查依据。")
    gaps.append("尚未核实材料与当前资产、版本及适用范围的对应关系。")
    return gaps


# 对规范JSON做完整性摘要，不把无密钥哈希称为签名。
def _digest(value):
    return sha256(canonical(value).encode("utf-8")).hexdigest()


# 读回时重做输入归一化、固定声明、系统缺口和摘要核对；摘要自洽也不能证明提供者陈述真实。
def _validate_record(value):
    """Reject malformed or inconsistent records; hashes are not signatures."""
    try:
        if type(value) is not dict or set(value) != RECORD_FIELDS:
            raise ValueError()
        if value["record_type"] != RECORD_TYPE or not isinstance(value["id"], str) or not ID.fullmatch(value["id"]):
            raise ValueError()
        if not isinstance(value["created_at"], str) or not value["created_at"] or len(value["created_at"]) > 80:
            raise ValueError()
        subject = value["subject"]
        if type(subject) is not dict or set(subject) != set(SUBJECT_FIELDS) or subject["kind"] != "asset_group":
            raise ValueError()
        if any(not isinstance(subject[k], str) for k in SUBJECT_FIELDS if k != "row_version"):
            raise ValueError()
        if type(subject["row_version"]) is not int or subject["row_version"] < 1:
            raise ValueError()
        submitted = _input({"subject_id": subject["id"], "subject_version": subject["row_version"],
                            **{k: value[k] for k in ("scope", "materials", "basis", "pending", "gaps")}})
        if any(value[k] != submitted[k] for k in ("scope", "materials", "basis", "pending", "gaps")):
            raise ValueError()
        if value["system_gaps"] != _system_gaps(submitted) or value["disclaimer"] != DISCLAIMER:
            raise ValueError()
        base = {k: v for k, v in value.items() if k != "integrity_sha256"}
        if value["integrity_sha256"] != _digest(base):
            raise ValueError()
    except (KeyError, TypeError, ValueError, StoreError):
        fail("MATERIAL_REVIEW_INTEGRITY", "报告记录的内容或摘要不一致，不能作为有效记录读取。", 409)
    return deepcopy(value)


# 复用 commands 回执存放只追加材料记录，避免引入另一套可覆盖报告表。
class MaterialReviewRepository:
    # Store限定工作区；root保留接口上下文，本模块不会据此遍历或读取目标材料。
    def __init__(self, store, root):
        self.store, self.root = store, root

    # 在幂等命令事务内生成记录，回执及审计一起落库；重放结果也再次核完整性。
    def create(self, payload, key):
        body = _input(payload)

        # 共享锁稳定资产登记版本直到提交；登记已更新则拒绝沿用过时范围。
        def operation(db):
            # Hold the registration row stable until the command transaction commits.
            db.execute("SELECT row_version FROM subjects WHERE workspace=%s AND id=%s FOR SHARE", (self.store.workspace, body["subject_id"]))
            subject = self.store._subject(db, body["subject_id"])
            if subject["kind"] != "asset_group":
                fail("MATERIAL_REVIEW_SUBJECT_KIND", "请选择独立资产组。")
            if subject["row_version"] != body["subject_version"]:
                fail("MATERIAL_REVIEW_SUBJECT_VERSION", "资产登记已变化，请刷新后确认范围。", 409)
            snapshot = {k: subject[k] for k in SUBJECT_FIELDS}
            report = {"record_type": RECORD_TYPE, "id": "mr-" + uuid.uuid4().hex,
                      "created_at": timestamp(), "subject": snapshot,
                      **{k: body[k] for k in ("scope", "materials", "basis", "pending", "gaps")},
                      "system_gaps": _system_gaps(body), "disclaimer": DISCLAIMER}
            report["integrity_sha256"] = _digest(report)
            return _validate_record(report)

        # The transaction records the complete response and audit together.
        return _validate_record(self.store.command(key, "material_review.create", payload, operation))

    # 只读当前工作区该类型回执，逐项核记录；指定资产时还核其独立资产组身份。
    def list(self, subject_id=None):
        if subject_id is not None:
            subject_id = _text(subject_id, "资产标识", 128)
            if not subject_id:
                fail("MATERIAL_REVIEW_QUERY", "资产标识不能为空。")
        with self.store.connect() as db:
            if subject_id is not None:
                subject = self.store._subject(db, subject_id)
                if subject["kind"] != "asset_group":
                    fail("MATERIAL_REVIEW_SUBJECT_KIND", "请选择独立资产组。")
            rows = db.execute("SELECT response FROM commands WHERE workspace=%s AND response->>'record_type'=%s ORDER BY response->>'created_at' DESC, response->>'id' DESC", (self.store.workspace, RECORD_TYPE)).fetchall()
            items = [_validate_record(row["response"]) for row in rows]
        return [item for item in items if subject_id is None or item["subject"]["id"] == subject_id]

    # 格式错误／不存在与重复ID分别处理；不从重复结果任取一条以掩盖完整性问题。
    def detail(self, report_id):
        if not isinstance(report_id, str) or not ID.fullmatch(report_id):
            fail("MATERIAL_REVIEW_NOT_FOUND", "没有这份材料审查记录。", 404)
        with self.store.connect() as db:
            rows = db.execute("SELECT response FROM commands WHERE workspace=%s AND response->>'record_type'=%s AND response->>'id'=%s", (self.store.workspace, RECORD_TYPE, report_id)).fetchall()
        if not rows:
            fail("MATERIAL_REVIEW_NOT_FOUND", "没有这份材料审查记录。", 404)
        if len(rows) != 1:
            fail("MATERIAL_REVIEW_INTEGRITY", "报告标识存在重复，不能读取。", 409)
        return _validate_record(rows[0]["response"])


# 仅接材料记录列表、创建与详情；POST与停止锁串行，排空期间不接新保存。
def material_review_routes(handler, path, query, key):
    base = "/api/material-reviews"
    if path != base and not path.startswith(base + "/"):
        return False
    repo = MaterialReviewRepository(handler.server.store, handler.server.root)
    if path == base and handler.command == "GET":
        if set(query) - {"subject_id"} or "subject_id" in query and len(query["subject_id"]) != 1:
            fail("MATERIAL_REVIEW_QUERY", "仅支持指定一个资产标识。")
        handler.send_json(200, {"items": repo.list(query.get("subject_id", [None])[0])})
        return True
    if path == base and handler.command == "POST":
        if query:
            fail("MATERIAL_REVIEW_QUERY", "保存记录不接受查询参数。")
        payload = handler.read_body(maximum=262144)
        with handler.server.execution_admission_lock:
            if handler.server.stopping:
                fail("STOPPING", "控制台正在停止，暂不能保存材料记录。", 503)
            report = repo.create(payload, key)
        handler.send_json(201, report)
        return True
    if path.startswith(base + "/") and handler.command == "GET":
        if query:
            fail("MATERIAL_REVIEW_QUERY", "报告详情不接受查询参数。")
        handler.send_json(200, repo.detail(path[len(base) + 1:]))
        return True
    fail("MATERIAL_REVIEW_ROUTE", "材料审查接口不存在。", 404)
