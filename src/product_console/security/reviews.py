# 操作者意见独立留存并绑定原观察；来源类别、版本与证据当前性不混作漏洞确认。
"""Evidence-bound operator opinions; never change original classifications."""
from copy import deepcopy
import re
import uuid
from ..store import timestamp, StoreError
from . import contracts as c
from .assessment_repository import AssessmentRepository
from .explanations import explain

DECISIONS = {"needs_context", "retain_candidate", "false_positive", "not_applicable"}
ID = re.compile(r"^sr-[0-9a-f]{32}$")


# 有界验证说明文本与UTF-8编码，拒绝空白和不允许的控制字符。
def review_text(value, label):
    if (type(value) is not str or not value.strip() or len(value) > 4000
            or any(ord(char) < 32 and char not in "\n\r\t" for char in value)):
        c.fail("REVIEW_TEXT", label + "需要1至4000字符的有效说明。")
    try:
        value.encode("utf-8", "strict")
    except UnicodeError:
        c.fail("REVIEW_TEXT", label + "编码无效。")
    return value.strip()


class Reviews:
    def __init__(self, findings):
        self.findings = findings
        self.store = findings.manager.store
        self.repository = AssessmentRepository(self.store)

    # 读取历史仅核目标引用，不证明历史所依赖字节今天仍可用。
    def history(self, snapshot_id, issue_id):
        self.findings.projects.detail(snapshot_id, verify_sources=False)
        if type(issue_id) is not str or not re.fullmatch(r"fi-[0-9a-f]{64}", issue_id):
            c.fail("FINDING_ID", "候选标识无效。")
        return {"schema": "security-review-history/v1", "items": [row for row in self.repository.list("review")
                if row["snapshot_id"] == snapshot_id and row["issue_id"] == issue_id],
                "notice": "追加历史按原来源保留；取得历史不代表当前原件仍有效。"}

    # 按每次原观察挂接解释与意见历史，basis_current另算；没有可靠标签分母就不推算准确率。
    def detail(self, snapshot_id, issue_id):
        value = self.findings.detail(snapshot_id, issue_id)
        ready = self.repository.ready()
        records = [row for row in self.repository.list("review") if row["snapshot_id"] == snapshot_id and row["issue_id"] == issue_id] if ready else []
        for occurrence in value["occurrences"]:
            occurrence["explanation"] = explain(occurrence)
            history = sorted((row for row in records if row["occurrence_id"] == occurrence["id"]), key=lambda row: row["revision"], reverse=True)
            for row in history:
                row["basis_current"] = (row["result_sha256"] == occurrence["result_ref"]["sha256"]
                                        and row["source"] == occurrence["source"] and occurrence["source_evidence"]["available"])
            occurrence["reviews"] = history
        return {**value, "assessment_schema_ready": ready,
                "accuracy": {"precision": None, "recall": None, "accuracy": None, "false_negative_rate": None,
                             "reason": "此处只复核单条候选；校准来源的独立计分见固定对照报告，不从意见推算准确率。" if value["snapshot"].get("calibration") else
                                       "该实际项目没有完整可靠预期；复核意见不提供未发现问题或正常用例的完整分母。"},
                "notice": "复核意见分别标注来源，原候选不改写，不自动确认漏洞、当作独立人工验收或继承到其他运行。"}

    # 只允许限定意见和来源，不允许直接写确认漏洞；理由、原结果和前版引用均须明确。
    def append(self, snapshot_id, issue_id, payload, key):
        c.fields(payload, {"schema", "occurrence_id", "expected_result_sha256", "expected_previous_id", "decision", "reason", "evidence_note", "origin"})
        c.schema(payload["schema"], "security-review-request/v1")
        if (type(payload["decision"]) is not str or payload["decision"] not in DECISIONS
                or type(payload["origin"]) is not str or payload["origin"] not in {"operator", "automated_acceptance", "source_review"}):
            c.fail("REVIEW_DECISION", "复核意见或来源类型无效；不能直接写入漏洞确认。")
        if type(payload["occurrence_id"]) is not str or not re.fullmatch(r"fo-[0-9a-f]{64}", payload["occurrence_id"]):
            c.fail("REVIEW_OCCURRENCE", "原观察标识无效。")
        reason = review_text(payload["reason"], "复核理由")
        evidence_note = review_text(payload["evidence_note"], "依据说明")
        c.sha(payload["expected_result_sha256"])
        prior = payload["expected_previous_id"]
        if prior is not None and (type(prior) is not str or not ID.fullmatch(prior)):
            c.fail("REVIEW_REVISION", "前序复核标识无效。")

        # 锁内重读原件与最新意见，CAS式前版冲突拒绝覆盖；工程验收来源不能写成普通项目人工意见。
        def operation(db):
            self.repository.lock(db, "review:" + str(payload["occurrence_id"]))
            detail = self.findings.detail(snapshot_id, issue_id)
            occurrence = next((row for row in detail["occurrences"] if row["id"] == payload["occurrence_id"]), None)
            if (occurrence is None or occurrence["result_ref"]["sha256"] != payload["expected_result_sha256"]
                    or not occurrence["source_evidence"]["available"]):
                c.fail("REVIEW_EVIDENCE", "原观察或来源字节已失效，未保存基于旧缓存的复核。", 409)
            if payload["origin"] == "automated_acceptance" and not detail["snapshot"].get("calibration"):
                c.fail("REVIEW_ORIGIN", "工程验收记录只可写入独立校准来源，不能伪装实际项目人工意见。", 409)
            history = [row for row in self.repository.list("review", db) if row["snapshot_id"] == snapshot_id
                       and row["issue_id"] == issue_id and row["occurrence_id"] == occurrence["id"]]
            previous = max(history, key=lambda row: row["revision"]) if history else None
            if (previous["id"] if previous else None) != prior:
                c.fail("REVIEW_CONFLICT", "复核已被追加，请刷新后基于最新记录提交；没有覆盖旧意见。", 409)
            item = {"schema": "security-review/v1", "id": "sr-" + uuid.uuid5(uuid.NAMESPACE_URL, self.store.workspace + ":review:" + key).hex,
                    "workspace": self.store.workspace, "snapshot_id": snapshot_id, "issue_id": issue_id,
                    "occurrence_id": occurrence["id"], "revision": previous["revision"] + 1 if previous else 1,
                    "previous_id": prior, "decision": payload["decision"], "reason": reason, "evidence_note": evidence_note,
                    "origin": payload["origin"], "actor": self.store.actor, "created_at": timestamp(),
                    "task_id": occurrence["task_id"], "result_sha256": occurrence["result_ref"]["sha256"],
                    "source": deepcopy(occurrence["source"]), "basis": deepcopy(occurrence["basis"]),
                    "raw_ref": deepcopy(occurrence["raw_ref"]), "source_sha256": detail["snapshot"]["source_sha256"],
                    "selection_sha256": detail["snapshot"]["selection_sha256"],
                    "notice": ("源码依据复核意见，非独立人工复核、非运行事实；不改原工具观察。" if payload["origin"] == "source_review"
                               else "操作者复核意见，不是运行事实，不改原工具观察。")}
            self.repository.insert(db, "review", item)
            return item
        return self.store.command(key, "security.review.append", {"snapshot_id": snapshot_id, "issue_id": issue_id, **payload}, operation)
