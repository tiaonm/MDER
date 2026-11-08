"""M侧只读经验交接视图；不是公共wire、引擎算法或新规则发布入口。"""
from copy import deepcopy
from datetime import datetime, timezone

from . import contracts as c
from .ai.experience import REVIEW_ORIGINS, STATUSES, applicable, current


BASIS = ("workspace", "project_id", "snapshot_id", "input_sha256",
         "composition_sha256", "rule_pack_sha256", "model_pack_sha256")
KINDS = {"risk_pattern", "false_positive", "model_gap", "repair_pair"}
MAX_HISTORY = 5000
MAX_ITEMS = 100


def _require(condition, code):
    """只返回有限业务码，不将数据库路径、源码或异常堆栈写入交接摘要。"""
    if not condition:
        c.fail(code, "经验交接的来源、版本或适用条件不闭合；原件未修改。", 409)


def _iso(value):
    """拒绝无时区或非法到期值，不由本机时区猜测经验是否仍获准。"""
    _require(type(value) is str, "ENGINE_EXPERIENCE_EXPIRY")
    parsed = datetime.fromisoformat(value)
    _require(parsed.tzinfo is not None, "ENGINE_EXPERIENCE_EXPIRY")
    return parsed


def _checked_row(row):
    """Repository已核存储摘要；此处另核适配依赖的身份/状态字段。"""
    _require(type(row) is dict and row.get("schema") == "security-ai-experience/1",
             "ENGINE_EXPERIENCE_RECORD")
    _require(type(row.get("experience_id")) is str and
             type(row.get("revision")) is int and row["revision"] >= 1 and
             row.get("id") == row["experience_id"] + ":" + str(row["revision"]),
             "ENGINE_EXPERIENCE_VERSION")
    _require(type(row.get("status")) is str and row["status"] in STATUSES,
             "ENGINE_EXPERIENCE_STATUS")
    _require(type(row.get("kind")) is str and row["kind"] in KINDS,
             "ENGINE_EXPERIENCE_KIND")
    _require(type(row.get("scope")) is dict and
             type(row["scope"].get("languages")) is list and
             all(type(x) is str for x in row["scope"]["languages"]),
             "ENGINE_EXPERIENCE_SCOPE")
    for key in ("composition_sha256", "model_pack_sha256"):
        _require(type(row["scope"].get(key)) is str and
                 c.SHA.fullmatch(row["scope"][key]), "ENGINE_EXPERIENCE_SCOPE")
    _require(type(row.get("basis")) is dict and all(k in row["basis"] for k in BASIS),
             "ENGINE_EXPERIENCE_BASIS")
    _require(row.get("confirmed_vulnerability") is False and
             row.get("rule_publication") is False, "ENGINE_EXPERIENCE_NOT_A_VERDICT")
    for key in ("conditions", "exceptions", "references"):
        _require(type(row.get(key)) is list, "ENGINE_EXPERIENCE_CONTENT")
    for key in ("conditions", "exceptions"):
        _require(all(type(x) is str for x in row[key]), "ENGINE_EXPERIENCE_CONTENT")
    _require(type(row.get("source_result_sha256")) is str and
             c.SHA.fullmatch(row["source_result_sha256"]), "ENGINE_EXPERIENCE_SOURCE")


def _source(row, reader, comparison_reader):
    """每次回核正常AI原件和精确finding/比较，不因曾批准就绕过来源核验。"""
    detail = reader(row["source_job"])
    _require(detail.get("result") is not None, "ENGINE_EXPERIENCE_SOURCE")
    _require(detail["job"]["id"] == row["source_job"] and
             detail["job"]["basis"] == row["basis"] and
             detail["job"]["basis"]["workspace"] == row["workspace"],
             "ENGINE_EXPERIENCE_SOURCE_BASIS")
    _require(detail["state"]["manifest"]["artifacts"]["result.json"]["sha256"] ==
             row["source_result_sha256"], "ENGINE_EXPERIENCE_SOURCE_CHANGED")
    if row.get("comparison_id"):
        _require(comparison_reader is not None, "ENGINE_EXPERIENCE_COMPARISON")
        comparison = comparison_reader(row["comparison_id"])
        _require(comparison["workspace"] == row["workspace"] and
                 c.digest(c.encoded(comparison)) == row["comparison_sha256"] and
                 comparison["new_job"]["id"] == row["source_job"],
                 "ENGINE_EXPERIENCE_COMPARISON")
        before = reader(comparison["old_job"]["id"])
        _require(before.get("result") is not None and
                 before["job"]["basis"]["workspace"] == row["workspace"] and
                 before["job"] == comparison["old_job"] and
                 detail["job"] == comparison["new_job"],
                 "ENGINE_EXPERIENCE_COMPARISON_SOURCE")
        return
    finding = next((x for x in detail["result"]["findings"]
                    if x["id"] == row.get("finding_id")), None)
    _require(finding is not None and finding.get("references") == row["references"],
             "ENGINE_EXPERIENCE_FINDING")


def _record(row, kind, workspace):
    """只列已核当前工作区的生命周期历史；摘要不是签名或有效发布证明。"""
    _require(type(row) is dict and row.get("workspace") == workspace and
             row.get("schema") == "experience-rule-" + kind + "/1" and
             row.get("sha256") == c.digest(c.encoded({k: v for k, v in row.items()
                                                     if k != "sha256"})),
             "ENGINE_EXPERIENCE_RULE_RECORD")
    return row


def _links(row, records):
    """通过经验版本和摘要精确关联，不按标题或类似规则名推断复用成功。"""
    links = {"drafts": [], "evaluations": [], "releases": [],
             "historical_only": True, "activation_state": "not_evaluated_by_handoff"}
    sha = c.digest(c.encoded(row))
    drafts = {}
    for item in records.get("draft", []):
        if item.get("experience_version") != row["id"]:
            continue
        _record(item, "draft", row["workspace"])
        _require(item.get("experience_sha256") == sha, "ENGINE_EXPERIENCE_RULE_SOURCE")
        drafts[item["id"]] = item
        links["drafts"].append({"id": item["id"], "sha256": item["sha256"],
                                "engine_sha256": item.get("engine_sha256"),
                                "recipe_sha256": item.get("recipe_sha256")})
    evaluations = {}
    for item in records.get("evaluation", []):
        if item.get("draft_id") not in drafts:
            continue
        _record(item, "evaluation", row["workspace"])
        _require(item.get("draft_sha256") == drafts[item["draft_id"]]["sha256"],
                 "ENGINE_EXPERIENCE_RULE_DRAFT")
        evaluations[item["id"]] = item
        links["evaluations"].append({"id": item["id"], "sha256": item["sha256"],
            "draft_id": item["draft_id"], "passed": item.get("passed"),
            "promotion_eligible": item.get("promotion_eligible"),
            "independent_external": item.get("independent_external")})
    for item in records.get("release", []):
        if item.get("draft_id") not in drafts:
            continue
        _record(item, "release", row["workspace"])
        evaluation = evaluations.get(item.get("evaluation_id"))
        _require(item.get("draft_sha256") == drafts[item["draft_id"]]["sha256"] and
                 evaluation is not None and
                 item.get("evaluation_sha256") == evaluation["sha256"],
                 "ENGINE_EXPERIENCE_RULE_EVALUATION")
        links["releases"].append({"id": item["id"], "sha256": item["sha256"],
            "draft_id": item["draft_id"], "evaluation_id": item["evaluation_id"],
            "channel": item.get("channel")})
    return links


def build_handoff(rows, context, source_reader, *, comparison_reader=None,
                  rule_rows=None, now=None):
    """为准确分析上下文投影获准经验；函数不保存、发布或执行任何规则。"""
    now = now or datetime.now(timezone.utc)
    _require(type(context) is dict and type(context.get("basis")) is dict and
             all(k in context["basis"] for k in BASIS) and
             type(context.get("languages")) is list and
             all(type(x) is str for x in context["languages"]),
             "ENGINE_EXPERIENCE_TARGET")
    _require(type(rows) is list and len(rows) <= MAX_HISTORY,
             "ENGINE_EXPERIENCE_LIMIT")
    target = deepcopy(context["basis"])
    # 所有历史身份先核后归并；同revision不同内容不能靠输入顺序决定当前批准。
    revisions = {}
    for row in rows:
        _checked_row(row)
        _require(row["workspace"] == target["workspace"], "ENGINE_EXPERIENCE_WORKSPACE")
        version = (row["experience_id"], row["revision"])
        if version in revisions:
            _require(revisions[version] == row, "ENGINE_EXPERIENCE_REVISION_CONFLICT")
        revisions[version] = row
    items, excluded, source_attempts = [], [], 0
    for row in sorted(current(rows).values(), key=lambda x: x["experience_id"]):
        reason = None
        try:
            if row["status"] != "approved":
                reason = "status_" + row["status"]
            elif _iso(row["expires_at"]) <= now:
                reason = "expired"
            elif not applicable(row, context, now):
                reason = "scope_mismatch"
            else:
                _require(row.get("review_origin") in REVIEW_ORIGINS and
                         type(row.get("review_actor")) is str and bool(row["review_actor"]),
                         "ENGINE_EXPERIENCE_REVIEW")
                expected_statement = ("delegated_source_opinion_not_independent_human_verdict"
                    if row["review_origin"] == "delegated_source_review"
                    else "operator_opinion_not_independent_verdict")
                _require(row.get("review_statement") == expected_statement,
                         "ENGINE_EXPERIENCE_REVIEW")
                # 来源回读也有限额；即使大量获准记录均损坏，也不执行5000次原件读取。
                source_attempts += 1
                _require(source_attempts <= MAX_ITEMS, "ENGINE_EXPERIENCE_LIMIT")
                _source(row, source_reader, comparison_reader)
                item = {key: deepcopy(row.get(key)) for key in (
                    "id", "experience_id", "revision", "kind", "title", "explanation",
                    "conditions", "exceptions", "references", "scope", "basis",
                    "source_job", "source_result_sha256", "finding_id", "expires_at",
                    "review_origin", "review_actor", "review_note", "review_statement",
                    "comparison_id")}
                item.update(payload_sha256=c.digest(c.encoded(row)),
                    content_origin=row.get("content_origin", row.get("origin")),
                    use="review_hint_only_not_a_rule_or_verdict",
                    confirmed_vulnerability=False, rule_publication=False,
                    lifecycle=_links(row, rule_rows or {}))
                items.append(item)
        except (c.StoreError, OSError, ValueError, KeyError, TypeError) as exc:
            reason = exc.code if isinstance(exc, c.StoreError) else "source_unavailable"
        if reason:
            excluded.append({"experience_id": row["experience_id"], "version": row["id"],
                             "reason": reason})
    # 超限整次拒绝，而不是只返回前100条并宣称交接完整。
    _require(source_attempts <= MAX_ITEMS, "ENGINE_EXPERIENCE_LIMIT")
    result = {"schema": "security-engine-experience-handoff/1", "workspace": target["workspace"],
        "snapshot_id": target["snapshot_id"], "task_id": context.get("analysis_task_id"),
        "basis": target, "languages": sorted(set(context["languages"])),
        "state": "available", "schema_ready": True,
        "items": items, "excluded": excluded, "history_count": len(rows),
        "current_count": len(current(rows)), "eligible_count": len(items),
        "model_calls": 0, "execution_enabled": False, "dispatch_allowed": False,
        "rule_publication": False, "confirmed_vulnerabilities": 0,
        "notice": "仅交接精确范围内、仍获准的审核提示；来源意见不等于独立结论或可执行新规则。"}
    _require(len(c.encoded(result)) <= 1024 * 1024, "ENGINE_EXPERIENCE_BYTES")
    result["handoff_sha256"] = c.digest(c.encoded(result))
    return result


class EngineExperienceView:
    """复用既有Broker/Repository读取门；GET不准备表、不派发AI或引擎。"""

    def __init__(self, broker):
        self.broker = broker

    def view(self, snapshot_id, task_id=None):
        # 快照归属先核；未准备或没有正常分析时明确pending，不套用别的快照。
        builder = self.broker.builder()
        builder.projects.detail(snapshot_id, verify_sources=False)
        empty = {"schema": "security-engine-experience-handoff/1",
            "workspace": self.broker.store.workspace, "snapshot_id": snapshot_id,
            "task_id": task_id, "basis": None, "items": [], "excluded": [],
            "eligible_count": 0, "model_calls": 0, "execution_enabled": False,
            "dispatch_allowed": False, "rule_publication": False,
            "confirmed_vulnerabilities": 0}
        if not self.broker.repo.ready():
            return {**empty, "state": "pending_schema", "schema_ready": False,
                    "notice": "经验记录表尚未准备；读取不会建表或补造经验。"}
        if task_id is None:
            from .project_analysis import ProjectAnalysisViews
            overview = ProjectAnalysisViews(builder.manager, builder.projects).overview(snapshot_id)
            if not overview["available"]:
                return {**empty, "state": "pending_analysis", "schema_ready": True,
                        "notice": "需要本快照已完成且原件可核的项目分析；未泛化经验或自动运行。"}
            task_id = overview["task_id"]
        try:
            analysis, _, _ = builder.analysis(snapshot_id, task_id)
        except c.StoreError as exc:
            # 精确失败/旧格式任务的经验状态是待分析，不能为填面板而回落另一条成功历史。
            # 不吞工作区越界、未知存储错误或来源完整性错误。
            if exc.code not in {'SECURITY_PROJECT_ANALYSIS_NOT_COMPLETED', 'SECURITY_PROJECT_ANALYSIS_LEGACY'}:
                raise
            return {**empty, 'state': 'pending_analysis', 'schema_ready': True,
                    'analysis_error': exc.code, 'notice': '所选任务没有可用项目分析；未借用别的运行交接经验。'}
        _require(analysis["workspace"] == self.broker.store.workspace and
                 analysis["snapshot_id"] == snapshot_id and analysis["task_id"] == task_id,
                 "ENGINE_EXPERIENCE_TARGET")
        context = {"basis": {key: analysis[key] for key in BASIS},
                   "analysis_task_id": task_id,
                   "languages": sorted({row["language"] for row in analysis["files"]
                                        if row.get("language") in {"python", "javascript"}})}
        from .ai.rule_repository import RuleRepository
        repository = RuleRepository(self.broker.store)
        rules = ({kind: repository.list(kind) for kind in ("draft", "evaluation", "release")}
                 if repository.ready() else {})
        result = build_handoff(self.broker.repo.list("experience"), context,
            self.broker.detail,
            comparison_reader=lambda identity: self.broker.repo.get("comparison", identity),
            rule_rows=rules)
        result["lifecycle_schema_ready"] = bool(rules)  # 三类均为空仍表示表已准备。
        result["handoff_sha256"] = c.digest(c.encoded({k: v for k, v in result.items()
                                                     if k != "handoff_sha256"}))
        return result
