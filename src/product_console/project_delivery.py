# 外部项目交付的只读导入：核包字节、字段与计数，不在这里重跑pytest或查询公告。
"""Read-only projection of a frozen, explicitly registered project check ZIP.

The producer and its readback own JUnit/advisory interpretation. This reader
checks package bytes, declared fields, references and count consistency; it
does not execute tests, contact an advisory source, or grant formal admission.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime
import posixpath
import re
from urllib.parse import unquote, urlsplit

from .history import HistoryError, _check_manifest, _digest, _json, _object, _path, _record


SCHEMA = "project-check-delivery/v1"
QUALITY_METHOD = "upstream-pytest"
SECURITY_METHOD = "project-dependency-advisory"
PROJECTION_SCOPE = "冻结外部结果投影：只核包字节、字段、原件引用和计数自洽；JUnit／公告解释由生产者及其具名回读负责，不代表正式充分性审查、独立复核或原生Run。"
CUSTOMER_PROJECTION_SCOPE = "冻结客户结果投影：核当前ZIP字节、派生交付字段、引用、计数与JSON路径；JUnit／公告解释及摘录来源映射由具名离线回读负责。客户包不含完整校准和宿主管理原件，不能独立复核完整校准或原环境收尾，不代表正式充分性审查或原生Run。"
CUSTOMER_POLICY = "projected-customer-evidence/v1"
CALIBRATION_SUMMARY = "original/security/positive.json"
CALIBRATION_STATEMENT = "客户包不包含完整校准原件；本摘要仅说明内部方法校准状态，与Flaskr目标结论无关，校准不计入目标覆盖。"
_LINK = re.compile(r"!?\[[^\]]*\]\((<[^>]+>|[^)\s]+)(?:\s+[^)]*)?\)")
_REFERENCE_LINK = re.compile(r"(?m)^ {0,3}\[[^\]]+\]:\s*(<[^>]+>|\S+)")
SECURITY_VALUES = ("matched", "not_matched", "inconclusive", "not_executed")
QUALITY_VALUES = ("passed", "failed", "errors", "skipped", "total")


# 投影契约不满足时立即拒绝，不把未知格式兼容成空成功结果。
def _require(value, message):
    if not value:
        raise HistoryError("unsupported", message)


# 文本长度与控制字符严格受限；仅显式允许的字段可为空。
def _text(value, label, *, empty=False, maximum=4096):
    _require(isinstance(value, str) and len(value) <= maximum
             and (empty or bool(value.strip())) and not any(ord(ch) < 32 for ch in value),
             "项目交付字段无效：" + label)
    return value


# 接收完整小写SHA256，不用缩写摘要作为原件身份。
def _sha(value, label):
    _require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None,
             "项目交付摘要无效：" + label)
    return value


# 计数必须为非负精确整数，bool不算数；额外字段是数据，不混进约定分母。
def _counts(value, fields, label):
    value = _object(value)
    _require(set(fields) <= set(value), "项目交付计数字段不完整：" + label)
    _require(all(type(value[name]) is int and value[name] >= 0 for name in fields),
             "项目交付计数必须为非负整数：" + label)
    return {name: value[name] for name in fields}


# 时间必须有时区，避免本地时间与UTC在跨度核对时混用。
def _time(value, label):
    _text(value, label, maximum=128)
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise HistoryError("unsupported", "项目交付时间格式无效：" + label) from exc
    _require(result.tzinfo is not None and result.utcoffset() is not None,
             "项目交付时间必须含时区：" + label)
    return result


# 证据必须位于包内original/并真实存在；外部URL或目录名不能代替原件。
def _original_ref(value, payload, label):
    name = _path(value)
    _require(name.startswith("original/"), "项目交付原件必须位于original/：" + label)
    if name not in payload:
        raise HistoryError("missing_file", "项目交付引用原件缺失：" + name)
    return name


# 按约定方法核目标、时间、质量状态与安全组件计数；源码审阅数量不计入依赖查询分母。
# 这里保留附加数据但不解释其结论，JUnit和公告语义仍由生产者及具名回读负责。
def validate_delivery(value, payload):
    """Validate the agreed projection contract, retaining extra data as data."""
    value = _object(value)
    _require(value.get("schema") == SCHEMA, "项目交付schema不受支持。")
    _text(value.get("batch_id"), "batch_id", maximum=256)
    _require(value.get("native_platform_run") is False and "formal_verdict" in value
             and value["formal_verdict"] is None, "外部项目交付不能声称原生Run或正式判定。")
    target = _object(value.get("target"))
    for name in ("id", "title", "repository", "revision"):
        _text(target.get(name), "target." + name)
    subdirectory = _text(target.get("subdirectory"), "target.subdirectory", empty=True)
    if subdirectory not in ("", "."):
        _path(subdirectory)
    _sha(target.get("source_sha256"), "target.source_sha256")
    started = _time(value.get("started_at"), "started_at")
    finished = _time(value.get("finished_at"), "finished_at")
    _require(finished >= started, "项目交付结束时间早于开始时间。")
    limitations = value.get("limitations")
    _require(isinstance(limitations, list), "项目交付缺少限制列表。")
    for limitation in limitations:
        _text(limitation, "limitations", maximum=8192)
    if "producer_version" in value:
        _text(value["producer_version"], "producer_version", maximum=256)

    quality = _object(value.get("quality"))
    _require(quality.get("method") == QUALITY_METHOD, "项目交付质量方法不受支持。")
    status = quality.get("status")
    _require(isinstance(status, str) and status in {"passed", "failed", "error", "not_executed"},
             "项目交付质量状态无效。")
    counts = _counts(quality.get("counts"), QUALITY_VALUES, "quality.counts")
    _require(counts["total"] == sum(counts[name] for name in QUALITY_VALUES[:-1]),
             "项目交付质量总数与四类记录数不一致。")
    if status == "passed":
        _require(counts["passed"] > 0 and counts["failed"] == counts["errors"] == 0,
                 "项目交付质量成功状态与记录数矛盾。")
    elif status == "failed":
        _require(counts["failed"] > 0 and counts["errors"] == 0,
                 "项目交付质量失败状态与记录数矛盾。")
    elif status == "not_executed":
        _require(counts["passed"] == counts["failed"] == counts["errors"] == 0,
                 "项目交付质量未执行状态与记录数矛盾。")
    _original_ref(quality.get("junit_ref"), payload, "quality.junit_ref")
    _original_ref(quality.get("log_ref"), payload, "quality.log_ref")

    security = _object(value.get("security"))
    _require(security.get("method") == SECURITY_METHOD, "项目交付安全方法不受支持。")
    security_counts = _counts(security.get("counts"), SECURITY_VALUES, "security.counts")
    components = security.get("components")
    reviews = security.get("source_review")
    _require(isinstance(components, list) and all(isinstance(row, dict) for row in components),
             "项目交付依赖组件列表无效。")
    _require(isinstance(reviews, list) and all(isinstance(row, dict) for row in reviews),
             "项目交付源码审阅列表无效。")
    observed = Counter()
    for row in components:
        component_status = row.get("status")
        _require(isinstance(component_status, str) and component_status in SECURITY_VALUES,
                 "项目交付依赖组件状态无效。")
        for name in ("name", "version"):
            _require(name in row and (row[name] is None or isinstance(row[name], str)),
                     "项目交付依赖组件字段无效：" + name)
            if row[name] is not None:
                _text(row[name], "security.components." + name)
        if component_status in {"matched", "not_matched"}:
            _require(bool(row["name"]) and bool(row["version"]),
                     "已查询依赖组件必须保留名称与版本。")
        if "role" in row:
            _text(row["role"], "security.components.role")
        observed[component_status] += 1
    _require(security_counts == {name: observed[name] for name in SECURITY_VALUES},
             "项目交付依赖计数与组件原始状态不一致；源码审阅不计入依赖分母。")
    return value


# 先统一斜杠、规范路径并忽略大小写，再识别内部校准／执行备份边界。
def _customer_excluded(name):
    normal = "/" + posixpath.normpath(name.replace("\\", "/")).casefold().strip("/") + "/"
    return any(fragment in normal for fragment in (
        "/original/security/positive/", "/queries/gate-django/", "/original/execution/"))


# 空目录条目也要检查，不能通过“目录没有文件”绕开客户包边界。
def validate_customer_archive_members(names):
    """Include empty directory entries in the customer boundary check."""
    _require(not any(_customer_excluded(name) for name in names),
             "客户交付不得混入内部校准原件或原执行备份。")


# 仅当带客户标记时强制受众与策略一致，拒绝扩展名／魔数识别出的嵌套归档。
# 校准短摘要必须明确不适用于目标且计数为0；报告链接也不得绕回内部校准。
def _customer_contract(source, value, payload):
    """Check the customer boundary without claiming the internal proof is here."""
    marked = "audience" in source or "audience" in value or "evidence_policy" in value
    if not marked:
        return
    _require(source.get("audience") == value.get("audience") == "customer"
             and value.get("evidence_policy") == CUSTOMER_POLICY,
             "客户交付与固定来源的受众或证据策略标记不一致。")

    validate_customer_archive_members(payload)
    archive_suffixes = (".zip", ".tar", ".tgz", ".gz", ".bz2", ".xz", ".7z", ".rar")
    archive_signatures = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08", b"\x1f\x8b", b"BZh",
                          b"\xfd7zXZ\x00", b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07")
    _require(not any(name.casefold().endswith(archive_suffixes) or raw.startswith(archive_signatures)
                     or raw[257:263] in (b"ustar\x00", b"ustar ") for name, raw in payload.items()),
             "客户交付不得包含未展开核验的嵌套包。")
    _require(CALIBRATION_SUMMARY in payload, "客户交付缺少内部校准范围摘要。")
    summary_raw = payload[CALIBRATION_SUMMARY]
    _require(len(summary_raw) <= 4096, "内部校准摘要超过短摘要范围。")
    summary = _object(_json(summary_raw))
    _require(set(summary) == {"schema", "established", "applies_to_target", "target_credit",
                             "internal_archive_sha256", "original_summary_sha256",
                             "calibration_evidence_sha256", "statement"}
             and summary["schema"] == "internal-calibration-summary/v1"
             and summary["established"] is True and summary["applies_to_target"] is False
             and type(summary["target_credit"]) is int and summary["target_credit"] == 0
             and summary["statement"] == CALIBRATION_STATEMENT,
             "内部校准摘要字段、目标归属或计数无效。")
    for name in ("internal_archive_sha256", "original_summary_sha256", "calibration_evidence_sha256"):
        _sha(summary[name], "calibration_summary." + name)
    try:
        report = payload["report.md"].decode("utf-8-sig")
    except UnicodeError as exc:
        raise HistoryError("unsupported", "客户报告不是UTF-8文本。") from exc
    for match in [*_LINK.finditer(report), *_REFERENCE_LINK.finditer(report)]:
        target = match.group(1).removeprefix("<").removesuffix(">")
        _require(not _customer_excluded(unquote(urlsplit(target).path)),
                 "客户报告不得指向内部校准原件或原执行备份。")


# 根交付、manifest及报告均与冻结来源摘要绑定，再核全量manifest和内容契约。
def verify(source, payload):
    _require(source.get("format") == "project_checks" and isinstance(source.get("domain"), str)
             and source["domain"] in {"quality", "security"},
             "项目交付来源格式或专业无效。")
    for name, field in (("delivery.json", "delivery_sha256"), ("manifest.json", "manifest_sha256"),
                        ("report.md", "report_sha256")):
        expected = _sha(source.get(field), field)
        if name not in payload:
            raise HistoryError("missing_file", "项目交付缺少必需文件：" + name)
        if _digest(payload[name]) != expected:
            raise HistoryError("digest_mismatch", "项目交付根文件与冻结来源摘要不符：" + name)
    _check_manifest(payload, "manifest.json", exact=True, size_field="bytes")
    value = validate_delivery(_json(payload["delivery.json"]), payload)
    _customer_contract(source, value, payload)
    return value


# 按来源指定的质量／安全侧生成历史记录；normalized和formal_verdict不擅自赋值。
# 导入仅投影旧批次，不增加目标执行数，显示时间来自外部采集起点而不是导入时间。
def records(source, payload, files):
    value = verify(source, payload)
    target = value["target"]
    domain = source["domain"]
    section = value[domain]
    counts = _counts(section["counts"], QUALITY_VALUES if domain == "quality" else SECURITY_VALUES, domain)
    verdict = {"raw": section["status"] if domain == "quality" else dict(counts),
               "counts": counts, "normalized": None, "formal_verdict": None}
    projection_scope = CUSTOMER_PROJECTION_SCOPE if source.get("audience") == "customer" else PROJECTION_SCOPE
    details = {"source_kind": "project_checks", "source_batch_id": value["batch_id"],
               "delivery": value, "native_platform_run": False, "projection_scope": projection_scope,
               "execution_time_source": "delivery.json.started_at；外部执行采集起点，导入不触发执行。"}
    if domain == "security":
        details.update(component_count=len(section["components"]), source_review_count=len(section["source_review"]))
    title = target["title"] + (" · 上游测试" if domain == "quality" else " · 依赖公告匹配")
    record = _record(source, value["batch_id"] + ":" + domain, title=title,
                     kind="external_analysis", method=section["method"], target=target["id"],
                     version=value.get("producer_version"), executed_at=value["started_at"],
                     verdict=verdict, limitations=list(value["limitations"]) + [projection_scope],
                     details=details, files=files, report_path="report.md")
    record.update(native_platform_run=False, new_execution=False)
    return [record]
