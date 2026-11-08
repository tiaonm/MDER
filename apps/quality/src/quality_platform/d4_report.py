# D4客户报告的纯事实投影；可信标记由DB owner输入，渲染本身不验证提交或授权。
"""Pure D4 customer projection of facts supplied by the trusted DB owner.

This renderer neither validates database commits nor grants execution authority.
The owner must supply a verified committed Observation and its source references.
Loose files, staging directories and exit codes never imply execution completion.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import hashlib
import html
import json
from pathlib import Path
import re
from urllib.parse import quote, urlsplit

from . import __version__


REPORT_TEMPLATE_VERSION = "v3"
REPORT_TEMPLATE_PATH = Path(__file__).parent / "templates/customer_observation_v3.md"
REPORT_OBSERVATIONS = ("观察一致", "观察不一致", "错误", "未执行")
REPORT_UNITS = ("节点", "JUnit记录", "契约操作", "流程步骤")
_TOKEN = re.compile(r"\{\{([a-z][a-z0-9_]+)\}\}")
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_FIELDS = frozenset({
    "target_name", "target_ref", "snapshot_at", "snapshot_id", "revision_digest", "profile", "identity_ref",
    "started_at", "finished_at", "elapsed", "coverage_section", "summary_section", "coverage_source",
    "check_rows", "source_section", "unexecuted_gaps", "coverage_gaps", "evidence_section", "retest_section",
    "runtime_section", "execution_platform_version", "generator_version", "template_version", "generated_at",
    "execution_version_source", "template_sha256", "environment_sources",
})


class D4ReportError(ValueError):
    """A report contract or frozen template cannot be rendered faithfully."""


def _dict(value):
    return value if type(value) is dict else {}


def _provided(value):
    return type(value) is str and bool(value.strip())


# 不可信文本先折叠控制字符并转义HTML／Markdown，避免向表格或导航注入结构。
def _escape(value):
    if value is None or (type(value) is str and not value.strip()):
        return "未提供"
    if type(value) in {dict, list}:
        try:
            value = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        except (TypeError, ValueError):
            return "未提供"
    elif type(value) is bool:
        value = "true" if value else "false"
    else:
        value = str(value)
    # Customer text cannot introduce HTML, a second table row, link or heading.
    value = "".join(" ⏎ " if character in "\r\n" else " � " if ord(character) < 32 or ord(character) == 127 else character
                    for character in value)
    value = html.escape(value, quote=True)
    return re.sub(r"([\\`*_[\](){}#!|~])", r"\\\1", value)


def _datetime(value):
    if not _provided(value):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.astimezone(timezone.utc) if parsed.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


def _utc(value):
    parsed = _datetime(value)
    return parsed.isoformat(timespec="milliseconds").replace("+00:00", "Z") if parsed else "未提供"


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _version(value):
    return _escape(value if not _provided(value) or value.startswith("v") else "v" + value)


def _digest(value):
    return type(value) is str and bool(_HASH.fullmatch(value))


def _source_complete(value):
    value = _dict(value)
    return _provided(value.get("ref")) and _digest(value.get("sha256")) and _provided(value.get("locator"))


def _source_display(value):
    value = _dict(value)
    return "引用 " + _escape(value.get("ref")) + "；SHA256 " + _escape(value.get("sha256") if _digest(value.get("sha256")) else None) + "；定位 " + _escape(value.get("locator"))


# 检查投影输入具备提交时间及来源引用；不是重新查询数据库或独立验证原件。
def _committed_verified(observation):
    return (observation.get("verified") is True and _datetime(observation.get("committed_at")) is not None
            and all(_provided(observation.get(key)) for key in
                    ("observation_id", "provenance_ref", "source_assurance_ref", "verification_ref")))


def _count(value):
    return str(value) if type(value) is int and value >= 0 else "未提供"


# 证据导航仅接受归档内规范相对路径，排除宿主路径、设备名及未提交暂存命名空间。
def _safe_path(value):
    """Only normalized, portable paths inside this committed report bundle."""
    if (type(value) is not str or not value or len(value) > 2048
            or any(ord(char) < 32 or ord(char) == 127 for char in value)
            or value.startswith("/") or any(char in value for char in "\\:%?#")):
        raise D4ReportError("REPORT_EVIDENCE_PATH_DENIED")
    parsed = urlsplit(value)
    if parsed.scheme or parsed.netloc or value.startswith("/"):
        raise D4ReportError("REPORT_EVIDENCE_PATH_DENIED")
    path = value[2:] if value.startswith("./") else value
    parts = path.split("/")
    if not parts or any(not part or part in {".", ".."} for part in parts):
        raise D4ReportError("REPORT_EVIDENCE_PATH_DENIED")
    devices = {"CON", "PRN", "AUX", "NUL"} | {prefix + str(number) for prefix in ("COM", "LPT") for number in range(1, 10)}
    if any(part.endswith((".", " ")) or part.split(".", 1)[0].upper() in devices for part in parts):
        raise D4ReportError("REPORT_EVIDENCE_PATH_NOT_PORTABLE")
    if any(part.casefold() in {"staging", ".staging", "orphan", "orphans"} or part.casefold().startswith(".staging-") for part in parts):
        raise D4ReportError("REPORT_EVIDENCE_NOT_COMMITTED")
    return "./" + path


def _link(label, path):
    path = _safe_path(path)
    return "[" + _escape(label) + "](" + quote(path, safe="/.-_") + ")"


def report_template_metadata():
    """Metadata identifies actual bundled bytes and this generator version."""
    return _metadata(REPORT_TEMPLATE_PATH.read_bytes())


def _metadata(raw):
    return {"version": REPORT_TEMPLATE_VERSION, "sha256": hashlib.sha256(raw).hexdigest(), "generator_version": __version__}


# 占位集合必须与冻结字段恰好相等，未知或遗漏占位拒绝，不猜字段兼容。
def _template(fields, raw):
    try:
        template = raw.decode("utf-8")
    except UnicodeError as error:
        raise D4ReportError("REPORT_TEMPLATE_ENCODING_INVALID") from error
    remaining = _TOKEN.sub("", template)
    if set(_TOKEN.findall(template)) != _FIELDS or set(fields) != _FIELDS or "{{" in remaining or "}}" in remaining:
        raise D4ReportError("REPORT_TEMPLATE_PLACEHOLDER_INVALID")
    return _TOKEN.sub(lambda match: str(fields[match[1]]), template)


# 只有可信提交及覆盖来源引用时才显示计数；未提供值不能补成零。
def _coverage(coverage, trusted):
    source = coverage.get("source_ref")
    eligible = trusted and _provided(source)
    get = lambda group, key: _count(_dict(coverage.get(group)).get(key)) if eligible else "未提供"
    return "\n".join([
        "本报告启动 " + get("nodes", "started") + " 节点 / 本报告计划 " + get("nodes", "planned") + " 节点；当前已实现 " + get("nodes", "implemented") + " 类入口能力。",
        "pytest：JUnit 记录 " + get("pytest", "records") + "；失败记录 " + get("pytest", "failures") + " / 错误记录 " + get("pytest", "errors") + " / 跳过记录 " + get("pytest", "skipped") + "。",
        "OpenAPI：登记 " + get("oas", "registered") + " / 所选 " + get("oas", "selected") + " / 完整支持 " + get("oas", "supported") + " / 实际执行 " + get("oas", "executed") + " 个操作。",
        "业务流程：计划 " + get("flow", "planned") + " / 实际启动 " + get("flow", "started") + " / 前置阻断 " + get("flow", "blocked") + " 个步骤。",
    ])


# 启动事实、四值标签与来源完整性一起决定展示；缺依据的已执行条目降为错误，不冒称一致。
def _details(checks, trusted):
    if type(checks) is not list:
        checks = []
    rows, sources, summaries, omissions = [], [], {}, []
    for check in checks:
        if type(check) is not dict:
            raise D4ReportError("REPORT_CHECK_INVALID")
        label = check.get("observation")
        if label not in REPORT_OBSERVATIONS:
            raise D4ReportError("REPORT_OBSERVATION_LABEL_INVALID")
        unit = check.get("unit")
        if unit not in REPORT_UNITS:
            raise D4ReportError("REPORT_CHECK_UNIT_INVALID")
        name = _escape(check.get("name"))
        source = check.get("source")
        incomplete = not _source_complete(source)
        started = check.get("started")
        if started is not True and started is not False:
            omissions.append("检查启动事实未提供：" + name)
            label = "错误"
        elif (started is False and label != "未执行") or (started is True and label == "未执行"):
            omissions.append("检查启动事实与观察标签矛盾：" + name)
            label = "错误"
        if not trusted or incomplete:
            if label != "未执行":
                label = "错误"
            omissions.append(("已提交且核验的事实未提供：" if not trusted else "期望来源未提供完整引用/摘要/定位：") + name)
        summaries.setdefault(unit, Counter())[label] += 1
        rows.append("| " + name + "（" + unit + "） | " + _escape(check.get("target")) + " | " + _escape(check.get("expected"))
                    + " | " + _escape(check.get("actual")) + " | " + label + " |")
        sources.append("- " + name + "：" + _source_display(source))
    if not rows:
        rows.append("| 未提供明细 | 未提供 | 未提供 | 未提供 | 错误 |")
        omissions.append("未提供已登记的检查明细")
    summary = ["| 明细单位 | 观察一致 | 观察不一致 | 错误 | 未执行 |", "| --- | --- | --- | --- | --- |"]
    for unit in REPORT_UNITS:
        if unit in summaries:
            summary.append("| " + unit + " | " + " | ".join(str(summaries[unit][label]) for label in REPORT_OBSERVATIONS) + " |")
    if not summaries:
        summary.append("| 未提供 | 未提供 | 未提供 | 未提供 | 未提供 |")
    return "\n".join(rows), "\n".join(sources) or "未提供期望与事实来源。", "\n".join(summary), omissions


# 未可信提交不生成证据链接；有来源时按可移植路径及元数据展示，正文摘要与文件摘要分列。
def _evidence(evidence, trusted):
    if not trusted:
        return "没有来自 DB owner 的已提交且核验 Observation 与来源引用。staging、孤立文件及未提交文件不进入报告，不生成证据链接。", []
    entries = []
    manifest = _dict(evidence.get("manifest"))
    if manifest:
        entries.append({**manifest, "label": "run manifest"})
    files = evidence.get("files", [])
    if type(files) is list:
        entries.extend(files)
    issues, rows = [], ["| 证据文件 | 字节数 | 证据文件摘要（SHA256） |", "| --- | --- | --- |"]
    seen = set()
    for entry in entries:
        if type(entry) is not dict:
            issues.append("证据文件元数据未提供")
            continue
        try:
            path = _safe_path(entry.get("path"))
            if path in seen:
                raise D4ReportError("REPORT_EVIDENCE_PATH_DUPLICATE")
            seen.add(path)
            size = entry.get("size_bytes")
            if type(size) is not int or size < 0 or not _digest(entry.get("sha256")):
                raise D4ReportError("REPORT_EVIDENCE_METADATA_INVALID")
            rows.append("| " + _link(entry.get("label") or path, path) + " | " + str(size) + " | " + entry["sha256"] + " |")
        except D4ReportError as error:
            issues.append("证据链接未生成：" + str(error))
    if len(rows) == 2:
        rows.append("| 未提供可链接的已核验证据 | 未提供 | 未提供 |")
    response_rows = []
    bodies = evidence.get("response_bodies", [])
    if type(bodies) is list:
        for body in bodies:
            if type(body) is dict:
                digest = body.get("sha256")
                response_rows.append("响应正文摘要（SHA256，实际捕获字节）：" + _escape(body.get("check_ref")) + " · " + (digest if _digest(digest) else "不可用（未提供已捕获正文摘要）"))
    if not response_rows:
        response_rows.append("响应正文摘要：未提供；pytest/JUnit 文件不套用 HTTP 正文模型。")
    return "\n\n".join(response_rows) + "\n\n" + "\n".join(rows) + "\n\n响应正文摘要与证据文件摘要对应不同对象，不应被当作同一个摘要；摘要本身不能还原原文。", issues


# 复测必须显式绑定不同Run；缺首次来源就标独立运行，不把无基线当首次。
def _retest(retest, run_id):
    baseline = retest.get("baseline_run_id")
    if _provided(baseline):
        if baseline == run_id:
            raise D4ReportError("REPORT_RETEST_SAME_RUN_DENIED")
        return ("已登记对比对象 Run：" + _escape(baseline) + "；复测来源：" + _escape(retest.get("source_ref")) + "。\n\n"
                + "对比事实：" + _escape(retest.get("comparison") or "未提供已计算差异，不据此声称改善、回归消除或独立复核"))
    if retest.get("kind") == "first" and _provided(retest.get("source_ref")):
        return "首次运行，无可对比对象。首次属性来源：" + _escape(retest["source_ref"]) + "。"
    return "本次为独立运行，无已绑定对比对象；未提供首次运行属性的可核对来源。"


def _gaps(value, fallback):
    if type(value) is list and value and all(_provided(item) for item in value):
        return "；".join(_escape(item) for item in value)
    return fallback


# 执行状态、期限、清理尝试与来源各自投影，ACK或退出码不在渲染器内升格为收尾事实。
def _runtime(run, observation):
    rows = ["| 项 | 实际记录 |", "| --- | --- |"]
    for key in ("run_id", "task_id", "attempt_id", "operation_id", "execution_state", "deadline_at", "deadline_exceeded_at",
                "execution_error", "responsibility_retained", "receipt_fact_source"):
        if key in run or key in {"run_id", "execution_state"}:
            rows.append("| " + key + " | " + _escape(run.get(key)) + " |")
    for key in ("observation_id", "committed_at", "provenance_ref", "source_assurance_ref", "verification_ref"):
        rows.append("| " + key + " | " + _escape(observation.get(key)) + " |")
    cleanup = _dict(run.get("cleanup"))
    rows.extend(["", "清理整体确认：" + _escape(cleanup.get("confirmed")) + "。", "",
                 "| 次序 | 资源 | 动作 | 时间 | 确认 | 来源 |", "| --- | --- | --- | --- | --- | --- |"])
    attempts = cleanup.get("attempts", [])
    if type(attempts) is list:
        for number, attempt in enumerate(attempts, 1):
            if type(attempt) is dict:
                rows.append("| " + str(number) + " | " + " | ".join(_escape(attempt.get(key)) for key in ("resource", "action", "at", "confirmed", "source")) + " |")
    if not attempts:
        rows.append("| 未提供 | 未提供 | 未提供 | 未提供 | 未提供 | 未提供 |")
    return "\n".join(rows)


# 本地构建wheel仅按具名来源字段展示，与上游wheel分列；缺来源不推断官方产物。
def _environment_sources(records):
    """Project the owner's frozen local-build mappings, never infer upstream origin."""
    if type(records) is not list:
        return "准备环境的本地构建来源未提供；不推断所有依赖均为上游 wheel。"
    if not records:
        return "登记的准备环境没有本地构建 wheel 来源项；本行不代表依赖或供应链质量判定。"
    if len(records) > 16:
        raise D4ReportError("REPORT_ENVIRONMENT_SOURCE_LIMIT")
    rows = ["准备环境中的本地产物（与上游 wheel 分列）："]
    for item in records:
        if (type(item) is not dict or item.get("source") != "locally-built from sdist"
                or not _provided(item.get("name")) or not _provided(item.get("version"))
                or type(item.get("builder_image_digest")) is not str
                or not re.fullmatch(r"sha256:[0-9a-f]{64}", item["builder_image_digest"])
                or not _digest(item.get("sdist_sha256")) or not _digest(item.get("wheel_sha256"))
                or type(item.get("source_date_epoch")) is not int or item["source_date_epoch"] < 0):
            rows.append("本地构建来源记录不完整，不能归类为上游官方 wheel。")
            continue
        rows.append(_escape(item["name"]) + " " + _escape(item["version"])
                    + " · source: locally-built from sdist · builder: " + item["builder_image_digest"]
                    + " · sdist sha256: " + item["sdist_sha256"] + " · wheel sha256: " + item["wheel_sha256"]
                    + " · SOURCE_DATE_EPOCH: " + str(item["source_date_epoch"]))
    return "\n\n".join(rows)


# 只组合owner交付的事实和冻结模板，缺时间／分母／来源进入正面缺口；不新增执行或判定。
def render_report(context):
    """Render provided facts; absent provenance is explicit and never invented.

    The DB owner supplies run, target, observation, coverage, checks, evidence,
    gaps and retest dictionaries. A verified flag is a projection input from that
    owner, not a verification or authorization mechanism offered by this API.
    """
    if type(context) is not dict:
        raise D4ReportError("REPORT_CONTEXT_INVALID")
    run, target, observation = (_dict(context.get(key)) for key in ("run", "target", "observation"))
    coverage, evidence = (_dict(context.get(key)) for key in ("coverage", "evidence"))
    trusted = _committed_verified(observation)
    rows, sources, summary, omissions = _details(context.get("checks"), trusted)
    evidence_section, evidence_issues = _evidence(evidence, trusted)
    omissions.extend(evidence_issues)
    start, finish = _datetime(run.get("started_at")), _datetime(run.get("finished_at"))
    elapsed = "未提供"
    if start is not None and finish is not None and finish >= start:
        elapsed = format((finish - start).total_seconds(), ".6f").rstrip("0").rstrip(".") + " 秒"
    else:
        omissions.append("真实开始/结束跨度未提供或先后顺序无效")
    if not _provided(coverage.get("source_ref")):
        omissions.append("覆盖口径来源未提供，分母不可核对")
    gaps = _dict(context.get("gaps"))
    unexecuted = _gaps(gaps.get("unexecuted"), "未提供未执行清单，不能推断为零")
    not_covered = _gaps(gaps.get("not_covered"), "未提供完整覆盖边界；本报告不含质量/安全判定及独立复核")
    if omissions:
        not_covered += "；" + "；".join(omissions)
    template_raw = REPORT_TEMPLATE_PATH.read_bytes()
    metadata = _metadata(template_raw)
    return _template({
        "target_name": _escape(target.get("name")), "target_ref": _escape(target.get("target_ref")),
        "snapshot_at": _utc(target.get("snapshot_at")), "snapshot_id": _escape(target.get("snapshot_id")),
        "revision_digest": _escape(target.get("revision_digest") if _digest(target.get("revision_digest")) else None),
        "profile": _escape(target.get("profile")), "identity_ref": _escape(target.get("identity_ref")),
        "environment_sources": _environment_sources(context.get("environment_sources")),
        "started_at": _utc(run.get("started_at")), "finished_at": _utc(run.get("finished_at")), "elapsed": elapsed,
        "coverage_section": _coverage(coverage, trusted), "coverage_source": _escape(coverage.get("source_ref")),
        "summary_section": summary, "check_rows": rows, "source_section": sources,
        "unexecuted_gaps": unexecuted, "coverage_gaps": not_covered, "evidence_section": evidence_section,
        "retest_section": _retest(_dict(context.get("retest")), run.get("run_id")), "runtime_section": _runtime(run, observation),
        "execution_platform_version": _version(run.get("execution_platform_version")),
        "execution_version_source": _escape(run.get("execution_version_source")),
        "generator_version": _version(metadata["generator_version"]), "template_version": metadata["version"],
        "generated_at": _now(), "template_sha256": metadata["sha256"],
    }, template_raw)
