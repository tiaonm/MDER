# 历史材料的客户展示投影：更好读的标题和字段不改持久记录、原ZIP或来源结论。
# 检查批次、受控样例和原生Run是不同计数单位，不能把四个方法样例算成四次平台运行。
"""Customer-facing, read-only descriptions of frozen historical evidence.

The persisted record and archive bytes remain the provenance.  An inspection is
one method/target/actual collection batch; the controlled-lab cases are samples
within that inspection, never additional platform Runs or confirmed issues.
"""
from __future__ import annotations

from datetime import datetime
from hashlib import sha256
from pathlib import Path

from .history import HistoryError, _json, _verified


SAMPLE_LABELS = {"V": "漏洞样例", "F": "修复复测样例", "N": "正常对照样例", "I": "证据不足样例"}
METHODS = {
    "d4:pytest": "指定测试用例检查", "d4:openapi": "接口契约检查", "d4:flow": "业务流程检查",
    "pypi-advisory-range": "依赖公告匹配", "d7-sqli-boolean-sqlite-v1": "SQL注入布尔型检查",
    "d8-server-session-logout-v1": "退出后会话失效检查",
    "upstream-pytest": "上游测试检查", "project-dependency-advisory": "项目依赖公告匹配",
}
SUBJECT_NAMES = {
    "InvenTree · D4质量历史": "InvenTree", "Paperless-ngx · D4质量历史": "Paperless-ngx",
    "InvenTree组件清单 · D6安全历史": "InvenTree · 组件清单",
    "SQLite受控样例资产 · D7历史": "SQLi 合成靶场",
    "本地会话样例资产 · D8复验历史": "会话合成靶场",
}


# 只用于展示读取的结构保护，未知内容返回空映射后由字段状态解释，不能据此生成通过。
def _object(value):
    return value if isinstance(value, dict) else {}


# 每个展示值同时带known／unregistered／unparsed／not_applicable及原因，None不等同于0或未发现。
def _field(value=None, state="known", reason=""):
    return {"value": str(value) if value is not None else None, "state": state, "reason": reason}


# 实际值缺失保持unregistered，不用默认版本或当前机器环境补造历史事实。
def _known(value, reason, *, absent="原始材料未登记该字段。"):
    return _field(value, "known", reason) if value is not None and value != "" else _field(None, "unregistered", absent)


# 批次展示ID由明确来源关系派生，不是创建新的Run／Evaluation身份。
def _id(*parts):
    return "inspection_" + sha256("\0".join(str(part) for part in parts).encode("utf-8")).hexdigest()[:24]


# 本次投影缓存按根目录与source_id隔离，并保留来源核验失败；不把旧缓存永久当当前原件可用。
def _source(root, source_id, cache):
    key = ("history-presentation-source", str(Path(root).resolve()), source_id)
    if key not in cache:
        try:
            definition, _, payload = _verified(Path(root), source_id)
            cache[key] = (definition, payload, None)
        except (HistoryError, OSError) as exc:
            cache[key] = ({}, {}, getattr(exc, "message", "来源原件目前不可读取。"))
    return cache[key]


# 只接包内真实JSON对象，缺文件或解析不了分别标状态，不从报告措辞猜字段。
def _read(payload, name):
    if name not in payload:
        return {}, "missing", "原件中未找到 " + name + "。"
    try:
        value = _json(payload[name])
        if not isinstance(value, dict):
            return {}, "unparsed", "原件JSON不是对象，未作字段推断。"
        return value, "known", "已读取原始 " + name + "。"
    except HistoryError:
        return {}, "unparsed", "原件JSON无法按受支持结构解析，未作字段推断。"


# 只在声明的观察目录里取最早started_at；这不是完整执行起点或报告生成时间。
def _earliest_observation(payload, prefixes):
    times = []
    for name, raw in payload.items():
        if not name.endswith("/observation.json") or not any(name.startswith(prefix) for prefix in prefixes):
            continue
        try:
            value = _object(_json(raw)).get("started_at")
            if isinstance(value, str):
                times.append((datetime.fromisoformat(value.replace("Z", "+00:00")), value))
        except (HistoryError, ValueError, TypeError):
            continue
    return min(times)[1] if times else None


# 每例只读自己的scope／profile／工具基线，不借F样例复制的旧基线来补当前绑定。
# 自建样例无产品发行版时明确not_applicable，源码／工具SHA另列；原件不符则展示不可解析。
def _lab_fields(payload, prefix, *, session, error=None):
    """Use each case's current original/scope, never its copied retest baseline."""
    target_version = _field(None, "not_applicable", "这是自建受控方法样例，没有独立产品发布版本；源码／工具基线另列。")
    if error:
        unavailable = _field(None, "unparsed", "来源完整性核对未通过，未从声明补字段：" + error)
        return {"target_version": target_version, "baseline": dict(unavailable), "scope": dict(unavailable), "profile": dict(unavailable)}
    scope_name = prefix + "original/scope.json"
    scope, scope_state, scope_reason = _read(payload, scope_name)
    profile_name = prefix + "original/inputs/profile.json"
    profile, profile_state, profile_reason = _read(payload, profile_name)
    baseline_name = prefix + "original/inputs/" + ("source-baseline.json" if session else "tool-baseline.json")
    baseline, baseline_state, baseline_reason = _read(payload, baseline_name)
    if scope_state != "known":
        scope_field = _field(None, scope_state, scope_reason)
    else:
        parts = ["受控靶场范围", "方法 " + METHODS.get(scope.get("method_id"), "原件未登记可读方法名称")]
        if session and scope.get("ttl_seconds") is not None:
            parts.append("会话期限 " + str(scope["ttl_seconds"]) + " 秒")
        if not session and scope.get("formal_request_limit") is not None:
            parts.append("每样例正式请求上限 " + str(scope["formal_request_limit"]))
        scope_field = _field("；".join(parts), "known", "已解析当前样例的原始 scope.json；它是实验采集范围，不是平台原生 Scope。")
    if profile_state != "known":
        profile_field = _field(None, profile_state, profile_reason)
    elif not scope.get("profile_sha256"):
        profile_field = _field(None, "unregistered", "profile.json存在，但scope未登记绑定摘要，未将其声明为已绑定配置。")
    elif sha256(payload[profile_name]).hexdigest() != scope["profile_sha256"]:
        profile_field = _field(None, "unparsed", "profile.json与scope中登记的配置摘要不一致。")
    else:
        profile_field = _field(profile.get("profile_id") or profile.get("schema"), "known", "原始 profile.json 与 scope.profile_sha256 一致；仅适用于该受控方法范围。")
    baseline_digest = scope.get("source_baseline_sha256")
    if baseline_state != "known":
        baseline_field = _field(None, baseline_state, baseline_reason)
    elif not baseline_digest:
        baseline_field = _field(None, "unregistered", "基线原件存在，但scope未登记源码／工具基线摘要。")
    elif sha256(payload[baseline_name]).hexdigest() != baseline_digest:
        baseline_field = _field(None, "unparsed", "基线原件与scope中登记的源码／工具摘要不一致。")
    else:
        version = baseline.get("version") or baseline.get("tool_version")
        value = (str(version) + " · " if version else "") + "SHA256 " + baseline_digest
        baseline_field = _field(value, "known", "已解析原始基线文件并核对scope绑定摘要；这是源码／工具基线，不是客户目标产品版本。")
    return {"target_version": target_version, "baseline": baseline_field, "scope": scope_field, "profile": profile_field}


# 原生历史从已绑定report_context取Scope／快照／环境，不把登记版本摘要改成产品发行号。
def _d4_fields(details):
    context = _object(details.get("report_context"))
    target, run = _object(context.get("target")), _object(context.get("run"))
    return {
        "target_version": _known(target.get("revision_digest"), "原生Run目标登记快照的版本摘要；未补造产品发行号。"),
        "baseline": _known(target.get("snapshot_id"), "原生Run绑定的目标快照ID。"),
        "scope": _known(run.get("scope_id"), "原生Run记录的Scope引用。"),
        "profile": _known(target.get("profile"), "原生Run目标快照中的具名profile。"),
    }


# 依赖清单快照与产品版本分开，历史外部分析缺原生Scope／统一profile时如实未登记。
def _d6_fields(details):
    metadata = _object(details.get("original_metadata"))
    snapshot = metadata.get("snapshot_ref")
    return {
        "target_version": _known(snapshot, "依赖清单对应的原始源码快照引用；不是产品发行版本。"),
        "baseline": _known(snapshot, "本次组件清单的原始快照；公告范围匹配不证明运行时可利用性。"),
        "scope": _field(None, "unregistered", "这是历史外部依赖分析，未登记平台原生Scope；范围是该批次165条组件记录。"),
        "profile": _field(None, "unregistered", "该外部分析原件未登记统一运行profile；分析方法和工具版本另保留在来源信息。"),
    }


# 按具名历史方法解释目标与证据等级，新项目交付先读实际delivery身份，不落入旧InvenTree专用分支。
# 受控四例属于同一方法采集集合；来源后来不可用仍保留同一历史inspection身份，另标可用性。
def presentation_for(root: Path, record: dict, cache: dict | None = None) -> dict:
    """Return a display-only projection; callers pass the full persisted record."""
    cache = {} if cache is None else cache
    details = _object(record.get("details"))
    item = _object(details.get("source_item"))
    method_id = record.get("method")
    method = METHODS.get(method_id, "历史检查")
    target = str(record.get("target") or "")
    source_id = str(record.get("source_id") or "")
    sample_label = None
    batch_time = record.get("executed_at")
    batch_source = "原始记录的执行开始时刻。"
    if method_id in {"upstream-pytest", "project-dependency-advisory"}:
        # The frozen delivery owns the project identity; a new project must not
        # fall through the historical InvenTree-specific method projections.
        stored_delivery = _object(details.get("delivery"))
        definition, payload, source_error = _source(root, source_id, cache)
        current_delivery = _read(payload, "delivery.json")[0] if not source_error else {}
        delivery = current_delivery or stored_delivery
        project = _object(delivery.get("target"))
        project_name = str(project.get("title") or "未登记项目名称")
        project_key = _id("project-check-target", project.get("repository"), project.get("id") or target)
        source_round = "D13"
        inspection_id = _id(method_id, target, stored_delivery.get("batch_id") or record.get("id"))
        batch_source = "delivery.json.started_at；外部执行采集起点，来源导入不创建或重跑任务。"
        if source_error or not current_delivery:
            fields = {key: _field(None, "unparsed", source_error or "项目交付原件不可读取，未推断当前字段。")
                      for key in ("target_version", "baseline", "scope", "profile")}
        else:
            batch_time = current_delivery.get("started_at")
            scope = str(project.get("repository")) + " · 子目录 " + (project.get("subdirectory") or ".")
            fields = {
                "target_version": _known(project.get("revision"), "冻结delivery.json中登记的上游源码修订。"),
                "baseline": _known(project.get("source_sha256"), "冻结delivery.json中绑定的源码原件SHA256；不是正式能力凭证。"),
                "scope": _field(scope, "known", "外部交付登记的仓库及子目录范围；不是平台原生Scope。"),
                "profile": _field(None, "unregistered", "外部交付未登记平台原生执行profile；执行方法及生产者原件另保留。"),
            }
        evidence_grade = ("上游测试执行观察 · 外部结果投影 · 无正式质量判定 · 未经独立复核"
                          if method_id == "upstream-pytest" else
                          "依赖公告匹配 · 外部结果投影 · 未确认运行时可利用性 · 未经独立复核")
    elif method_id in {"d4:pytest", "d4:openapi", "d4:flow"}:
        project_key, project_name = (("paperless", "Paperless-ngx") if "paperless" in target.casefold() else ("inventree", "InvenTree"))
        source_round = "D4"
        inspection_id = _id(method_id, target, record.get("native_run_id") or record.get("id"))
        fields = _d4_fields(details)
        evidence_grade = "历史原生Run观察 · 未作正式质量判定 · 未经独立复核"
    elif method_id == "pypi-advisory-range":
        project_key, project_name, source_round = "inventree", "InvenTree", "D6"
        inspection_id = _id(method_id, target, details.get("source_batch_id") or record.get("id"))
        fields = _d6_fields(details)
        evidence_grade = "依赖公告版本范围匹配 · 未确认运行时可利用性 · 未经独立复核"
    elif method_id in {"d7-sqli-boolean-sqlite-v1", "d8-server-session-logout-v1"}:
        session = method_id == "d8-server-session-logout-v1"
        project_key, project_name, source_round = ("session-lab", "会话合成靶场", "D8") if session else ("sqlite-lab", "SQLi 合成靶场", "D7")
        sample_label = SAMPLE_LABELS.get(item.get("sample_id"), "未登记样例类型")
        definition, payload, source_error = _source(root, source_id, cache)
        if session:
            analysis_id = str(item.get("analysis_id") or details.get("source_batch_id") or "")
            prefix = "original/sources/d8/" + analysis_id + "/"
            summary = _read(payload, "result.json")[0]
            members = [entry for entry in summary.get("sources", []) if isinstance(entry, dict) and entry.get("kind") == "d8"]
            # All four original collection archives form the declared suite.  A
            # per-case analysis_id is intentionally not the inspection key.
            # The frozen catalogue source binds this suite. Keep its identity
            # stable if its bytes later become unavailable; availability is a
            # separate evidence state, never a new historical inspection.
            inspection_id = _id(method_id, target, source_id, "session-four-case-collection")
            prefixes = ["original/sources/d8/" + str(entry.get("analysis_id")) + "/original/http/" for entry in members]
            batch_time = _earliest_observation(payload, prefixes) if prefixes else None
            batch_source = "同一冻结四样例集合；时刻取四份当前样例HTTP观察中最早started_at，不代表完整运行起点或报告生成时刻。"
        else:
            prefix = "original/sources/legacy/original/sources/d7/cases/" + str(item.get("sample_id") or "") + "/"
            suite_name = "original/sources/legacy/original/sources/d7/result.json"
            suite, _, _ = _read(payload, suite_name)
            batch_time = suite.get("collection_started_at")
            inspection_id = _id(method_id, target, source_id, suite_name)
            batch_source = "原件未单列统一批次号；依同方法、同目标四样例汇总及真实collection_started_at固定展示批次，不是新Run。"
        fields = _lab_fields(payload, prefix, session=session, error=source_error)
        evidence_grade = ("本地会话失效方法自测 · 仅本地Windows限定配置的四样例范围 · 未经独立复核" if session else
                          "SQL注入布尔型方法自测 · 仅SQLite单输入点受控四样例范围 · 未经独立复核")
    else:
        project_key, project_name, source_round = "unclassified", "未归类对象", None
        inspection_id = _id(method_id, target, record.get("id"))
        fields = {key: _field(None, "unparsed", "该历史方法尚无客户展示字段适配器，未推断原件。") for key in ("target_version", "baseline", "scope", "profile")}
        evidence_grade = "历史材料 · 覆盖范围尚未解析 · 未经独立复核"
    inspection_title = project_name + " · " + method
    return {
        "title": inspection_title + (" · " + sample_label if sample_label else ""),
        "method": method, "method_id": method_id, "target": target,
        "project_key": project_key, "project_name": project_name,
        "inspection_id": inspection_id, "inspection_title": inspection_title,
        "sample_label": sample_label, "evidence_grade": evidence_grade,
        "fields": fields, "source_round": source_round,
        "batch_time": batch_time, "batch_source": batch_source,
    }


# 只新增presentation字段副本，不改原记录title、verdict或原始执行时间。
def present_record(root: Path, record: dict, cache: dict | None = None) -> dict:
    return dict(record) | {"presentation": presentation_for(root, record, cache)}


# 展示名与来源原名分开保留，客户称谓变清楚不等于材料新增执行或独立复核。
def present_source(source: dict) -> dict:
    source_id = str(source.get("id") or "")
    if source.get("format") == "project_checks":
        title = source.get("title") or "项目外部检查材料"
        description = source.get("description") or "冻结外部结果与原件投影；来源导入不创建原生Run或正式判定。"
    elif source_id.startswith("d4-"):
        project = "Paperless-ngx" if "paperless" in source_id else "InvenTree"
        method = next((label for token, label in (("pytest", "指定测试用例检查"), ("openapi", "接口契约检查"), ("flow", "业务流程检查")) if token in source_id), "历史运行")
        title = project + " · " + method + "材料"
        description = "历史原生运行报告与证据；保留原始运行、目标版本及来源信息，未经独立复核。"
    elif source_id == "security-d6-d7-d8-20261026":
        title = "依赖分析与受控靶场检查材料 · 2026-10-26"
        description = "已完成的依赖分析与两种具名受控方法历史材料；不代表通用安全能力或新执行。"
    else:
        title, description = "历史来源材料", "原始名称与来源标识保留在来源信息中。"
    return dict(source) | {"display_title": title, "display_description": description}


# 仅映射已知历史名称到display_name，不把展示修订回写资产登记。
def present_subject(subject: dict) -> dict:
    return dict(subject) | {"display_name": SUBJECT_NAMES.get(subject.get("name"), subject.get("name"))}
