"""Finite external security-result projection and self-contained evidence ZIP.

This module does not query OSV, match versions, install packages, access targets,
write platform entities or turn an external analysis into a native Run/Evaluation.
The producer owns matching facts; this layer checks references and delivery bytes.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import hashlib
import html
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import stat
from urllib.parse import quote, unquote
import zipfile

CONCLUSIONS = ("命中", "未命中", "无法判定", "未执行")
_HASH = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_MAX_LOCAL_FILE = 16 * 1024 * 1024  # Local artifact read bound, not an HTTP allowance.


class ReportingError(ValueError):
    pass


def _require(condition, code):
    if not condition:
        raise ReportingError(code)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _json(raw):
    def pairs(values):
        result = {}
        for key, value in values:
            _require(key not in result, "DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ReportingError("NONFINITE_JSON")))


def _encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")


def _plain(path, *, directory=False):
    path = Path(path).absolute()
    for part in (path, *path.parents):
        info = part.lstat()
        _require(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 1024,
                 "LINK_OR_REPARSE_DENIED")
    info = path.stat()
    _require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
             "ORDINARY_DIRECTORY_REQUIRED" if directory else "ORDINARY_FILE_REQUIRED")
    if not directory:
        _require(info.st_size <= _MAX_LOCAL_FILE, "LOCAL_ARTIFACT_SIZE_LIMIT")
    return path


def _relative(value):
    _require(type(value) is str and bool(value) and "\\" not in value and ":" not in value and "%" not in value
             and not value.startswith("/") and not any(ord(char) < 32 or ord(char) == 127 for char in value),
             "RELATIVE_REFERENCE_REQUIRED")
    _require(all(part not in {"", ".", ".."} for part in value.split("/")), "REFERENCE_ESCAPE_DENIED")
    _require(all(not part.endswith((".", " ")) and not any(char in '<>"|?*' for char in part)
                 for part in value.split("/")), "NONPORTABLE_REFERENCE_DENIED")
    _require(str(PurePosixPath(value)) == value, "CANONICAL_REFERENCE_REQUIRED")
    return value


def _write_new(path, raw):
    with Path(path).open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def _escape(value):
    if value is None:
        return "未知"
    if type(value) in {dict, list}:
        value = json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False)
    value = " ".join(str(value).split())
    value = html.escape(value, quote=True)
    return re.sub(r"([\\`*_{}\[\]()#+.!|>\-])", r"\\\1", value)


def _link(label, path):
    return "[" + _escape(label) + "](./" + quote(_relative(path), safe="/-._~") + ")"


def _count(value):
    return str(value) if type(value) is int and value >= 0 else "未知"


def _stamp(value):
    _require(type(value) is str, "TIMESTAMP_REQUIRED")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    _require(parsed.tzinfo is not None, "TIMEZONE_REQUIRED")
    return parsed


def _reference(ref, *, source=False):
    _require(type(ref) is dict, "SOURCE_REFERENCE_REQUIRED")
    path = _relative(ref.get("path"))
    if source:
        _require(path.startswith("input/"), "INPUT_SOURCE_REFERENCE_REQUIRED")
        _require(type(ref.get("sha256")) is str and bool(_HASH.fullmatch(ref["sha256"])), "SOURCE_DIGEST_REQUIRED")
    elif ref.get("sha256") is not None:
        _require(type(ref["sha256"]) is str and bool(_HASH.fullmatch(ref["sha256"])), "SOURCE_DIGEST_INVALID")
    if "line" in ref:
        _require(type(ref["line"]) is int and ref["line"] >= 1, "SOURCE_LINE_INVALID")
    return path


def _validate(result):
    _require(type(result) is dict and result.get("schema") == "d6-advisory-analysis/v1"
             and result.get("kind") in {"calibration", "analysis", "boundary"}, "ANALYSIS_SCHEMA_REQUIRED")
    for key in ("analysis_id", "tool_version", "project_ref", "snapshot_ref"):
        _require(type(result.get(key)) is str and bool(result[key]), "ANALYSIS_BINDING_REQUIRED")
    _stamp(result.get("started_at")); _stamp(result.get("finished_at"))
    elapsed = result.get("elapsed_seconds")
    _require(type(elapsed) in {int, float} and math.isfinite(elapsed) and elapsed >= 0, "ELAPSED_INVALID")
    _require(result.get("batch_state") in {"completed", "blocked", "timebox_exhausted"}, "BATCH_STATE_INVALID")
    _require(result.get("native_platform_run") is False and result.get("independently_reviewed") is False
             and type(result.get("target_access_count")) is int and result["target_access_count"] == 0
             and type(result.get("responsibility_retained")) is bool, "EXTERNAL_ANALYSIS_BOUNDARY_REQUIRED")
    components = result.get("components")
    _require(type(components) is list, "COMPONENTS_REQUIRED")
    ids, counts, references = set(), Counter(), []
    for component in components:
        _require(type(component) is dict, "COMPONENT_INVALID")
        identifier = _relative(component.get("component_id"))
        _require("/" not in identifier and identifier.casefold() not in ids, "COMPONENT_ID_INVALID_OR_DUPLICATE")
        ids.add(identifier.casefold())
        conclusion = component.get("conclusion")
        _require(conclusion in CONCLUSIONS, "SECURITY_CONCLUSION_INVALID")
        if conclusion == "未命中":
            _require(component.get("query_complete") is True, "NO_HIT_REQUIRES_COMPLETE_QUERY_FACT")
        counts[conclusion] += 1
        refs, advisories = component.get("source_refs", []), component.get("advisories", [])
        _require(type(refs) is list and type(advisories) is list, "COMPONENT_REFERENCES_INVALID")
        for ref in refs:
            _reference(ref, source=True); references.append(ref)
        definite = False
        for advisory in advisories:
            _require(type(advisory) is dict and type(advisory.get("id")) is str, "ADVISORY_INVALID")
            record = _relative(advisory.get("record_ref"))
            _require(record.startswith("advisories/") and record.endswith(".json"), "EXTRACTED_RECORD_REFERENCE_INVALID")
            references.append({"path": record})
            evaluation, raw_refs = advisory.get("evaluation"), advisory.get("source_refs")
            _require(type(evaluation) is dict and evaluation.get("status") in {"match", "excluded", "undetermined", "withdrawn"}
                     and type(raw_refs) is list and bool(raw_refs), "ADVISORY_EVIDENCE_REQUIRED")
            for ref in raw_refs:
                path = _reference(ref)
                _require(path.startswith("queries/") and type(ref.get("sha256")) is str
                         and bool(_HASH.fullmatch(ref["sha256"])) and type(ref.get("pointer")) is str
                         and (not ref["pointer"] or ref["pointer"].startswith("/")), "RAW_ADVISORY_REFERENCE_REQUIRED")
                _stamp(ref.get("queried_at"))
                references.append(ref)
            if evaluation["status"] == "match":
                _require(bool(evaluation.get("affected_evidence")), "MATCH_AFFECTED_EVIDENCE_REQUIRED")
                definite = True
        if conclusion == "命中":
            _require(bool(refs) and definite, "MATCH_SOURCE_EVIDENCE_REQUIRED")
    coverage = result.get("coverage")
    _require(type(coverage) is dict and type(coverage.get("conclusion_counts")) is dict
             and all(type(value) is int and value >= 0 for value in coverage["conclusion_counts"].values())
             and coverage["conclusion_counts"] == {key: counts[key] for key in CONCLUSIONS},
             "CONCLUSION_COUNTS_MISMATCH")
    _require(type(coverage.get("selected_components")) is int and coverage["selected_components"] == len(components),
             "SELECTED_DENOMINATOR_MISMATCH")
    executed = coverage.get("executed_components")
    _require(type(executed) is int and 0 <= executed <= len(components), "EXECUTED_DENOMINATOR_INVALID")
    for key in ("inventory_components", "N", "unselected_components"):
        value = coverage.get(key)
        _require(value is None or type(value) is int and value >= 0, "INVENTORY_DENOMINATOR_INVALID")
    exchanges = result.get("network_exchanges", [])
    _require(type(exchanges) is list, "EXCHANGES_INVALID")
    _require(type(result.get("source_failures")) is list, "SOURCE_FAILURE_FACTS_REQUIRED")
    _require(not result["source_failures"] or result["batch_state"] != "completed", "SOURCE_FAILURE_CANNOT_COMPLETE_BATCH")
    retained = result["responsibility_retained"]
    for exchange in exchanges:
        _require(type(exchange) is dict and type(exchange.get("helper")) is dict, "HELPER_FACTS_REQUIRED")
        if exchange["helper"].get("exit_confirmed") is not True:
            retained = True
        identifier, label = _relative(exchange.get("component_id")), _relative(exchange.get("label"))
        body = _relative(exchange.get("body_ref"))
        _require("/" not in identifier and "/" not in label and body in {"response.raw", "response-unconfirmed-snapshot.raw"}, "EXCHANGE_NAMESPACE_INVALID")
        _require(identifier.casefold() in ids, "EXCHANGE_COMPONENT_NOT_SELECTED")
        prefix = "queries/" + identifier + "/" + label + "/"
        references.extend({"path": prefix + name} for name in ("request.json", "response.json", body))
    retest = result.get("retest")
    if retest is not None:
        _require(type(retest) is dict, "RETEST_INVALID")
        ref, sha = retest.get("baseline_result_ref"), retest.get("baseline_result_sha256")
        _relative(ref)
        _require(type(sha) is str and bool(_HASH.fullmatch(sha)), "RETEST_BASELINE_DIGEST_REQUIRED")
        references.append({"path": ref, "sha256": sha})
    return references, retained


def _source_display(ref, label):
    suffix = []
    if ref.get("line") is not None:
        suffix.append("行 " + str(ref["line"]))
    labels = {"locator": "字段定位", "pointer": "响应内定位", "queried_at": "查询开始", "response_finished_at": "响应结束", "sha256": "原件摘要"}
    for key in labels:
        if ref.get(key) is not None:
            suffix.append(labels[key] + "=" + _escape(ref[key]))
    return _link(label, ref["path"]) + ("；" + "；".join(suffix) if suffix else "")


def _reason_text(reasons):
    labels = {"ACTIVE_ADVISORY_MATCH": "精确版本命中公告范围",
              "VERSION_IN_AFFECTED_MEMBERSHIP": "精确版本命中公告范围",
              "NO_ACTIVE_ADVISORY_MATCH_IN_COMPLETE_QUERY": "完整查询未命中有效公告",
              "VERSION_FORMAT_UNSUPPORTED": "原版本格式超出本轮支持",
              "COMPONENT_VERSION_UNSUPPORTED": "原版本格式超出本轮支持"}
    messages = []
    for item in reasons if type(reasons) is list else []:
        code = item if type(item) is str else item.get("reason") if type(item) is dict else None
        message = labels.get(code) if type(code) is str else None
        if message is None and type(code) is str and code.startswith("SOURCE"):
            message = "来源不完整"
        message = message or "事实不足，详见结构化原因"
        if message not in messages:
            messages.append(message)
    return "；".join(messages) or "事实不足，详见结构化原因"


def _release_text(value):
    if type(value) in {list, tuple} and value and all(type(part) is int and part >= 0 for part in value):
        return ".".join(str(part) for part in value)
    return None


def _range_summary(evaluation):
    """Describe only already-recorded matching positions; never rematch a version."""
    intervals, versions, unknown, other_versions = [], [], False, False
    for record in evaluation.get("affected_evidence", []):
        if type(record) is not dict:
            unknown = True
            continue
        values = record.get("versions", [])
        for index in record.get("version_matches", []):
            if (type(index) is int and type(values) is list and 0 <= index < len(values)
                    and type(values[index]) is str and re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", values[index])):
                if values[index] not in versions:
                    versions.append(values[index])
            else:
                unknown = True
        other_versions = other_versions or bool(record.get("uninterpreted_versions"))
        for finding in record.get("range_evaluations", []):
            if type(finding) is not dict or finding.get("status") == "undetermined":
                unknown = True
                continue
            choices = finding.get("intervals", [])
            for index in finding.get("matching_intervals", []):
                if type(index) is not int or type(choices) is not list or not 0 <= index < len(choices) or type(choices[index]) is not dict:
                    unknown = True
                    continue
                interval = choices[index]
                low, high = interval.get("lower"), interval.get("upper")
                lower, upper = _release_text(low), _release_text(high)
                if (low is not None and lower is None) or (high is not None and upper is None):
                    unknown = True
                    continue
                text = ("(" if low is None else "[") + (lower or "无下界") + ", " + (upper or "无上界")
                text += "]" if high is not None and interval.get("upper_inclusive") is True else ")"
                if text not in intervals:
                    intervals.append(text)
    parts = []
    if intervals:
        parts.append("已记录的匹配区间：" + "、".join(intervals))
    if versions:
        parts.append("明确受影响版本：" + "、".join(versions))
    if unknown or evaluation.get("status") == "undetermined":
        parts.append("存在无法解释的范围或字段；不能据此改为命中或未命中")
    if other_versions:
        parts.append("其他未解释的版本条目保留在完整原字段中")
    if not parts:
        parts.append("本次未记录匹配区间或明确枚举命中；完整排除依据或缺口见原字段")
    return "；".join(parts)


def _limits_text(limits):
    limits = limits if type(limits) is dict else {}
    total = limits.get("total_seconds")
    seconds = str(total) if type(total) in {int, float} and math.isfinite(total) and total > 0 else "未知"
    return "组件上限 " + _count(limits.get("component_limit")) + "；总时限 " + seconds + " 秒；完整限制及未执行范围见结构化事实。"


def _render(result, baseline_raw, generated_at, retained):
    coverage = result["coverage"]
    kind = {"calibration": "固定前置校准", "analysis": "提交清单分析", "boundary": "指定公告边界复测"}[result["kind"]]
    counts = coverage["conclusion_counts"]
    lines = ["# 依赖已知公告匹配 · " + _escape(result["project_ref"]), "",
             "自测，未经独立复核。外部安全分析批次，非原生平台 Run；不生成正式 Evaluation、Publication、AVR/CAT。", "",
             "查什么：" + kind + "；只检查提交清单中选定的 PyPI 精确版本与本次保存的 OSV 公告。",
             "查出什么：" + " / ".join(key + " " + str(counts[key]) for key in CONCLUSIONS)
             + "；批次状态 " + _escape("blocked" if retained else result["batch_state"]) + "。",
             "没查什么：实际部署、可达性、可利用性、恶意包、完整依赖图，以及 PyPI 之外的生态；未支持版本格式或范围仍保留无法判定。", "",
             "## 范围与分母", "",
             "输入快照：" + _escape(result["snapshot_ref"]) + "；分析批次：" + _escape(result["analysis_id"]) + "。",
             "本次清单组件总数 N：" + _count(coverage.get("N")) + "；清单组件项：" + _count(coverage.get("inventory_components"))
             + "；本批选定 " + str(coverage["selected_components"]) + " / 已执行 " + str(coverage["executed_components"])
             + "；本批未选 " + _count(coverage.get("unselected_components")) + "。",
             "项目完整依赖图总数未知；上述分母只对应本次提交输入，不补全传递依赖。未选组件不伪造为本批新四值记录。",
             "组件项与公告条目分别计数，不与 JUnit、HTTP 操作或流程步骤相加。命中不等于可利用；未命中不等于安全。",
             "公告条目：" + str(sum(len(c.get("advisories", [])) for c in result["components"])) + "（候选记录数，不冒充去重漏洞数）。", "",
             "分析开始 " + _escape(result["started_at"]) + " · 结束 " + _escape(result["finished_at"])
             + " · 机器耗时 " + _escape(result["elapsed_seconds"]) + " 秒。", "",
             "## 逐项结果", "", "| 组件 | 清单版本 | 结论 | 理由 | 输入与版本位置 |", "| --- | --- | --- | --- | --- |"]
    for c in result["components"]:
        source = "；".join(_source_display(ref, "输入原件") for ref in c.get("source_refs", [])) or "未提供可核输入来源"
        lines.append("| " + _escape(c.get("original_name") or c.get("name")) + " | " + _escape(c.get("version"))
                     + " | " + c["conclusion"] + " | " + _escape(_reason_text(c.get("reasons", []))) + " | " + source + " |")
    lines.extend(["", "固定四值：命中 / 未命中 / 无法判定 / 未执行。", "", "## 公告依据与抓取时间", ""])
    for c in result["components"]:
        lines.append("### " + _escape(c.get("name") or c.get("component_id")))
        for a in c.get("advisories", []):
            lines.append("- " + _escape(a["id"]) + "；匹配器事实 " + _escape(a["evaluation"]["status"])
                         + "；" + _link("提取的公告字段（派生件，非原始响应）", a["record_ref"]))
            lines.append("  受影响依据摘要：" + _escape(_range_summary(a["evaluation"])))
            lines.extend("  - " + _source_display(ref, "公告源原始响应") for ref in a["source_refs"])
        if not c.get("advisories"):
            lines.append("未登记公告候选；是否完成查询仍以原查询和逐项缺口为准。")
    lines.extend(["", "## 查询原件与来源缺口", ""])
    for exchange in result.get("network_exchanges", []):
        prefix = "queries/" + exchange["component_id"] + "/" + exchange["label"] + "/"
        lines.append("- " + _escape(exchange["component_id"] + "/" + exchange["label"]) + "："
                     + _link("请求", prefix + "request.json") + " · " + _link("响应原字节或有界快照", prefix + exchange["body_ref"])
                     + " · " + _link("时间、状态、摘要和 helper 退出事实", prefix + "response.json"))
    retest = result.get("retest")
    retest_text = (_link("原基线分析结果", retest["baseline_result_ref"]) + "；" + _escape(retest)) if retest else "未绑定复测对象；独立分析不冒称首次项目运行。"
    lines.extend(["", "来源失败与缺口：" + _escape(result.get("source_failures", [])) + "。",
                  "本轮限制：" + _escape(_limits_text(result.get("limits"))),
                  "原公告的 published/modified 不是抓取时间；原字节 SHA256 与时间见逐项来源。保存的是响应集合，不是原子全库快照。", "",
                  "## 复测", "", retest_text, "",
                  "## 交付与收尾", "",
                  "责任保留：" + ("是；helper 未确认退出，当前不生成 ZIP，不把可变响应流当成固定交付。" if retained else "否；原 helper 退出事实按查询元数据核对。"),
                  "未安装或导入被测依赖，未创建目标服务、VM 或数据库。目标访问计数 0 是本工具执行接线事实，不是整机流量审计。",
                  "人工主动工时未由本模块采集，未知不填 0，不从机器耗时倒推。",
                  _link("全部结构化事实", "result.json") + " · " + _link("冻结工具基线", "tool-baseline.json")
                  + " · " + _link("批准原件", "approval.json"), "",
                  "工具 " + _escape(result["tool_version"]) + " · 安全旁页 v1 · 生成于 " + _escape(generated_at) + "（UTC）。",
                  "工具基线文件摘要（SHA256）：" + _sha(baseline_raw) + "。生成/打包时间不代表重新查询；查询时间见原件。", ""])
    return "\n".join(lines).encode("utf-8")


def _files(folder):
    result, folded = {}, set()
    for base, dirs, names in os.walk(folder, followlinks=False):
        for name in dirs:
            _plain(Path(base) / name, directory=True)
        for name in names:
            path = _plain(Path(base) / name)
            relative = _relative(path.relative_to(folder).as_posix())
            _require(relative.casefold() not in folded, "CASE_COLLISION_DENIED")
            folded.add(relative.casefold())
            result[relative] = {"sha256": _sha(path.read_bytes()), "size_bytes": path.stat().st_size}
    return result


def _check_refs(folder, references):
    for ref in references:
        path = _plain(folder / _relative(ref["path"]))
        if ref.get("sha256") is not None:
            _require(_sha(path.read_bytes()) == ref["sha256"], "SOURCE_DIGEST_MISMATCH")


def _check_extractions(folder, result):
    """Verify extraction provenance, without repeating version-match semantics."""
    cache = {}
    for component in result["components"]:
        for item in component.get("advisories", []):
            wrapper = _json(_plain(folder / item["record_ref"]).read_bytes())
            _require(type(wrapper) is dict and wrapper.get("schema") == "d6-extracted-advisory/v1"
                     and wrapper.get("extracted_not_original_response") is True
                     and type(wrapper.get("advisory")) is dict and wrapper["advisory"].get("id") == item["id"]
                     and wrapper.get("source_refs") == item["source_refs"], "EXTRACTED_RECORD_BINDING_MISMATCH")
            for ref in item["source_refs"]:
                if ref["path"] not in cache:
                    cache[ref["path"]] = _json(_plain(folder / ref["path"]).read_bytes())
                original = cache[ref["path"]]
                pointer = ref["pointer"]
                if pointer:
                    match = re.fullmatch(r"/vulns/(0|[1-9][0-9]*)", pointer)
                    _require(match is not None and type(original) is dict and type(original.get("vulns")) is list,
                             "ADVISORY_SOURCE_POINTER_INVALID")
                    index = int(match[1])
                    _require(index < len(original["vulns"]), "ADVISORY_SOURCE_POINTER_INVALID")
                    original = original["vulns"][index]
                _require(original == wrapper["advisory"], "EXTRACTION_DIFFERS_FROM_ORIGINAL")


def finalize_bundle(folder, result, baseline_raw):
    """Write once and verify a ZIP, or preserve blocked facts without reading live streams.

    A completed ZIP describes evidence delivery, not a passing security conclusion.
    Any unconfirmed helper independently prevents packaging, even if a caller sets
    responsibility_retained false. No raw tree enumeration occurs on that branch.
    """
    folder = _plain(folder, directory=True)
    _require(type(baseline_raw) is bytes and type(_json(baseline_raw)) is dict, "BASELINE_BYTES_REQUIRED")
    references, retained = _validate(result)
    for name in ("result.json", "report.md", "bundle-manifest.json", "bundling-blocked.json"):
        _require(not (folder / name).exists() and not (folder / name).is_symlink(), "OUTPUT_ALREADY_EXISTS")
    baseline_path = folder / "tool-baseline.json"
    if baseline_path.exists() or baseline_path.is_symlink():
        _require(_plain(baseline_path).read_bytes() == baseline_raw, "BASELINE_BYTES_CHANGED")
    else:
        _write_new(baseline_path, baseline_raw)
    projected = dict(result)
    if retained:
        projected.update(batch_state="blocked", responsibility_retained=True)
    generated_at = datetime.now(timezone.utc).isoformat()
    report = _render(projected, baseline_raw, generated_at, retained)
    if not retained:
        _check_refs(folder, references)
        _check_extractions(folder, result)
        _plain(folder / "approval.json")
    _write_new(folder / "result.json", _encoded(projected))
    _write_new(folder / "report.md", report)
    export = {"schema": "d6-advisory-export/v1", "analysis_id": result["analysis_id"],
              "batch_state": projected["batch_state"], "path": None, "sha256": None,
              "bundle_manifest_sha256": None, "result_ref": folder.name + "/result.json",
              "delivery_complete": False, "responsibility_retained": retained}
    if retained:
        _write_new(folder / "bundling-blocked.json", _encoded(export | {"reason": "OWN_RPC_HELPER_EXIT_UNCONFIRMED"}))
        return export
    entries = _files(folder)
    manifest_raw = _encoded({"schema": "d6-security-evidence-manifest/v1", "analysis_id": result["analysis_id"], "files": entries})
    _write_new(folder / "bundle-manifest.json", manifest_raw)
    destination = folder.parent / (folder.name + ".zip")
    with destination.open("xb") as stream:
        with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
            for path in sorted([*entries, "bundle-manifest.json"]):
                archive.write(_plain(folder / path), path)
        stream.flush(); os.fsync(stream.fileno())
    with zipfile.ZipFile(destination) as archive:
        _require(len(archive.namelist()) == len(set(archive.namelist())) == len(entries) + 1
                 and set(archive.namelist()) == set(entries) | {"bundle-manifest.json"}, "ZIP_MEMBER_SET_MISMATCH")
        _require(archive.read("bundle-manifest.json") == manifest_raw, "ZIP_MANIFEST_CHANGED")
        for path, expected in entries.items():
            raw = archive.read(path)
            _require(len(raw) == expected["size_bytes"] and _sha(raw) == expected["sha256"], "ZIP_MEMBER_CHANGED")
        for target in re.findall(r"\]\(([^\s)]+)\)", archive.read("report.md").decode("utf-8")):
            _require(target.startswith("./"), "REPORT_EXTERNAL_LINK_DENIED")
            path = _relative(unquote(target[2:]))
            _require(path in entries, "REPORT_LINK_TARGET_MISSING")
        _require(archive.testzip() is None, "ZIP_INTEGRITY_FAILED")
    export.update(path=destination.name, sha256=_sha(destination.read_bytes()),
                  bundle_manifest_sha256=_sha(manifest_raw), delivery_complete=True)
    return export
