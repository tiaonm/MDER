# 纯离线公告归属计算，不联网、不安装组件、不推断部署可利用性；不支持格式保持未知。
"""Strict, offline PyPI advisory matching for the approved D6 profile.

Only public numeric release versions and OSV ECOSYSTEM intervals are supported.
Unknown formats stay unknown; no advisory identity or sample is special-cased.
This module performs no I/O and does not determine deployment exploitability.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime
import re


_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?\Z", re.ASCII)
_RELEASE = re.compile(r"[0-9]+(?:\.[0-9]+)*\Z", re.ASCII)
_ENUMERATED_PRERELEASE = re.compile(r"[0-9]+(?:\.[0-9]+)*(?:a|b|rc)[0-9]+\Z", re.ASCII)
_EVENTS = frozenset({"introduced", "fixed", "last_affected", "limit"})


# 支持的ASCII包名按大小写及[-_.]归一，非法身份返回None，不猜私有源或别名映射。
def canonical_name(value):
    """Return a PEP 503 normalized name, or None for unsupported identities."""
    if not isinstance(value, str) or not 0 < len(value) <= 200 or not _NAME.fullmatch(value):
        return None
    return re.sub(r"[-_.]+", "-", value).lower()


# 仅接受公开数字稳定版，去尾零用于等价比较；不是完整PEP440解释器。
def release_version(value):
    """Return a comparable numeric release tuple; reject all other formats."""
    if not isinstance(value, str) or not 0 < len(value) <= 200 or not _RELEASE.fullmatch(value):
        return None
    parts = tuple(int(part) for part in value.split("."))
    while len(parts) > 1 and parts[-1] == 0:
        parts = parts[:-1]
    return parts


# 按数字段补零比较，避免1.10按字符串小于1.9。
def _compare(left, right):
    length = max(len(left), len(right))
    a, b = left + (0,) * (length - len(left)), right + (0,) * (length - len(right))
    return (a > b) - (a < b)


# 整段ECOSYSTEM事件先校验才使用任何区间；introduced=0无下界，fixed／limit排除上界，last_affected包含。
# 各闭合区间取并集但不填分支间空隙，事件顺序不要求不同发布分支全局递增。
def _intervals(record):
    """Validate a complete range before trusting any interval it contains."""
    if not isinstance(record, dict) or record.get("type") != "ECOSYSTEM":
        return None, "RANGE_TYPE_UNSUPPORTED"
    events = record.get("events")
    if not isinstance(events, list) or not events:
        return None, "RANGE_EVENTS_MISSING"
    intervals, opened, lower = [], False, None
    for index, event in enumerate(events):
        if not isinstance(event, dict) or len(event) != 1:
            return None, "RANGE_EVENT_INVALID"
        kind = next(iter(event))
        if kind not in _EVENTS:
            return None, "RANGE_EVENT_UNSUPPORTED"
        raw = event[kind]
        parsed = release_version(raw)
        if parsed is None:
            return None, "RANGE_ENDPOINT_UNSUPPORTED"
        if kind == "introduced":
            if opened:
                return None, "RANGE_INTRODUCED_WITHOUT_CLOSE"
            lower = None if raw == "0" else parsed
            opened = True
        else:
            if not opened:
                return None, "RANGE_END_WITHOUT_INTRODUCED"
            inclusive = kind == "last_affected"
            if lower is not None:
                order = _compare(parsed, lower)
                if order < 0 or order == 0 and not inclusive:
                    return None, "RANGE_BOUNDS_INVALID"
            intervals.append({"lower": lower, "upper": parsed, "upper_inclusive": inclusive,
                              "start_event": index - 1, "end_event": index, "end_kind": kind})
            opened = False
    if opened:
        intervals.append({"lower": lower, "upper": None, "upper_inclusive": False,
                          "start_event": len(events) - 1, "end_event": None, "end_kind": None})
    return intervals, None


# 区间端点语义已由_intervals固定，此处不重新解释版本字符串或拓宽边界。
def _contains(version, interval):
    if interval["lower"] is not None and _compare(version, interval["lower"]) < 0:
        return False
    if interval["upper"] is None:
        return True
    order = _compare(version, interval["upper"])
    return order < 0 or order == 0 and interval["upper_inclusive"]


# 保留原affected索引、范围及版本列表副本；不支持端点阻止确定结论。
# 明确小写a／b／rc枚举只可排除其与稳定输入相等，不表示支持预发布输入或端点排序。
def _affected(record, index, version):
    evidence = {"affected_index": index, "package": deepcopy(record["package"]),
                "ranges": deepcopy(record.get("ranges", [])),
                "versions": deepcopy(record.get("versions", [])),
                "range_evaluations": [], "version_matches": [], "uninterpreted_versions": [],
                "nonmatching_prerelease_versions": []}
    ranges, versions = record.get("ranges", []), record.get("versions", [])
    if not isinstance(ranges, list) or not isinstance(versions, list):
        return "undetermined", ["AFFECTED_MEMBERSHIP_INVALID"], evidence
    if not ranges and not versions:
        return "undetermined", ["AFFECTED_MEMBERSHIP_MISSING"], evidence
    reasons, matched = [], False
    for position, raw in enumerate(versions):
        parsed = release_version(raw)
        if parsed is None:
            # A syntactically explicit prerelease cannot equal the caller's
            # already-supported stable release. This is identity exclusion only:
            # it does not parse/order prereleases or support them as inputs or
            # interval endpoints. All other unknown spellings stay unknown.
            if isinstance(raw, str) and 0 < len(raw) <= 200 and _ENUMERATED_PRERELEASE.fullmatch(raw):
                evidence["nonmatching_prerelease_versions"].append({"version_index": position, "value": raw,
                    "reason": "ENUMERATED_PRERELEASE_DIFFERS_FROM_STABLE_INPUT", "definitely_nonmatching": True})
            else:
                evidence["uninterpreted_versions"].append({"version_index": position, "value": deepcopy(raw),
                                                           "reason": "AFFECTED_VERSION_UNSUPPORTED"})
        elif _compare(version, parsed) == 0:
            evidence["version_matches"].append(position)
            matched = True
    for position, record_range in enumerate(ranges):
        intervals, problem = _intervals(record_range)
        if problem:
            reasons.append(problem)
            evidence["range_evaluations"].append({"range_index": position, "status": "undetermined",
                                                   "reason": problem})
            continue
        matches = [n for n, interval in enumerate(intervals) if _contains(version, interval)]
        evidence["range_evaluations"].append({"range_index": position,
                                               "status": "match" if matches else "excluded",
                                               "intervals": intervals, "matching_intervals": matches})
        matched = matched or bool(matches)
    if reasons:
        return "undetermined", sorted(set(reasons)), evidence
    if not matched and evidence["uninterpreted_versions"]:
        return "undetermined", ["AFFECTED_VERSION_UNSUPPORTED"], evidence
    return ("match", ["VERSION_IN_AFFECTED_MEMBERSHIP"], evidence) if matched else (
        "excluded", ["VERSION_OUTSIDE_AFFECTED_MEMBERSHIP"], evidence)


# 必须有组件名、支持的精确版本及可解释受影响成员关系；withdrawn另返撤回状态。
# 未知版本枚举不能抹掉独立证明的命中，但未知范围／身份仍阻止确定；跨公告汇总由调用方另做。
def evaluate_advisory(name, version, advisory):
    """Return match/excluded/undetermined/withdrawn with original field locations.

    Unsupported range endpoints/types/shapes or contradictory identity facts
    make this advisory undetermined. An independently established supported
    membership is not negated by unrelated uninterpreted version-list entries;
    those entries retain their original positions as evidence. Without a proven
    membership, such entries prevent exclusion. Component aggregation across
    separate advisories is performed by the caller.
    """
    result = {"status": "undetermined", "reasons": [], "affected_evidence": []}
    package, parsed_version = canonical_name(name), release_version(version)
    if package is None or parsed_version is None:
        result["reasons"] = ["COMPONENT_NAME_UNSUPPORTED" if package is None else "COMPONENT_VERSION_UNSUPPORTED"]
        return result
    if not isinstance(advisory, dict) or not isinstance(advisory.get("id"), str) or not advisory["id"]:
        result["reasons"] = ["ADVISORY_ID_MISSING"]
        return result
    withdrawn = advisory.get("withdrawn")
    if withdrawn is not None:
        try:
            if not isinstance(withdrawn, str):
                raise ValueError("withdrawn timestamp must be text")
            stamp = datetime.fromisoformat(withdrawn.replace("Z", "+00:00"))
            if stamp.tzinfo is None:
                raise ValueError("withdrawn timestamp needs offset")
        except (TypeError, ValueError, OverflowError):
            result["reasons"] = ["WITHDRAWN_TIMESTAMP_INVALID"]
            return result
        result.update(status="withdrawn", reasons=["ADVISORY_WITHDRAWN"])
        return result
    affected = advisory.get("affected")
    if not isinstance(affected, list) or not affected:
        result["reasons"] = ["AFFECTED_RECORDS_MISSING"]
        return result
    statuses, problems, relevant = [], [], False
    for index, record in enumerate(affected):
        if not isinstance(record, dict) or not isinstance(record.get("package"), dict):
            problems.append("AFFECTED_PACKAGE_INVALID")
            continue
        identity = record["package"]
        ecosystem, raw_name = identity.get("ecosystem"), identity.get("name")
        if not isinstance(ecosystem, str) or canonical_name(raw_name) is None:
            problems.append("AFFECTED_PACKAGE_IDENTITY_INCOMPLETE")
            continue
        if ecosystem != "PyPI" or canonical_name(raw_name) != package:
            continue
        relevant = True
        state, reasons, evidence = _affected(record, index, parsed_version)
        evidence["status"], evidence["reasons"] = state, reasons
        result["affected_evidence"].append(evidence)
        statuses.append(state)
        if state == "undetermined":
            problems.extend(reasons)
    if problems and not ("match" in statuses and set(problems) == {"AFFECTED_VERSION_UNSUPPORTED"}):
        result["reasons"] = sorted(set(problems))
    elif not relevant:
        result.update(status="excluded", reasons=["NO_MATCHING_PYPI_PACKAGE"])
    elif "match" in statuses:
        result.update(status="match", reasons=["VERSION_IN_AFFECTED_MEMBERSHIP"])
    else:
        result.update(status="excluded", reasons=["VERSION_OUTSIDE_AFFECTED_MEMBERSHIP"])
    return result
