"""Approved D6 dispatcher; inventory and calibration require the initial gate."""
from __future__ import annotations

import argparse
import importlib.metadata
import json
from pathlib import Path
import re
import stat
import sys
import time
from uuid import uuid4
import zipfile

from . import __version__
from .matching import canonical_name, evaluate_advisory, release_version
from .osv import OSV, SourceFailure, digest, encoded, json_value, utc, write_new

RELEASE = Path(__file__).absolute().parents[2]
APPROVAL_SHA = "71a8dd2f5115d235261a5ff155a9e2d8b4c4373a7711eaacfdbf249e45faee01"
ORIGINAL_PINS = (
    ("releases/platform-0.4.0rc7", "runtime/d4/baselines/platform-0.4.0rc7.json",
     "8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53", 46),
    ("releases/report-generator-0.5.0rc1", "runtime/d5/baselines/report-generator-0.5.0rc1.json",
     "24e4975af5af7c35d94f31c8cf6c23a86c9642f8f099eb52599de78744046ab8", 47))


def require(value, code):
    if not value:
        raise ValueError(code)


def plain_file(path, limit=2 * 1024 * 1024):
    path = Path(path).absolute()
    for part in (path, *path.parents):
        info = part.lstat()
        require(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 1024,
                "REPARSE_OR_LINK_DENIED")
    info = path.stat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= limit,
            "BOUNDED_REGULAR_FILE_REQUIRED")
    return path.read_bytes()


def file_map(root):
    # This is a local evidence/file digest bound, not the HTTP acceptance limit.
    # Preserve an over-limit HTTP sentinel byte and derived comparison records.
    return {p.relative_to(root).as_posix(): digest(plain_file(p, 16 * 1024 * 1024))
            for p in sorted(root.rglob("*")) if p.is_file()}


def protected(root):
    facts = []
    for relative, baseline, expected_sha, count in ORIGINAL_PINS:
        raw = plain_file(root / baseline)
        require(digest(raw) == expected_sha, "PROTECTED_BASELINE_CHANGED")
        expected = json_value(raw)["files"]
        require(file_map(root / relative) == expected and len(expected) == count,
                "PROTECTED_COMPLETE_FILE_SET_CHANGED")
        facts.append({"release": relative, "baseline_sha256": expected_sha,
                      "file_count": count, "matches": True})
    return facts


def dependencies():
    lock = json_value(plain_file(RELEASE / "dependencies.lock.json"))
    require(sys.version.split()[0] == lock["python_version"], "PYTHON_RUNTIME_CHANGED")
    for item in lock["dependencies"]:
        require(importlib.metadata.version(item["name"]) == item["version"], "DEPENDENCY_VERSION_CHANGED")
    import yaml
    package_root = Path(yaml.__file__).absolute().parent
    actual = {p.relative_to(package_root).as_posix(): digest(plain_file(p))
              for p in sorted(package_root.rglob("*"))
              if p.is_file() and p.suffix in {".py", ".pyd", ".so"}}
    require(lock.get("yaml_module_files") == actual, "DEPENDENCY_BYTES_CHANGED")
    return {"python_version": sys.version.split()[0], "PyYAML": yaml.__version__,
            "yaml_module_files": actual, "target_packages_imported": False}


def strict_yaml(raw):
    import yaml
    class Loader(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            self.flatten_mapping(node)
            result = {}
            for key, value in node.value:
                name = self.construct_object(key, deep=deep)
                require(type(name) is str and name not in result, "YAML_DUPLICATE_OR_NONSTRING_KEY")
                result[name] = self.construct_object(value, deep=deep)
            return result
    for event in yaml.parse(raw):
        require(not isinstance(event, yaml.events.AliasEvent), "YAML_ALIAS_DENIED")
    value = yaml.load(raw, Loader=Loader)
    require(type(value) is dict, "YAML_MAPPING_REQUIRED")
    return value


def input_profile(folder, oracle):
    require(sorted(p.name for p in folder.glob("*.yaml")) ==
            ["business_rules.yaml", "identity_data.yaml", "startup.yaml"], "EXACT_THREE_YAML_REQUIRED")
    raw_files = {name: plain_file(folder / name, 65536) for name in
                 ("startup.yaml", "business_rules.yaml", "identity_data.yaml", "source_binding.json")}
    startup, rules, identity = [strict_yaml(raw_files[name]) for name in
                              ("startup.yaml", "business_rules.yaml", "identity_data.yaml")]
    require(set(startup) == {"schema", "project_ref", "inventory_format", "source_files", "primary_file", "snapshot_ref"}
            and startup["schema"] == "d6-inventory-input/v1" and startup["inventory_format"] == "requirements",
            "INITIAL_INPUT_PROFILE_INVALID")
    require(rules == {"schema": "d6-advisory-policy/v1", "ecosystem": "PyPI", "environment": {}, "optional_groups": []},
            "INITIAL_RULES_PROFILE_INVALID")
    require(set(identity) == {"schema", "provenance_ref", "public_pypi_declared", "operator_ref"}
            and identity["schema"] == "d6-input-provenance/v1" and identity["public_pypi_declared"] is True
            and identity["provenance_ref"] == "source_binding.json", "PUBLIC_PYPI_PROVENANCE_REQUIRED")
    require(startup["primary_file"] == "requirements.txt" and len(startup["source_files"]) == 1,
            "INITIAL_ONE_FILE_PROFILE_REQUIRED")
    record = startup["source_files"][0]
    require(set(record) == {"path", "sha256"} and record["path"] == "requirements.txt", "INITIAL_SOURCE_REF_INVALID")
    raw = plain_file(folder / "requirements.txt", 65536)
    require(digest(raw) == record["sha256"] == oracle["input_sha256"], "INPUT_DIGEST_CHANGED")
    text = raw.decode("utf-8")
    match = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([0-9]+(?:\.[0-9]+)*)\n?", text)
    require(match is not None, "INITIAL_SINGLE_EXACT_DECLARATION_REQUIRED")
    name, version = canonical_name(match[1]), match[2]
    require(name is not None and release_version(version) is not None and
            name == oracle["package"]["name"] and version == oracle["package"]["version"], "ORACLE_INPUT_IDENTITY_MISMATCH")
    binding = json_value(raw_files["source_binding.json"])
    require(binding.get("fixture") is True and binding.get("public_pypi_declared") is True and
            any(row.get("path") == "requirements.txt" and row.get("sha256") == digest(raw)
                for row in binding.get("source_files", [])), "FIXTURE_SOURCE_BINDING_INVALID")
    raw_files["requirements.txt"] = raw
    return {"name": name, "original_name": match[1], "version": version,
            "ecosystem": "PyPI", "source_ref": "input/requirements.txt", "source_line": 1,
            "project_ref": startup["project_ref"], "snapshot_ref": startup["snapshot_ref"]}, raw_files


def decide_oracle(component, query, detail, oracle):
    identifier = oracle["expected_advisory_id"]
    require(oracle.get("advisory_substitution_allowed") is False and
            oracle.get("alias_substitution_allowed") is False and oracle.get("must_be_not_withdrawn") is True,
            "STRICT_INITIAL_ORACLE_REQUIRED")
    verdict = evaluate_advisory(component["name"], component["version"], detail)
    query_record = query["advisories"].get(identifier)
    query_verdict = evaluate_advisory(component["name"], component["version"], query_record)
    expected_range = oracle.get("expected_range")
    range_bound = expected_range is None
    if expected_range is not None:
        for record in verdict["affected_evidence"]:
            for affected_range in record.get("ranges", []):
                events = affected_range.get("events", [])
                if affected_range.get("type") == expected_range.get("type"):
                    range_bound = range_bound or any(
                        events[index] == {"introduced": expected_range.get("introduced")} and
                        events[index + 1] == {"fixed": expected_range.get("fixed")}
                        for index in range(len(events) - 1))
    established = (query.get("complete") is True and detail.get("id") == identifier
                   and verdict["status"] == query_verdict["status"] == "match" and range_bound)
    reasons = []
    if verdict["status"] == "withdrawn":
        reasons.append("EXPECTED_ADVISORY_WITHDRAWN")
    elif query_record is None:
        reasons.append("EXPECTED_ID_NOT_RETURNED_BY_QUERY")
    elif not range_bound:
        reasons.append("EXPECTED_RANGE_BINDING_NOT_ESTABLISHED")
    elif not established:
        reasons.append("EXPECTED_ACTIVE_MATCH_NOT_ESTABLISHED")
    return {"expected_advisory_id": identifier, "positive_established": established,
            "exact_id_returned_by_query": query_record is not None,
            "expected_range_binding_established": range_bound,
            "detail_evaluation": verdict, "query_evaluation": query_verdict,
            "query_and_detail_modified": {"query": (query_record or {}).get("modified"), "detail": detail.get("modified")},
            "aliases_cannot_substitute": True, "reasons": reasons,
            "calibration_permitted": established, "real_project_analysis_permitted": established}


def finish_bundle(folder, result, release_baseline):
    write_new(folder / "result.json", encoded(result))
    positive = result.get("oracle", {}).get("positive_established") is True
    source_ok = result["source_available"] is True
    reason = ", ".join(result.get("oracle", {}).get("reasons", [])) or result.get("source_error", "未建立")
    report = ["# 依赖公告样例检查 · " + result["component"]["original_name"] + " " + result["component"]["version"], "",
              "自测，未经独立复核。外部分析批次，非原生平台Run；仅清单与已知公告匹配。", "",
              "查了什么：一条精确版本清单与原指定公告的正例门，不是完整Django公告盘点。",
              "查出什么：" + ("原指定正例已建立。" if positive else "原指定正例未建立；后续校准和真实项目分析未执行。"),
              "没查什么：InvenTree、其他组件、其他公告的逐项判定、实际部署及可利用性。", "",
              "| 组件 | 清单版本 | 结论 | 理由 | 证据 |", "| --- | --- | --- | --- | --- |",
              "| " + result["component"]["name"] + " | " + result["component"]["version"] + " | " +
              result["component_conclusion"] + " | " + ("指定有效公告范围包含此版本" if positive else reason) +
              " | [清单](./input/requirements.txt) · [判定与范围原字段](./result.json) |", "",
              "分析开始 " + result["started_at"] + " · 结束 " + result["finished_at"] + "。",
              "公告源状态：" + ("本次请求完成" if source_ok else "blocked；保留来源缺口") +
              "；批次状态：" + result["batch_state"] + "。本批只含1条样例清单，真实项目分母未知。", "",
              "固定四值：命中 / 未命中 / 无法判定 / 未执行；不能把未命中说成无漏洞。",
              "工具 " + __version__ + "；[冻结文件基线](./tool-baseline.json)；[原oracle](./oracle.json)；[获批范围](./approval.json)。", "",
              "## 请求与公告原件", ""]
    for exchange in result["network_exchanges"]:
        label = exchange["label"]
        report.append("- " + label + ": [请求](./queries/" + label + "/request.json) · [原始响应或有界快照](./queries/" +
                      label + "/" + exchange["body_ref"] + ") · [来源时间/状态/摘要](./queries/" + label + "/response.json)")
    report.extend(["", "只读输入，未安装或执行Django。未创建VM、数据库、目标服务；目标访问0次，依据是固定OSV传输路径及上述逐次调用原件，不是整机流量审计。",
                   "安全匹配与质量观察不混算；未输出正式Evaluation或独立复核结论。",
                   "新产生的文件及失败原件保留。工具自有RPC helper退出事实见各响应元数据；未扫描或清理旧资源。", ""])
    write_new(folder / "report.md", "\n".join(report).encode("utf-8"))
    write_new(folder / "tool-baseline.json", release_baseline)
    if result.get("responsibility_retained"):
        # Do not hash/package a raw stream which an unconfirmed helper can still
        # write. Keep the immutable response snapshot and all live-source facts.
        record = {"batch_state": "blocked", "positive_established": False,
                  "path": None, "sha256": None, "delivery_complete": False,
                  "result_ref": folder.name + "/result.json",
                  "reason": "OWN_RPC_HELPER_EXIT_UNCONFIRMED", "responsibility_retained": True}
        write_new(folder / "bundling-blocked.json", encoded(record))
        return record
    manifest = {"schema": "d6-self-contained-bundle/v1", "files": file_map(folder)}
    write_new(folder / "bundle-manifest.json", encoded(manifest))
    destination = folder.parent / (folder.name + ".zip")
    with destination.open("xb") as stream:
        with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
            for p in sorted(folder.rglob("*")):
                if p.is_file():
                    archive.writestr(p.relative_to(folder).as_posix(), p.read_bytes())
    with zipfile.ZipFile(destination) as archive:
        require(archive.testzip() is None, "ZIP_INTEGRITY_FAILED")
        require(all(digest(archive.read(name)) == value for name, value in manifest["files"].items()),
                "ZIP_MEMBER_DIGEST_FAILED")
    export = {"path": destination.name, "sha256": digest(destination.read_bytes()),
              "bundle_manifest_sha256": digest((folder / "bundle-manifest.json").read_bytes()),
              "result_ref": folder.name + "/result.json", "component_conclusion": result["component_conclusion"],
              "positive_established": positive, "batch_state": result["batch_state"]}
    write_new(folder.parent / (folder.name + "-export.json"), encoded(export))
    return export


def execute(root):
    require(sys.dont_write_bytecode, "PYTHON_B_REQUIRED")
    approval = plain_file(root / "runtime/d6/approvals/d6-v1/confirmation.json")
    require(digest(approval) == APPROVAL_SHA, "EXPLICIT_D6_APPROVAL_REQUIRED")
    baseline_raw = plain_file(root / ("runtime/d6/baselines/d6-advisory-" + __version__ + ".json"))
    require(file_map(RELEASE) == json_value(baseline_raw)["files"], "D6_RELEASE_CHANGED")
    runtime = dependencies()
    original = protected(root)
    oracle_raw = plain_file(RELEASE / "oracles/django-initial-v1.json", 65536)
    oracle = json_value(oracle_raw)
    component, input_files = input_profile(root / oracle["input_ref"], oracle)
    folder = root / "runtime/d6/positive" / (utc().replace(":", "").replace("+", "_") + "-" + uuid4().hex[:8])
    folder.mkdir(parents=True, exist_ok=False)
    (folder / "input").mkdir()
    for name, raw in input_files.items():
        write_new(folder / "input" / name, raw)
    write_new(folder / "oracle.json", oracle_raw)
    write_new(folder / "approval.json", approval)
    started, begin = utc(), time.monotonic()
    write_new(folder / "started.json", encoded({"started_at": started, "scope": "initial_fixed_positive_only",
              "component": component, "original_releases": original, "actual_runtime": runtime}))
    client = OSV(folder / "queries")
    result = {"schema": "d6-first-positive-result/v1", "analysis_id": folder.name,
              "native_platform_run": False, "independently_reviewed": False,
              "tool_version": __version__, "started_at": started, "component": component,
              "component_conclusion": "无法判定", "batch_state": "blocked", "source_available": False,
              "calibration_executed": False, "real_project_analysis_executed": False,
              "real_project_denominator": None, "target_access_count": 0,
              "initial_gate_only": True, "all_component_advisories_evaluated": False}
    try:
        query = client.query(component["name"], component["version"])
        write_new(folder / "query-index.json", encoded({"complete": query["complete"], "pages": query["pages"],
                  "candidate_ids": sorted(query["advisories"])}))
        detail = client.detail(oracle["expected_advisory_id"])
        result["source_available"] = True
        result["oracle"] = decide_oracle(component, query, detail, oracle)
        if result["oracle"]["positive_established"]:
            result.update(component_conclusion="命中", batch_state="positive_established")
        else:
            result["blocked_reason"] = "INITIAL_ORACLE_NOT_ESTABLISHED"
    except SourceFailure as exc:
        result.update(source_error=exc.code, source_error_exchange=exc.exchange_ref,
                      blocked_reason="ADVISORY_SOURCE_UNAVAILABLE_OR_INCOMPLETE")
    result.update(finished_at=utc(), elapsed_seconds=time.monotonic() - begin,
                  network_exchanges=client.exchanges, original_releases_after=protected(root))
    result["responsibility_retained"] = any(
        row["helper"]["exit_confirmed"] is not True for row in client.exchanges)
    return finish_bundle(folder, result, baseline_raw)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--workspace", default=".")
    parser.add_argument("--mode", choices=("positive", "calibrate", "analyze", "boundary"), default="positive")
    parser.add_argument("--input")
    parser.add_argument("--positive-result")
    parser.add_argument("--limits")
    args = parser.parse_args(argv)
    if not args.execute:
        print(json.dumps({"prepared_only": True, "task_io": 0, "network_calls": 0,
                          "scope": args.mode + "; initial approved positive required before later modes", "version": __version__}))
        return 0
    if args.mode == "positive":
        export = execute(Path(args.workspace).absolute())
    else:
        from .analysis import execute_analysis
        require(args.input is not None and args.positive_result is not None, "INPUT_AND_SAME_VERSION_POSITIVE_REQUIRED")
        export = execute_analysis(Path(args.workspace).absolute(), Path(args.input).absolute(), args.mode,
                                  Path(args.positive_result).absolute(), Path(args.limits).absolute() if args.limits else None)
    print(json.dumps(export, ensure_ascii=False))
    return 0 if (export.get("positive_established") or
                 export.get("batch_state") == "completed" and export.get("delivery_complete")) else 2
