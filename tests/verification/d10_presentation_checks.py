# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
# 历史展示投影检查入口；仅阅读其实现来补注释，本轮不加载历史包或执行断言。
"""Read-only checks against the eight approved archives; no target execution."""
from __future__ import annotations
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

from collections import Counter
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from product_console import history
from product_console import history_presentation as display


# 排序JSON生成内存对象指纹，用来发现投影是否悄悄改动原记录。
def digest(value):
    return sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


# 执行时核登记八包／十次检查及展示口径，并在前后重核原件摘要；这是具名历史数据检查，不是新目标测试。
def main():
    batch = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    output = ROOT / "runtime/d10/presentation-checks" / batch
    output.mkdir(parents=True)
    checks = []
    result = {"batch": batch, "kind": "read-only-frozen-source-projection", "new_target_requests": 0,
              "new_security_experiments": 0, "database_writes": 0, "checks": checks}

    # 具名保存每项布尔结果，失败立即中断，finally仍写已发生检查与错误。
    def check(name, condition):
        checks.append({"name": name, "passed": bool(condition)})
        if not condition:
            raise AssertionError(name)

    try:
        definitions = history._sources()
        paths = [ROOT / item["path"] for item in definitions] + [working_path(ROOT, 'product_console/sources.json')]
        before = {str(path.relative_to(ROOT)): sha256(path.read_bytes()).hexdigest() for path in paths}
        records, cache, projections = [], {}, []
        for source in definitions:
            records.extend(history.load_source(ROOT, source["id"])["records"])
        raw_before = digest(records)
        check("approved_eight_archives_load_16_records", len(definitions) == 8 and len(records) == 16)
        for record in records:
            projected = display.present_record(ROOT, record, cache)
            check("original_fields_preserved_" + record["id"], {k: v for k, v in projected.items() if k != "presentation"} == record)
            projections.append(projected["presentation"])
        check("projection_does_not_mutate_records", digest(records) == raw_before)
        check("one_inspection_per_method_target_batch", len({row["inspection_id"] for row in projections}) == 10)
        check("four_stable_project_groups", set(row["project_key"] for row in projections) == {"inventree", "paperless", "sqlite-lab", "session-lab"})
        check("construction_labels_not_customer_titles", all(not re.search(r"\bD[4-8]\b|[·／/]\s*[VNF I]\s*$", row["title"]) for row in projections))
        check("all_rows_have_explicit_unreviewed_evidence_grade", all("未经独立复核" in row["evidence_grade"] for row in projections))
        check("all_fields_have_states_and_reasons", all(set(field) == {"value", "state", "reason"} and field["reason"] for row in projections for field in row["fields"].values()))
        for round_name in ("D7", "D8"):
            group = [row for row in projections if row["source_round"] == round_name]
            check(round_name + "_four_samples_one_inspection", len(group) == 4 and len({row["inspection_id"] for row in group}) == 1)
            check(round_name + "_sample_types_in_chinese", {row["sample_label"] for row in group} == set(display.SAMPLE_LABELS.values()))
            check(round_name + "_target_release_version_inapplicable", all(row["fields"]["target_version"]["state"] == "not_applicable" for row in group))
            check(round_name + "_original_scope_profile_baseline_bound", all(row["fields"][key]["state"] == "known" for row in group for key in ("scope", "profile", "baseline")))
            check(round_name + "_shared_batch_time", len({row["batch_time"] for row in group}) == 1 and bool(group[0]["batch_time"]))
        d8 = next(row for row in projections if row["source_round"] == "D8")
        check("session_profile_real_identifier", d8["fields"]["profile"]["value"] == "d8-local-windows-v2")
        check("session_baseline_real_version_and_sha", "0.2.0rc2" in d8["fields"]["baseline"]["value"] and "63144c61402f1c1cee57822eef53ba1d20ab5f20287f8c7e52489937fd7b9f66" in d8["fields"]["baseline"]["value"])
        check("session_batch_uses_http_observation_not_report_time", d8["batch_time"] == "2026-10-26T04:17:43.870580+00:00")
        d6 = next(record for record in records if record["method"] == "pypi-advisory-range")
        check("165_components_remain_one_analysis_record", d6["details"]["component_count"] == 165 and len([row for row in projections if row["source_round"] == "D6"]) == 1)
        check("source_catalog_titles_customer_readable", all(not re.search(r"\bD[4-8]\b", display.present_source(source)["display_title"]) for source in history.catalog(ROOT)))
        custom = {"name": "我的对象 · 自定义", "target": "unchanged"}
        check("custom_subject_name_preserved", display.present_subject(custom)["display_name"] == custom["name"] and custom == {"name": "我的对象 · 自定义", "target": "unchanged"})
        check("known_bootstrap_subject_display_only", all(display.present_subject({"name": key}) == {"name": key, "display_name": value} for key, value in display.SUBJECT_NAMES.items()))
        sample = next(record for record in records if record["method"] == "d8-server-session-logout-v1")
        # 缺来源根的夹具验证unparsed，不能从旧结果或名称推断scope／profile／基线。
        unavailable = display.presentation_for(output / "no-source-root", sample)
        check("unreadable_source_does_not_claim_parsed_fields", all(unavailable["fields"][key]["state"] == "unparsed" and unavailable["fields"][key]["value"] is None for key in ("scope", "profile", "baseline")))
        for method in ("d7-sqli-boolean-sqlite-v1", "d8-server-session-logout-v1"):
            one = next(record for record in records if record["method"] == method)
            available_id = display.presentation_for(ROOT, one, cache)["inspection_id"]
            unavailable_id = display.presentation_for(output / "no-source-root", one)["inspection_id"]
            check(method + "_inspection_identity_survives_unreadable_material", available_id == unavailable_id)
        # Negative branches mutate an in-memory copy only, never the source ZIP.
        _, _, payload = history._verified(ROOT, sample["source_id"])
        prefix = "original/sources/d8/" + sample["details"]["source_item"]["analysis_id"] + "/"
        # 负例仅改内存payload副本，冻结ZIP原字节不参与修改。
        missing = dict(payload)
        missing.pop(prefix + "original/scope.json")
        check("missing_scope_explicit_not_inferred_from_result", display._lab_fields(missing, prefix, session=True)["scope"]["state"] == "missing")
        mismatched = dict(payload)
        mismatched[prefix + "original/inputs/profile.json"] = b'{"profile_id":"unbound"}'
        check("profile_digest_mismatch_not_trusted", display._lab_fields(mismatched, prefix, session=True)["profile"]["state"] == "unparsed")
        malformed = dict(payload)
        malformed[prefix + "original/scope.json"] = b"not-json"
        check("invalid_scope_explicit_unparsed", display._lab_fields(malformed, prefix, session=True)["scope"]["state"] == "unparsed")
        # 投影完成后重读八包和来源目录，确认显示加工没有回写事实。
        after = {str(path.relative_to(ROOT)): sha256(path.read_bytes()).hexdigest() for path in paths}
        check("eight_archives_and_catalog_bytes_unchanged", before == after)
        result.update({"passed": True, "record_count": len(records), "inspection_count": len({row["inspection_id"] for row in projections}),
                       "project_record_counts": dict(Counter(row["project_key"] for row in projections)),
                       "before_sha256": before, "after_sha256": after, "projection": projections})
    except Exception as exc:
        result.update({"passed": False, "error": type(exc).__name__ + ": " + str(exc)})
    finally:
        result["check_count"] = len(checks)
        (output / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps({"passed": result["passed"], "checks": len(checks), "result": str(output / "result.json")}, ensure_ascii=False))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
