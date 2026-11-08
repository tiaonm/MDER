# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Read-only final D11 API/DB observation, after the registered lifecycle check.

Never starts/stops services or writes product data. Standard CookieJar is used
without policy changes; credentials and session values are never recorded.
"""
from __future__ import annotations
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

import argparse
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
from http.cookiejar import CookieJar
import json
from pathlib import Path
import re
import sys
import time
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, Request, build_opener
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from product_console import __version__
from product_console.store import Store
from verification.d10_lifecycle_checks import snapshot
from verification.d11_lifecycle_checks import snapshots


def utc():
    return datetime.now(timezone.utc).isoformat()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lifecycle-result", type=Path)
    args = parser.parse_args()
    started, wall = utc(), time.monotonic()
    batch = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    output = ROOT / "runtime/d11/final-readback" / batch
    output.mkdir(parents=True, exist_ok=False)
    result = {"schema": "d11-final-readback/v1", "batch": batch, "started_at": started,
              "passed": False, "checks": [], "version": __version__,
              "methods": ["HTTP GET", "PostgreSQL read-only SELECT"],
              "cookie_policy": "standard CookieJar, unmodified", "cookie_values_recorded": False,
              "database_writes": 0, "service_lifecycle_actions": 0,
              "new_target_runs": 0, "new_security_experiments": 0, "new_advisory_queries": 0}

    def check(name, condition):
        result["checks"].append({"name": name, "passed": bool(condition)})
        if not condition:
            raise AssertionError(name)

    try:
        if args.lifecycle_result:
            lifecycle_path = args.lifecycle_result.resolve()
        else:
            candidates = sorted((ROOT / "runtime/d11/lifecycle-checks").glob("*/result.json"))
            if not candidates:
                raise AssertionError("run_only_after_the_final_D11_lifecycle_check")
            lifecycle_path = candidates[-1]
        lifecycle = json.loads(lifecycle_path.read_text(encoding="utf-8"))
        check("selected_lifecycle_passed_with_preview_running", lifecycle.get("passed") is True and lifecycle.get("final_state", {}).get("http", {}).get("state") == "running")
        result["lifecycle_result"] = str(lifecycle_path.relative_to(ROOT))
        baseline_path = ROOT / "runtime/d11/before-product-data.json"
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
        result["baseline"] = baseline_path.relative_to(ROOT).as_posix()
        base = Store.from_root(ROOT, "D11 final read-only observation")
        base.connection = dict(base.connection) | {"options": "-c default_transaction_read_only=on"}
        with base.connect() as db:
            check("database_transactions_forced_read_only", db.execute("SHOW transaction_read_only").fetchone()["transaction_read_only"] == "on")
        before = snapshots(base)
        result["before"] = before
        check("all_three_workspaces_match_after_final_lifecycle", before == lifecycle["after"])
        old_production = snapshot(base, base.workspace)
        old_d10 = snapshot(base, "d10-browser-engineering")
        check("original_seven_production_table_counts_and_hashes_unchanged", old_production == baseline["production"])
        check("original_D10_engineering_counts_and_hashes_unchanged", old_d10 == baseline["d10_engineering"])
        expected = {"subjects": 5, "sources": 8, "history": 16, "associations": 16,
                    "product_plans": 0, "product_plan_revisions": 0, "product_plan_reviews": 0, "product_plan_reference_sets": 0}
        check("production_counts_5_8_16_16_0_0_0_0", all(before["production"][table]["count"] == count for table, count in expected.items()))
        check("D10_reference_table_remains_empty", before["d10_engineering"]["product_plan_reference_sets"]["count"] == 0)
        check("D11_engineering_plan_and_reference_records_survived", before["d11_engineering"]["product_plans"]["count"] >= 2 and before["d11_engineering"]["product_plan_reference_sets"]["count"] >= 1)

        jar = CookieJar()
        opener = build_opener(HTTPCookieProcessor(jar))
        origin, receipts = "http://127.0.0.1:18769", []

        def get(path, *, structured=True, expected_status=200):
            request = Request(origin + path, headers={"Accept": "application/json" if structured else "*/*"}, method="GET")
            try:
                response = opener.open(request, timeout=20)
            except HTTPError as exc:
                response = exc
            with response:
                raw = response.read()
                receipts.append({"path": path, "status": response.status, "size_bytes": len(raw), "sha256": sha256(raw).hexdigest()})
                check("GET_" + str(expected_status) + "_" + path, response.status == expected_status)
            return json.loads(raw.decode("utf-8")) if structured else raw

        homepage = get("/", structured=False)
        check("homepage_references_real_modules", b"/static/app.js" in homepage and b"/static/materials.js" in homepage)
        check("standard_cookiejar_received_local_session", any(cookie.name == "d9_session" for cookie in jar))
        session = get("/api/session")
        health = get("/api/health")
        check("API_reports_selected_D11_version_and_execution_disabled", session.get("version") == __version__ == "0.3.0rc1" and session.get("execution_enabled") is False and health.get("execution_enabled") is False)
        final_http = lifecycle["final_state"]["http"]
        check("API_belongs_to_final_registered_instance", session.get("pid") == final_http["pid"] and session.get("instance_id") == final_http["instance_id"])
        result["http_instance"] = {key: session.get(key) for key in ("pid", "instance_id", "version", "execution_enabled")}
        records = get("/api/history")["items"]
        check("history_16_records_to_10_inspections", len(records) == 16 and len({row["presentation"]["inspection_id"] for row in records}) == 10)
        check("all_historical_packages_currently_byte_verified", all(row.get("integrity") == "verified" for row in records))
        check("customer_titles_without_construction_rounds", all(not re.search(r"\bD[4-8]\b", row["presentation"]["title"]) for row in records))
        check("evidence_grades_remain_explicit_and_unreviewed", all("未经独立复核" in row["presentation"]["evidence_grade"] for row in records))
        security = get("/api/history?domain=security")["items"]
        samples = [row for row in security if row["presentation"].get("sample_label")]
        check("security_9_records_to_3_inspections_and_8_samples", len(security) == 9 and len({row["presentation"]["inspection_id"] for row in security}) == 3 and len(samples) == 8)
        check("each_controlled_inspection_keeps_four_internal_samples", sorted(Counter(row["presentation"]["inspection_id"] for row in samples).values()) == [4, 4])
        subjects = get("/api/subjects")["items"]
        sources = get("/api/sources")["items"]
        check("subjects_and_sources_customer_projection_available", len(subjects) == 5 and len(sources) == 8 and all(row.get("display_name") for row in subjects) and all(row.get("display_title") for row in sources))
        capabilities = get("/api/capabilities")["items"]
        check("all_7_capability_execution_entries_closed", len(capabilities) == 7 and all(row.get("availability") == "关闭" for row in capabilities))
        check("production_API_plans_still_empty", get("/api/plans")["items"] == [])
        reverse = get("/api/history/" + records[0]["id"] + "/plan-references")
        check("production_reverse_references_empty_and_reference_only", reverse.get("items") == [] and reverse.get("reference_only") is True)
        for path in ("/api/executions", "/api/runs"):
            value = get(path, expected_status=409)
            check("execution_route_refuses_" + path, value.get("error", {}).get("code") == "EXECUTION_DISABLED")
        for name in ("ledger.js", "materials.js"):
            raw = get("/static/" + name, structured=False)
            check("served_" + name + "_equals_current_disk_bytes", raw == (working_path(ROOT, 'product_console/static') / name).read_bytes())
        after = snapshots(base)
        check("final_GETs_do_not_change_any_observed_workspace", before == after == lifecycle["after"])
        check("original_production_still_equals_before_product_data", snapshot(base, base.workspace) == baseline["production"])
        result.update({"passed": True, "after": after, "http_receipts": receipts,
                       "counts": {"history_records": len(records), "inspections": 10, "security_records": len(security), "security_inspections": 3,
                                  "controlled_samples": len(samples), "production_plans": 0, "production_reference_sets": 0}})
    except Exception as exc:
        result["error"] = "AssertionError: " + str(exc) if isinstance(exc, AssertionError) else type(exc).__name__
    finally:
        result.update({"finished_at": utc(), "machine_seconds": round(time.monotonic() - wall, 6), "check_count": len(result["checks"])})
        path = output / "result.json"
        path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({"passed": result["passed"], "checks": result["check_count"], "result": str(path), "error": result.get("error")}, ensure_ascii=False))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
