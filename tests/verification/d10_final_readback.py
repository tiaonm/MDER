# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Final read-only API/DB observation of the already-running D10 console.

Uses the standard CookieJar, GET requests and read-only PostgreSQL transactions.
Never starts/stops services, runs targets, changes cookie policy or stores tokens.
"""
from __future__ import annotations
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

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

from product_console.store import Store
from verification.d10_lifecycle_checks import ENGINEERING_WORKSPACE, snapshot


def utc():
    return datetime.now(timezone.utc).isoformat()


def main():
    started, wall = utc(), time.monotonic()
    batch = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    output = ROOT / "runtime/d10/final-readback" / batch
    output.mkdir(parents=True, exist_ok=False)
    baseline_path = ROOT / "runtime/d10/lifecycle-checks/20261026T080117Z-37cf9fea/result.json"
    result = {"schema": "d10-final-readback/v1", "batch": batch, "started_at": started,
              "passed": False, "checks": [], "baseline": baseline_path.relative_to(ROOT).as_posix(),
              "methods": ["HTTP GET", "PostgreSQL SELECT in read-only transactions"],
              "cookie_policy": "standard http.cookiejar.CookieJar; unmodified", "cookie_values_recorded": False,
              "new_target_requests": 0, "new_security_experiments": 0, "database_writes": 0,
              "service_lifecycle_actions": 0}

    def check(name, condition):
        result["checks"].append({"name": name, "passed": bool(condition)})
        if not condition:
            raise AssertionError(name)

    try:
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))["after"]
        base = Store.from_root(ROOT, "D10 final read-only observation")
        # The existing snapshot helper receives a read-only connection default;
        # it performs only fixed-table SELECTs, with no lifecycle calls.
        base.connection = dict(base.connection) | {"options": "-c default_transaction_read_only=on"}
        with base.connect() as db:
            check("postgres_transaction_is_read_only", db.execute("SHOW transaction_read_only").fetchone()["transaction_read_only"] == "on")
        before = {"production": snapshot(base, base.workspace), "engineering": snapshot(base, ENGINEERING_WORKSPACE)}
        result["before"] = before
        check("database_snapshot_matches_frozen_lifecycle_after", before == baseline)
        expected = {"subjects": 5, "sources": 8, "history": 16, "associations": 16,
                    "product_plans": 0, "product_plan_revisions": 0, "product_plan_reviews": 0}
        check("production_counts_5_8_16_16_0", all(before["production"][table]["count"] == count for table, count in expected.items()))
        check("engineering_fixture_1_2_1_unchanged", [before["engineering"][table]["count"] for table in ("product_plans", "product_plan_revisions", "product_plan_reviews")] == [1, 2, 1])

        jar = CookieJar()
        opener = build_opener(HTTPCookieProcessor(jar))
        origin = "http://127.0.0.1:18769"
        receipts = []

        def get(path, *, structured=True):
            request = Request(origin + path, headers={"Accept": "application/json" if structured else "*/*"}, method="GET")
            with opener.open(request, timeout=20) as response:
                raw = response.read()
                receipts.append({"path": path, "status": response.status,
                                 "content_type": response.headers.get("Content-Type"),
                                 "size_bytes": len(raw), "sha256": sha256(raw).hexdigest()})
                check("GET_200_" + path, response.status == 200)
            return json.loads(raw.decode("utf-8")) if structured else raw

        homepage = get("/", structured=False)
        check("home_returns_real_html", b"/static/app.js" in homepage)
        check("standard_cookiejar_received_local_session", any(cookie.name == "d9_session" for cookie in jar))
        session = get("/api/session")
        start_receipt = json.loads((ROOT / "runtime/d10/final-start.json").read_text(encoding="utf-8"))
        check("api_is_latest_registered_http_instance", session.get("pid") == start_receipt["http"]["pid"] and session.get("instance_id") == start_receipt["http"]["instance_id"])
        check("session_execution_disabled", session.get("execution_enabled") is False)
        # Tokens remain solely in the local response variable and CookieJar.
        result["http_instance"] = {key: session.get(key) for key in ("pid", "instance_id", "version", "execution_enabled")}
        records = get("/api/history")["items"]
        check("history_16_original_records", len(records) == 16)
        check("all_history_has_customer_presentation", all(isinstance(row.get("presentation"), dict) for row in records))
        check("history_10_unique_inspections", len({row["presentation"]["inspection_id"] for row in records}) == 10)
        check("customer_history_titles_without_construction_rounds", all(not re.search(r"\bD[4-8]\b", row["presentation"]["title"]) for row in records))
        check("all_history_material_bytes_currently_verified", all(row.get("integrity") == "verified" for row in records))
        check("all_history_has_unreviewed_evidence_grade", all("未经独立复核" in row["presentation"]["evidence_grade"] for row in records))
        check("four_customer_project_groups", len({row["presentation"]["project_key"] for row in records}) == 4)
        security = get("/api/history?domain=security")["items"]
        check("security_9_refs_to_3_inspections", len(security) == 9 and len({row["presentation"]["inspection_id"] for row in security}) == 3)
        check("security_contains_8_controlled_samples", len([row for row in security if row["presentation"].get("sample_label")]) == 8)
        lab_counts = Counter(row["presentation"]["inspection_id"] for row in security if row["presentation"].get("sample_label"))
        check("each_lab_inspection_contains_four_samples", sorted(lab_counts.values()) == [4, 4])
        check("security_filtered_record_identity_preserved", {row["id"] for row in security} == {row["id"] for row in records if row["domain"] == "security"})
        subjects = get("/api/subjects")["items"]
        check("subjects_5_customer_display_names_without_D", len(subjects) == 5 and all(row.get("display_name") and not re.search(r"\bD[4-8]\b", row["display_name"]) for row in subjects))
        check("subject_original_registration_names_preserved", any("D4" in row["name"] for row in subjects) and any("D8" in row["name"] for row in subjects))
        sources = get("/api/sources")["items"]
        check("sources_8_customer_display_titles", len(sources) == 8 and all(row.get("display_title") and not re.search(r"\bD[4-8]\b", row["display_title"]) for row in sources))
        capabilities = get("/api/capabilities")["items"]
        check("capabilities_7_all_closed", len(capabilities) == 7 and all(row.get("availability") == "关闭" for row in capabilities))
        plans = get("/api/plans")["items"]
        check("production_has_no_plans", plans == [])
        ledger = get("/static/ledger.js", structured=False)
        check("ledger_real_response_equals_disk_bytes", ledger == (working_path(ROOT, 'product_console/static/ledger.js')).read_bytes())
        after = {"production": snapshot(base, base.workspace), "engineering": snapshot(base, ENGINEERING_WORKSPACE)}
        result["after"] = after
        check("api_readback_did_not_change_product_database", before == after == baseline)
        result.update({"passed": True, "http_receipts": receipts,
                       "counts": {"history_records": len(records), "inspections": 10, "security_records": len(security),
                                  "security_inspections": 3, "controlled_samples": 8, "subjects": len(subjects),
                                  "sources": len(sources), "capabilities": len(capabilities), "production_plans": len(plans)},
                       "customer_history": [{"id": row["id"], "original_title": row["title"], "presentation": row["presentation"]} for row in records]})
    except HTTPError as exc:
        result["error"] = "HTTPError " + str(exc.code)
    except Exception as exc:
        # Never serialize connection settings, HTTP headers, cookies or session tokens.
        result["error"] = ("AssertionError: " + str(exc)) if isinstance(exc, AssertionError) else type(exc).__name__
    finally:
        result.update({"finished_at": utc(), "machine_seconds": round(time.monotonic() - wall, 6), "check_count": len(result["checks"])})
        path = output / "result.json"
        path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({"passed": result["passed"], "checks": result["check_count"], "result": str(path), "error": result.get("error")}, ensure_ascii=False))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
