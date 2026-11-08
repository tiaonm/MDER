# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Offline project-delivery reader checks; no database, services or source I/O.

Fixtures are engineering data only. Existing frozen sources are read without
changing them; no fixture is registered in the product source catalogue.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import sys
from unittest.mock import patch
from types import ModuleType
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from product_console import history
from product_console import history_presentation as display


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def digest(raw):
    return sha256(raw).hexdigest()


def fixture():
    return {
        "schema": "project-check-delivery/v1", "batch_id": "engineering-d13-history",
        "target": {"id": "engineering-project", "title": "Example Library", "repository": "https://example.invalid/library",
                   "revision": "0123456789abcdef0123456789abcdef01234567", "subdirectory": ".",
                   "source_sha256": digest(b"engineering source fixture")},
        "started_at": "2026-10-26T01:00:00+00:00", "finished_at": "2026-10-26T01:00:01Z",
        "native_platform_run": False, "formal_verdict": None, "producer_version": "engineering-fixture-v1",
        "quality": {"method": "upstream-pytest", "status": "passed",
                    "counts": {"passed": 1, "failed": 0, "errors": 0, "skipped": 1, "total": 2},
                    "junit_ref": "original/tests/junit.xml", "log_ref": "original/tests/stdout.log"},
        "security": {"method": "project-dependency-advisory",
                     "counts": {"matched": 1, "not_matched": 1, "inconclusive": 1, "not_executed": 1},
                     "components": [{"name": "example-one", "version": "1.0", "status": "matched", "role": "runtime"},
                                    {"name": "example-two", "version": "2.0", "status": "not_matched", "role": "runtime"},
                                    {"name": "example-three", "version": None, "status": "inconclusive"},
                                    {"name": None, "version": None, "status": "not_executed"}],
                     "source_review": [{"status": "not_implemented", "scope": "engineering fixture"}]},
        "limitations": ["Engineering fixture only; no project test or advisory query occurred."],
    }


class Checks:
    def __init__(self):
        batch = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
        self.output = ROOT / "runtime/d13/history-checks" / batch
        self.output.mkdir(parents=True, exist_ok=False)
        self.checks = []
        self.fixture_number = 0

    def check(self, name, value):
        self.checks.append({"name": name, "passed": bool(value)})
        if not value:
            raise AssertionError(name)

    def bundle(self, delivery=None, *, payload_change=None, manifest_change=None, source_change=None):
        self.fixture_number += 1
        delivery = fixture() if delivery is None else delivery
        payload = {
            "delivery.json": encoded(delivery), "report.md": b"# Engineering fixture only\n",
            "original/tests/junit.xml": b'<testsuites><testsuite tests="2"><testcase name="one"/><testcase name="two"><skipped/></testcase></testsuite></testsuites>',
            "original/tests/stdout.log": b"Engineering fixture only; no execution.\n",
            "original/dependencies/source.json": b'{"engineering_fixture":true}',
        }
        if payload_change:
            payload_change(payload)
        manifest = {"schema": "project-check-manifest/v1", "files": [
            {"path": name, "sha256": digest(raw), "bytes": len(raw)} for name, raw in sorted(payload.items())]}
        if manifest_change:
            manifest_change(manifest)
        payload["manifest.json"] = encoded(manifest)
        relative = "fixture-" + str(self.fixture_number) + ".zip"
        path = self.output / relative
        with zipfile.ZipFile(path, "x", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, raw in payload.items():
                archive.writestr(name, raw)
        source = {"id": "engineering-project-quality", "title": "Example Library · 上游测试", "domain": "quality",
                  "description": "Engineering fixture only.", "format": "project_checks",
                  "path": relative, "sha256": digest(path.read_bytes()),
                  "delivery_sha256": digest(payload["delivery.json"]), "manifest_sha256": digest(payload["manifest.json"]),
                  "report_sha256": digest(payload.get("report.md", b""))}
        if source_change:
            source_change(source)
        return source, payload

    def load(self, source):
        with patch.object(history, "_sources", return_value=[source]):
            return history.load_source(self.output, source["id"])

    def reject(self, name, source, codes=("unsupported", "missing_file", "digest_mismatch", "unsafe_path")):
        try:
            self.load(source)
        except history.HistoryError as exc:
            self.check(name, exc.code in codes)
        else:
            self.check(name, False)

    def run(self):
        source, payload = self.bundle()
        security_source = dict(source, id="engineering-project-security", title="Example Library · 依赖公告", domain="security")
        with patch.object(history, "_sources", return_value=[source, security_source]):
            quality = history.load_source(self.output, source["id"])["records"][0]
            security = history.load_source(self.output, security_source["id"])["records"][0]
            catalog = history.catalog(self.output)
            self.check("same_zip_two_domain_sources", source["path"] == security_source["path"]
                       and quality["domain"] == "quality" and security["domain"] == "security"
                       and quality["id"] != security["id"])
            self.check("external_only_no_native_run_or_formal_verdict", all(
                row["source_kind"] == "external_analysis" and row["native_run_id"] is None
                and row["native_platform_run"] is False and row["new_execution"] is False
                and row["details"]["new_execution"] is False and row["verdict"]["formal_verdict"] is None
                for row in (quality, security)))
            self.check("source_review_not_in_component_denominator", security["details"]["component_count"] == 4
                       and security["details"]["source_review_count"] == 1
                       and sum(security["verdict"]["counts"].values()) == 4)
            self.check("projection_scope_explicit", "JUnit" in quality["details"]["projection_scope"]
                       and "正式充分性" in quality["details"]["projection_scope"])
            self.check("report_and_all_originals_readable", all(history.read_file(self.output, source["id"], entry)
                       == payload[entry["path"]] for entry in quality["files"]))
            self.check("exact_package_readback", history.read_package(self.output, source["id"]) == (self.output / source["path"]).read_bytes())
            self.check("report_file_association", any(entry["id"] == quality["report_file_id"] and entry["path"] == "report.md"
                       for entry in quality["files"]))
            self.check("delivery_metadata_role", next(entry["role"] for entry in quality["files"] if entry["path"] == "delivery.json") == "metadata")
            raw_before = encoded([quality, security])
            views = [display.presentation_for(self.output, row) for row in (quality, security)]
            self.check("real_project_name_no_legacy_hardcode", all(view["project_name"] == "Example Library"
                       and "InvenTree" not in view["title"] for view in views))
            self.check("one_project_two_inspections", views[0]["project_key"] == views[1]["project_key"]
                       and views[0]["inspection_id"] != views[1]["inspection_id"])
            self.check("source_fields_from_verified_delivery", all(view["fields"]["target_version"]["value"] == fixture()["target"]["revision"]
                       and view["fields"]["baseline"]["value"] == fixture()["target"]["source_sha256"]
                       and view["fields"]["profile"]["state"] == "unregistered" for view in views))
            self.check("projection_does_not_mutate_record", encoded([quality, security]) == raw_before)
            self.check("catalog_preserves_new_source_titles", all(display.present_source(item)["display_title"] == item["title"] for item in catalog))
            unavailable = display.presentation_for(self.output / "absent-root", quality)
            self.check("unreadable_source_no_current_field_claims", unavailable["project_name"] == "Example Library"
                       and unavailable["inspection_id"] == views[0]["inspection_id"]
                       and all(field["state"] == "unparsed" for field in unavailable["fields"].values()))
            changed_entry = dict(quality["files"][0], sha256="0" * 64)
            try:
                history.read_file(self.output, source["id"], changed_entry)
            except history.HistoryError as exc:
                self.check("file_index_digest_not_trusted", exc.code == "digest_mismatch")
            else:
                self.check("file_index_digest_not_trusted", False)
            try:
                history.load_source(self.output, "unregistered-source")
            except history.HistoryError as exc:
                self.check("unknown_source_rejected", exc.code == "unsupported")
            else:
                self.check("unknown_source_rejected", False)

        for field in ("sha256", "delivery_sha256", "manifest_sha256", "report_sha256"):
            bad_source, _ = self.bundle(source_change=lambda value, field=field: value.update({field: "0" * 64}))
            self.reject("changed_" + field + "_rejected", bad_source, ("digest_mismatch",))
        bad_source, _ = self.bundle(source_change=lambda value: value.update(domain="other"))
        self.reject("unknown_domain_rejected", bad_source)
        bad_source, _ = self.bundle(source_change=lambda value: value.update(domain=["quality"]))
        self.reject("wrong_domain_type_rejected", bad_source)
        bad_source, _ = self.bundle(source_change=lambda value: value.update(path="../outside.zip"))
        self.reject("source_path_escape_rejected", bad_source, ("unsafe_path",))
        bad_source, _ = self.bundle(payload_change=lambda value: value.update({"../escape": b"fixture"}))
        self.reject("archive_path_escape_rejected", bad_source, ("unsafe_path",))
        bad_source, _ = self.bundle(payload_change=lambda value: value.pop("original/tests/junit.xml"))
        self.reject("missing_junit_original_rejected", bad_source, ("missing_file",))
        bad_source, _ = self.bundle(payload_change=lambda value: value.pop("report.md"))
        self.reject("missing_report_rejected", bad_source, ("missing_file",))
        bad_source, _ = self.bundle(manifest_change=lambda value: value["files"].pop())
        self.reject("manifest_member_omission_rejected", bad_source, ("missing_file",))
        bad_source, _ = self.bundle(manifest_change=lambda value: value["files"].append(dict(value["files"][0])))
        self.reject("manifest_duplicate_rejected", bad_source, ("unsafe_path",))
        bad_source, _ = self.bundle(manifest_change=lambda value: value["files"][0].update(bytes=True))
        self.reject("manifest_boolean_size_rejected", bad_source)
        bad_source, _ = self.bundle(manifest_change=lambda value: value["files"][0].update(sha256="0" * 64))
        self.reject("manifest_original_digest_rejected", bad_source, ("digest_mismatch",))

        cases = [
            ("wrong_schema", lambda value: value.update(schema="other")),
            ("native_claim", lambda value: value.update(native_platform_run=True)),
            ("formal_claim", lambda value: value.update(formal_verdict="passed")),
            ("missing_formal_field", lambda value: value.pop("formal_verdict")),
            ("empty_target_name", lambda value: value["target"].update(title="")),
            ("invalid_source_digest", lambda value: value["target"].update(source_sha256="no-digest")),
            ("subdirectory_escape", lambda value: value["target"].update(subdirectory="../other")),
            ("naive_time", lambda value: value.update(started_at="2026-10-26T01:00:00")),
            ("reversed_time", lambda value: value.update(finished_at="2026-10-25T01:00:00Z")),
            ("wrong_quality_method", lambda value: value["quality"].update(method="other")),
            ("wrong_quality_total", lambda value: value["quality"]["counts"].update(total=3)),
            ("boolean_quality_count", lambda value: value["quality"]["counts"].update(passed=True)),
            ("negative_quality_count", lambda value: value["quality"]["counts"].update(passed=-1)),
            ("contradictory_pass", lambda value: value["quality"]["counts"].update(passed=0, failed=1)),
            ("contradictory_failed", lambda value: value["quality"].update(status="failed")),
            ("contradictory_not_executed", lambda value: value["quality"].update(status="not_executed")),
            ("junit_ref_escape", lambda value: value["quality"].update(junit_ref="../junit.xml")),
            ("junit_ref_not_original", lambda value: value["quality"].update(junit_ref="report.md")),
            ("wrong_security_method", lambda value: value["security"].update(method="other")),
            ("wrong_component_total", lambda value: value["security"]["counts"].update(matched=2)),
            ("source_review_as_component_count", lambda value: value["security"]["counts"].update(inconclusive=2)),
            ("boolean_security_count", lambda value: value["security"]["counts"].update(matched=True)),
            ("unknown_component_status", lambda value: value["security"]["components"][0].update(status="safe")),
            ("queried_component_missing_version", lambda value: value["security"]["components"][0].update(version=None)),
            ("component_wrong_type", lambda value: value["security"]["components"].append("other")),
            ("source_review_wrong_type", lambda value: value["security"].update(source_review=["other"])),
            ("limitations_wrong_type", lambda value: value.update(limitations="other")),
        ]
        for name, change in cases:
            value = deepcopy(fixture())
            change(value)
            bad_source, _ = self.bundle(value)
            self.reject(name + "_rejected", bad_source)

        # Extra metadata is preserved, without becoming a formal verdict.
        value = fixture()
        value["additional_data"] = {"producer_note": "engineering fixture"}
        value["quality"]["counts"]["additional_measurement"] = 100
        extra_source, _ = self.bundle(value)
        record = self.load(extra_source)["records"][0]
        self.check("extra_data_preserved_without_formal_claim", record["details"]["delivery"]["additional_data"] == value["additional_data"]
                   and record["verdict"]["formal_verdict"] is None)
        self.check("extra_measurement_not_in_quality_counts", "additional_measurement" not in record["verdict"]["counts"]
                   and record["details"]["delivery"]["quality"]["counts"]["additional_measurement"] == 100)

        # All old production material stays read-only and uses its old adapter.
        old_sources = [item for item in history._sources() if item.get("format") != "project_checks"]
        old_paths = [ROOT / item["path"] for item in old_sources]
        before = {str(path.relative_to(ROOT)): digest(path.read_bytes()) for path in old_paths}
        old_records = [row for item in old_sources for row in history.load_source(ROOT, item["id"])["records"]]
        old_views = [display.presentation_for(ROOT, row) for row in old_records]
        # Compare full old records and views to the preserved final D12 code,
        # after verifying that reference code against its fixed baseline.
        baseline_raw = (ROOT / "runtime/d12/baselines/product-console-0.4.0rc3.json").read_bytes()
        self.check("frozen_reference_baseline_unchanged", digest(baseline_raw) == "eaa5ac272668f1cf3b180f2398ce6a20646f46c7c4d5e1ee09c2894a56be3d81")
        baseline = json.loads(baseline_raw)
        package_name = "_d13_frozen_product_reference"
        package = ModuleType(package_name)
        package.__path__ = [str(ROOT / "releases/product-console-0.4.0rc3/product_console")]
        sys.modules[package_name] = package
        references = {}
        for name in ("history", "history_presentation"):
            relative = "product_console/" + name + ".py"
            reference_path = ROOT / "releases/product-console-0.4.0rc3" / relative
            self.check("frozen_reference_code_unchanged_" + name, digest(reference_path.read_bytes()) == baseline["files"][relative])
            specification = importlib.util.spec_from_file_location(package_name + "." + name, reference_path)
            module = importlib.util.module_from_spec(specification)
            sys.modules[specification.name] = module
            specification.loader.exec_module(module)
            references[name] = module
        reference_records = [row for item in old_sources for row in references["history"].load_source(ROOT, item["id"])["records"]]
        self.check("all_old_record_fields_match_frozen_d12", encoded(old_records) == encoded(reference_records))
        reference_views = [references["history_presentation"].presentation_for(ROOT, row) for row in reference_records]
        self.check("all_old_presentation_fields_match_frozen_d12", encoded(old_views) == encoded(reference_views))
        self.check("old_eight_sources_sixteen_records_unchanged", len(old_sources) == 8 and len(old_records) == 16)
        self.check("old_project_groups_unchanged", {row["project_key"] for row in old_views} == {"inventree", "paperless", "sqlite-lab", "session-lab"})
        self.check("old_ten_inspections_unchanged", len({row["inspection_id"] for row in old_views}) == 10)
        self.check("old_d6_name_and_denominator_unchanged", all(row["project_name"] == "InvenTree" for row in old_views if row["source_round"] == "D6")
                   and next(row for row in old_records if row["method"] == "pypi-advisory-range")["details"]["component_count"] == 165)
        self.check("old_archive_bytes_unchanged", before == {str(path.relative_to(ROOT)): digest(path.read_bytes()) for path in old_paths})


def main():
    checks = Checks()
    result = {"kind": "offline-project-delivery-reader-checks", "checks": checks.checks,
              "database_writes": 0, "target_requests": 0, "advisory_requests": 0,
              "fixtures_registered": False, "started_at": datetime.now(timezone.utc).isoformat()}
    try:
        checks.run()
        result["passed"] = True
    except Exception as exc:
        result.update(passed=False, error=type(exc).__name__ + ": " + str(exc))
    result.update(check_count=len(checks.checks), finished_at=datetime.now(timezone.utc).isoformat())
    path = checks.output / "result.json"
    path.write_bytes(encoded(result))
    print(json.dumps({"passed": result["passed"], "checks": len(checks.checks), "result": str(path)}, ensure_ascii=False))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
