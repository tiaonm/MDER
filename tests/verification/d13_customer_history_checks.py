# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Offline checks for registered customer projections and legacy read access.

Production customer bytes are read as a positive case. Mutated packages are
engineering fixtures with rebuilt manifests and source hashes; none is added to
the product catalogue. No database, service, target or advisory query is used.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import importlib.util
from io import BytesIO
import json
from pathlib import Path
import sys
from types import ModuleType
from unittest.mock import patch
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from product_console import history
from product_console import history_presentation as display
from tools.delivery_guard import scan_archive_bytes


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2,
                       allow_nan=False) + "\n").encode("utf-8")


def digest(raw):
    return sha256(raw).hexdigest()


def archive_bytes(payload):
    stream = BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, raw in sorted(payload.items()):
            archive.writestr(name, raw)
    return stream.getvalue()


class Checks:
    def __init__(self, customer):
        self.customer = customer.resolve()
        self.customer.relative_to(ROOT)
        self.raw = self.customer.read_bytes()
        with zipfile.ZipFile(BytesIO(self.raw)) as archive:
            self.payload = {name: archive.read(name) for name in archive.namelist()}
        batch = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
        self.output = ROOT / "runtime/d13/customer-history-checks" / batch
        self.output.mkdir(parents=True, exist_ok=False)
        self.checks = []
        self.number = 0

    def check(self, name, value):
        self.checks.append({"name": name, "passed": bool(value)})
        if not value:
            raise AssertionError(name)

    def definition(self, path, raw, payload):
        return {"id": "engineering-customer-quality", "title": "Flaskr customer reader check",
                "description": "Offline reader engineering fixture; not registered.",
                "domain": "quality", "format": "project_checks", "audience": "customer",
                "path": path.relative_to(ROOT).as_posix(), "sha256": digest(raw),
                **{key + "_sha256": digest(payload[name]) for key, name in (
                    ("delivery", "delivery.json"), ("manifest", "manifest.json"), ("report", "report.md"))}}

    def bundle(self, *, payload_change=None, delivery_change=None, source_change=None,
               archive_change=None, manifest_change=None):
        payload = dict(self.payload)
        if delivery_change:
            value = json.loads(payload["delivery.json"])
            delivery_change(value)
            payload["delivery.json"] = encoded(value)
        if payload_change:
            payload_change(payload)
        payload.pop("manifest.json", None)
        files = [{"path": name, "bytes": len(raw), "sha256": digest(raw)} for name, raw in sorted(payload.items())]
        manifest = {"schema": "project-check-manifest/v1", "files": files,
                    "file_count": len(files), "payload_bytes": sum(row["bytes"] for row in files)}
        if manifest_change:
            manifest_change(manifest)
        payload["manifest.json"] = encoded(manifest)
        raw = archive_bytes(payload)
        if archive_change:
            raw = archive_change(raw)
        self.number += 1
        path = self.output / ("fixture-" + str(self.number) + ".zip")
        path.write_bytes(raw)
        source = self.definition(path, raw, payload)
        if source_change:
            source_change(source)
        return source

    def load(self, source):
        with patch.object(history, "_sources", return_value=[source]):
            return history.load_source(ROOT, source["id"])

    def reject(self, name, source, codes=("unsupported", "unsafe_path", "missing_file", "digest_mismatch")):
        try:
            self.load(source)
        except history.HistoryError as exc:
            self.check(name, exc.code in codes)
        else:
            self.check(name, False)

    def change_json(self, name, change):
        def apply(payload):
            value = json.loads(payload[name])
            change(value)
            payload[name] = encoded(value)
        return apply

    def run(self):
        source = self.definition(self.customer, self.raw, self.payload)
        security_source = dict(source, id="engineering-customer-security", domain="security")
        with patch.object(history, "_sources", return_value=[source, security_source]):
            with patch("tools.delivery_guard.scan_archive_bytes", wraps=scan_archive_bytes) as scanned:
                quality_result = history.load_source(ROOT, source["id"])
            self.check("actual_registered_zip_bytes_scanned_once", scanned.call_count == 1 and scanned.call_args.args == (self.raw,))
            security_result = history.load_source(ROOT, security_source["id"])
            quality = quality_result["records"][0]
            security = security_result["records"][0]
            self.check("production_customer_149_members", len(self.payload) == len(quality["files"]) == 149)
            self.check("production_24_test_records", quality["verdict"]["counts"] == {"passed": 24, "failed": 0, "errors": 0, "skipped": 0, "total": 24})
            self.check("production_13_components", security["details"]["component_count"] == 13 and sum(security["verdict"]["counts"].values()) == 13)
            self.check("customer_audience_serialized_conditionally", quality_result["source"]["audience"] == "customer"
                       and set(quality_result["source"]) == {"id", "title", "path", "sha256", "audience"})
            self.check("external_projection_keeps_null_formal_verdict", all(
                row["source_kind"] == "external_analysis" and row["native_run_id"] is None
                and row["native_platform_run"] is False and row["new_execution"] is False
                and row["verdict"]["formal_verdict"] is None for row in (quality, security)))
            self.check("customer_scope_does_not_claim_full_original_calibration", all(
                "不能独立复核完整校准" in row["details"]["projection_scope"]
                and "派生摘录不等于内部原件" in row["details"]["integrity_scope"] for row in (quality, security)))
            self.check("actual_customer_download_same_bytes", history.read_package(ROOT, source["id"]) == self.raw)
            selected = {"report.md", "original/tests/junit.xml", "original/security/positive.json"}
            self.check("customer_selected_files_read_from_same_verified_zip", all(
                history.read_file(ROOT, source["id"], entry) == self.payload[entry["path"]]
                for entry in quality["files"] if entry["path"] in selected))
            views = [display.presentation_for(ROOT, row) for row in (quality, security)]
            target_title = json.loads(self.payload["delivery.json"])["target"]["title"]
            self.check("same_flaskr_project_two_external_methods", "Flaskr" in target_title
                       and all(view["project_name"] == target_title for view in views)
                       and views[0]["project_key"] == views[1]["project_key"]
                       and views[0]["inspection_id"] != views[1]["inspection_id"])
            try:
                history.load_source(ROOT, "unregistered-customer-upload")
            except history.HistoryError as exc:
                self.check("unregistered_customer_upload_rejected", exc.code == "unsupported")
            else:
                self.check("unregistered_customer_upload_rejected", False)

        # Every changed package below carries a freshly rebuilt complete
        # manifest and newly calculated registration hashes.
        path_samples = {
            "arbitrary_json_value": ("additional/metadata.json", encoded({"note": {"argument": "Z:/engineering-fixture/local"}})),
            "json_object_key": ("additional/metadata.json", encoded({"Z:/engineering-fixture/key": True})),
            "json_in_raw_member": ("additional/metadata.raw", encoded({"note": "Z:/engineering-fixture/local"})),
            "embedded_json_string": ("additional/metadata.json", encoded({"note": json.dumps({"argument": "Z:/engineering-fixture/local"})})),
        }
        for label, (name, body) in path_samples.items():
            bad = self.bundle(payload_change=lambda payload, name=name, body=body: payload.update({name: body}))
            self.reject("rehashed_" + label + "_path_rejected", bad, ("unsafe_path",))

        marking_cases = [
            ("source_customer_marker_missing", None, lambda value: value.pop("audience")),
            ("source_customer_marker_mismatch", None, lambda value: value.update(audience="internal")),
            ("delivery_customer_marker_missing", lambda value: value.pop("audience"), None),
            ("delivery_customer_marker_mismatch", lambda value: value.update(audience="internal"), None),
            ("customer_policy_missing", lambda value: value.pop("evidence_policy"), None),
            ("customer_policy_mismatch", lambda value: value.update(evidence_policy="other"), None),
            ("source_and_delivery_marker_removal_not_policy_bypass", lambda value: value.pop("audience"), lambda value: value.pop("audience")),
            ("registered_customer_requires_all_delivery_markers", lambda value: (value.pop("audience"), value.pop("evidence_policy")), None),
        ]
        for name, delivery_change, source_change in marking_cases:
            self.reject(name, self.bundle(delivery_change=delivery_change, source_change=source_change))

        for label, name in (
            ("calibration_original_directory", "original/security/positive/advisories/engineering.json"),
            ("calibration_query_directory", "original/security/queries/gate-django/query-page-01/request.json"),
            ("old_execution_backup", "original/execution/delivery.json"),
            ("casefold_calibration_directory", "ORIGINAL/SECURITY/POSITIVE/advisories/engineering.json"),
            ("relocated_execution_backup", "additional/original/execution/delivery.json"),
        ):
            self.reject("rehashed_" + label + "_rejected", self.bundle(
                payload_change=lambda payload, name=name: payload.update({name: b"{}"})))
        def append_calibration_directory(raw):
            stream = BytesIO(raw)
            with zipfile.ZipFile(stream, "a", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("original/security/positive/", b"")
            return stream.getvalue()
        self.reject("empty_calibration_directory_member_rejected", self.bundle(archive_change=append_calibration_directory))
        nested = archive_bytes({"engineering.json": b"{}"})
        for name in ("additional/nested.zip", "additional/nested.raw"):
            self.reject("rehashed_nested_" + Path(name).suffix[1:] + "_rejected", self.bundle(
                payload_change=lambda payload, name=name: payload.update({name: nested})))
        self.reject("rehashed_nested_tar_rejected", self.bundle(payload_change=lambda payload: payload.update({
            "additional/nested.tar": b"Engineering archive fixture"})))
        self.reject("rehashed_renamed_compressed_package_rejected", self.bundle(payload_change=lambda payload: payload.update({
            "additional/compressed.raw": b"\x1f\x8bEngineering archive fixture"})))

        summary = "original/security/positive.json"
        summary_cases = [
            ("summary_oracle_not_allowed", lambda value: value.update(oracle={})),
            ("summary_target_credit_not_boolean", lambda value: value.update(target_credit=False)),
            ("summary_target_credit_zero_required", lambda value: value.update(target_credit=1)),
            ("summary_does_not_apply_to_target", lambda value: value.update(applies_to_target=True)),
            ("summary_established_boolean_true", lambda value: value.update(established=1)),
            ("summary_schema_required", lambda value: value.update(schema="other")),
            ("summary_statement_exact", lambda value: value.update(statement="engineering changed statement")),
            ("summary_internal_hash_required", lambda value: value.update(internal_archive_sha256="bad")),
        ]
        for name, change in summary_cases:
            self.reject(name, self.bundle(payload_change=self.change_json(summary, change)))
        self.reject("customer_summary_required", self.bundle(payload_change=lambda payload: payload.pop(summary)))
        self.reject("customer_report_cannot_link_calibration_original", self.bundle(payload_change=lambda payload: payload.update({
            "report.md": payload["report.md"] + b"\n[Engineering old evidence](original/security/positive/queries/gate-django/query-page-01/response.raw)\n"})))
        self.reject("normalized_report_link_cannot_reach_calibration_original", self.bundle(payload_change=lambda payload: payload.update({
            "report.md": payload["report.md"] + b"\n[Engineering old evidence](./original/security/positive/advisories/engineering.json)\n"})))

        # Scanner success must bind this exact archive, including all findings.
        clean = scan_archive_bytes(self.raw)
        for label, changed in (
            ("false_scan_pass", {"portability_passed": False}),
            ("nonempty_scan_findings", {"findings": [{"kind": "engineering-finding"}]}),
            ("different_scanned_archive", {"archive_sha256": "0" * 64}),
        ):
            with patch("tools.delivery_guard.scan_archive_bytes", return_value={**clean, **changed}):
                self.reject(label + "_rejected", source, ("unsafe_path",))
        bad_source = dict(source, sha256="0" * 64)
        with patch("tools.delivery_guard.scan_archive_bytes", wraps=scan_archive_bytes) as scanned:
            self.reject("frozen_archive_hash_before_scan", bad_source, ("digest_mismatch",))
        self.check("unbound_zip_never_reaches_customer_scan", not scanned.called)
        incomplete = self.bundle(manifest_change=lambda value: value["files"].pop())
        with patch("tools.delivery_guard.scan_archive_bytes", wraps=scan_archive_bytes) as scanned:
            self.reject("complete_manifest_checked_before_scan", incomplete, ("missing_file",))
        self.check("incomplete_manifest_never_reaches_customer_scan", not scanned.called)

        self.legacy_checks()
        self.check("production_customer_archive_unchanged", self.customer.read_bytes() == self.raw)

    def legacy_checks(self):
        definitions = history._sources()
        internal_sources = [row for row in definitions if row.get("format") == "project_checks"
                            and row.get("audience") != "customer" and row["path"].endswith("-report-v3.zip")]
        self.check("two_original_d13_sources_retained", len(internal_sources) == 2)
        for source in internal_sources:
            original_raw = (ROOT / source["path"]).read_bytes()
            blocked = dict(source, customer_export_blocked=True)
            with patch.object(history, "_sources", return_value=[blocked]):
                result = history.load_source(ROOT, blocked["id"])
                self.check("internal_source_serialization_unchanged_" + source["domain"], set(result["source"]) == {"id", "title", "path", "sha256"})
                entry = next(row for row in result["records"][0]["files"] if row["path"] == "original/tests/junit.xml")
                with zipfile.ZipFile(BytesIO(original_raw)) as archive:
                    expected = archive.read(entry["path"])
                self.check("blocked_export_preserves_internal_file_read_" + source["domain"], history.read_file(ROOT, blocked["id"], entry) == expected)
                try:
                    history.read_package(ROOT, blocked["id"])
                except history.HistoryError as exc:
                    self.check("old_customer_export_explicitly_blocked_" + source["domain"], exc.code == "customer_export_blocked")
                else:
                    self.check("old_customer_export_explicitly_blocked_" + source["domain"], False)
            self.check("original_d13_zip_bytes_unchanged_" + source["domain"], (ROOT / source["path"]).read_bytes() == original_raw)

        old = [row for row in definitions if row.get("format") != "project_checks"]
        old_before = {row["path"]: digest((ROOT / row["path"]).read_bytes()) for row in old}
        baseline_raw = (ROOT / "runtime/d12/baselines/product-console-0.4.0rc3.json").read_bytes()
        self.check("frozen_d12_reference_baseline", digest(baseline_raw) == "eaa5ac272668f1cf3b180f2398ce6a20646f46c7c4d5e1ee09c2894a56be3d81")
        baseline = json.loads(baseline_raw)
        package_name = "_d13_customer_frozen_reference"
        package = ModuleType(package_name)
        package.__path__ = [str(ROOT / "releases/product-console-0.4.0rc3/product_console")]
        sys.modules[package_name] = package
        references = {}
        for name in ("history", "history_presentation"):
            relative = "product_console/" + name + ".py"
            path = ROOT / "releases/product-console-0.4.0rc3" / relative
            self.check("frozen_reference_" + name, digest(path.read_bytes()) == baseline["files"][relative])
            specification = importlib.util.spec_from_file_location(package_name + "." + name, path)
            module = importlib.util.module_from_spec(specification)
            sys.modules[specification.name] = module
            specification.loader.exec_module(module)
            references[name] = module
        current = [history.load_source(ROOT, row["id"]) for row in old]
        previous = [references["history"].load_source(ROOT, row["id"]) for row in old]
        self.check("old_eight_source_serializations_and_sixteen_records_identical", len(old) == 8
                   and sum(len(row["records"]) for row in current) == 16 and encoded(current) == encoded(previous))
        current_views = [display.presentation_for(ROOT, record) for row in current for record in row["records"]]
        previous_views = [references["history_presentation"].presentation_for(ROOT, record) for row in previous for record in row["records"]]
        self.check("old_eight_source_presentations_identical", encoded(current_views) == encoded(previous_views))
        self.check("old_eight_archive_digests_unchanged", old_before == {row["path"]: digest((ROOT / row["path"]).read_bytes()) for row in old})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--customer", required=True, type=Path, help="Existing new customer ZIP; read only.")
    args = parser.parse_args()
    checks = Checks(args.customer)
    result = {"schema": "d13-customer-history-check/v1", "checks": checks.checks,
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
