"""Read-only stopped-container proof acceptance and portable record; inert by default."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import http.client
import json
from pathlib import Path, PurePosixPath
import re
import ssl
import stat
from string import Template
import sys
import time
from uuid import uuid4
import zipfile

from run_d4_checks import bootstrap_release, strict_json, canonical

TEMPLATE = "d4-stopped-management-record/m1"
RUN = "a4cb226f-6fd3-4360-aa84-12cfee1edca3"
OPERATION = "71417056-0b45-4911-96a0-e35dd8e46a38"
UNKNOWN_DIGEST = "cf5164b0b0903f0116bbbc3662e2b09e9caf87639becfde576cbb985026a29cb"
SOURCE_BASELINE = "9bd30e2f7e981ae06c33d2b789362f221705212b99743dfce9f07a5e42b6c390"
REPORT_SCHEMA = "d4-stopped-removed-management-report/v1"
TEMPLATE_FILE = "d4_stopped_management_record_m1.md"
TEMPLATE_SHA256 = "3b30940def96e823b7b2c4b1e034b07bd1f5db9a02eb97c68996d49055251b4f"
ORIGINAL_SHA256 = {"manifest": "92f6b09094a7dfacec7b21b81fa4a196a310a6f86f86fb514d1f9c358e6a7645",
                   "unknown": "79c1c4320b75548518e4fdc967c474f84c524b61c109212fdb4161c7c627b885",
                   "journal": "c01b3ab2bd67f808692c2b7678aa0022a0ff0f97aa9cd077e81d00d585036ba1"}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def now():
    return datetime.now(timezone.utc).isoformat()


def put(path, value):
    with Path(path).open("xb") as stream:
        stream.write(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False).encode("utf-8") + b"\n")


def isolated_output_root(args):
    """Resolve only after rejecting dot traversal and every existing link."""
    protected = (args.platform_root, args.store_root, args.management_proof_root, args.case_path.parent)
    paths = (args.output_root, *protected)
    normalized = []
    for value in paths:
        path = value.absolute()
        if ".." in path.parts:
            raise ValueError("acceptance paths cannot contain parent traversal")
        for part in (*reversed(path.parents), path):
            try:
                info = part.lstat()
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                raise ValueError("acceptance path traverses a link")
        normalized.append(path.resolve(strict=False))
    output, *boundaries = normalized
    if any(output.is_relative_to(boundary) for boundary in boundaries):
        raise ValueError("acceptance output must be separate from releases, evidence, proofs and private profiles")
    return output


def render_record(template, values):
    if type(template) is not bytes or len(template) > 64 * 1024:
        raise ValueError("bounded report template required")
    return Template(template.decode("utf-8")).substitute(values).encode("utf-8")


def portable_export(export):
    if type(export) is not dict or not 1 <= len(export) <= 64:
        raise ValueError("bounded portable file set required")
    seen, total = set(), 0
    for name, raw in export.items():
        path = PurePosixPath(name)
        if (type(name) is not str or path.is_absolute() or "\\" in name or ":" in name
                or any(part in {".", ".."} for part in path.parts) or path.as_posix() != name
                or name.casefold() in seen or type(raw) is not bytes or len(raw) > 2 * 1024 * 1024):
            raise ValueError("portable member boundary invalid")
        seen.add(name.casefold()); total += len(raw)
    if total > 16 * 1024 * 1024:
        raise ValueError("portable total byte limit")
    links = re.findall(r"\]\(([^)]+)\)", export["report.md"].decode("utf-8"))
    if not links or any(not link.startswith("./") or link[2:] not in export for link in links):
        raise ValueError("report navigation must resolve inside the package")
    return True


class Acceptance:
    def __init__(self, args):
        self.args, self.checks, self.calls = args, [], []
        self.started, self.tick = now(), time.monotonic()

    def check(self, name, ok):
        self.checks.append({"name": name, "status": "passed" if ok else "failed", "at": now()})
        if not ok:
            raise ValueError("D4_MANAGEMENT_ACCEPTANCE:" + name)

    def post(self, route, payload):
        context = ssl.create_default_context(cafile=self.client["ca"])
        context.load_cert_chain(self.client["cert"], self.client["key"])
        connection = http.client.HTTPSConnection("127.0.0.1", 18557, context=context, timeout=60)
        try:
            connection.request("POST", route, body=canonical(payload), headers={"Content-Type": "application/json"})
            response = connection.getresponse()
            raw = response.read(256 * 1024 + 1)
            if len(raw) > 256 * 1024:
                raise ValueError("management response limit")
            value = strict_json(raw)
            self.calls.append({"route": route, "payload": payload, "status": response.status, "at": now(), "response": value})
            return response.status, value
        finally:
            connection.close()

    def run(self):
        a = self.args
        baseline = bootstrap_release(a.platform_root, a.baseline_path)
        sys.path.insert(0, str(a.platform_root / "src"))
        from quality_platform import __version__
        from quality_platform.d2_common import verify
        from quality_platform.d4_evidence import D4EvidenceStore
        from quality_platform.d4_control import evidence_subject
        from quality_platform.release import regular_path
        from quality_platform.d4_junit import observe_pytest
        source_raw = regular_path(Path(__file__)).read_bytes()
        template_raw = regular_path(Path(__file__).with_name(TEMPLATE_FILE)).read_bytes()
        self.check("bounded_named_report_template_before_management_request", 0 < len(template_raw) <= 64 * 1024 and sha(template_raw) == TEMPLATE_SHA256)
        self.client = strict_json(regular_path(a.client_settings).read_bytes())
        self.check("only_fixed_management_loopback_client", set(self.client) == {"url", "cert", "key", "ca", "project_ref", "scope_id"}
                   and self.client["url"] == "https://127.0.0.1:18557")
        case_raw = regular_path(a.case_path).read_bytes()
        case = strict_json(case_raw)
        self.check("only_fixed_original_started_removed_case_and_source_release", case.get("schema") == "d4-stopped-removed-case/v1"
                   and case.get("proof_kind") == "stopped_removed" and case["bindings"]["run_id"] == RUN
                   and case["bindings"]["operation_id"] == OPERATION and case["original"]["unknown"]["digest"] == UNKNOWN_DIGEST
                   and case["source_release"]["version"] == "0.4.0rc4" and case["source_release"]["baseline_sha256"] == SOURCE_BASELINE
                   and __version__ == "0.4.0rc5" and all(case["original"][name]["sha256"] == value for name, value in ORIGINAL_SHA256.items()))
        self.check("client_scope_matches_protected_single_case", self.client["scope_id"] == case["bindings"]["scope_id"])
        run = case["bindings"]["run_id"]
        status, before = self.post("/management/report", {"run_id": run})
        self.check("management_report_authenticated_and_source_bound", status == 200 and before.get("schema") == REPORT_SCHEMA
                   and before.get("proof_kind") == "stopped_removed" and before["run_id"] == run
                   and before["operation_id"] == case["bindings"]["operation_id"]
                   and before["unknown_digest"] == case["original"]["unknown"]["digest"]
                   and before["source_execution_binding"] == {"execution_platform_version": case["source_release"]["version"],
                       "execution_baseline_sha256": case["source_release"]["baseline_sha256"]}
                   and before["management_binding"] == {"management_platform_version": __version__, "management_baseline_sha256": baseline})
        resumed = before["responsibility_retained"] is False and before["resolution_digest"] is not None
        if resumed:
            completed_proof = verify(before["resolution_envelope"], a.receipt_public_key)
            entry = next(item for item in completed_proof["files"] if item["path"] == "request.json")
            raw = regular_path(a.management_proof_root / case["bindings"]["operation_id"] / "proof/request.json").read_bytes()
            payload = strict_json(raw)
            self.check("committed_resume_uses_original_signed_command_only", sha(canonical(before["resolution_envelope"])) == before["resolution_digest"]
                       and sha(raw) == entry["sha256"] and len(raw) == entry["size_bytes"]
                       and sha(canonical(payload)) == completed_proof["request_digest"]
                       and all(before.get(key) is True for key in ("resolution_signature_verified", "original_evidence_verified", "management_proof_verified")))
        else:
            self.check("original_case_still_retains_responsibility_before_first_resolution", before["responsibility_retained"] is True
                       and before["observation_id"] is None and before["resolution_digest"] is None)
            payload = before.get("pending_management_request") or {"run_id": run,
                "unknown_digest": case["original"]["unknown"]["digest"], "expected_version": before["row_version"],
                "idempotency_key": "approved-stopped-removed-" + run}
        self.check("only_original_four_field_management_command", set(payload) == {"run_id", "unknown_digest", "expected_version", "idempotency_key"}
                   and payload["run_id"] == run and payload["unknown_digest"] == case["original"]["unknown"]["digest"]
                   and type(payload["expected_version"]) is int and payload["expected_version"] > 0
                   and type(payload["idempotency_key"]) is str and 0 < len(payload["idempotency_key"]) <= 128)
        # These requests must all fail before provider dispatch or a valid claim.
        negative = [("wrong_run_rejected", {**payload, "run_id": "00000000-0000-4000-8000-000000000001"}),
                    ("wrong_unknown_digest_rejected", {**payload, "unknown_digest": "0" * 64}),
                    ("caller_container_path_rejected", {**payload, "container_id": case["container"]["container_id"]})]
        if not resumed and before.get("pending_management_request") is None:
            negative.append(("stale_cas_rejected_before_management_intent", {**payload, "expected_version": before["row_version"] + 10}))
        for name, value in ([] if resumed else negative):
            code, result = self.post("/management/resolve", value)
            self.check(name, code in {403, 409, 422} and result.get("ok") is False)
        put(self.output / "original-management-command.json", payload)
        status, resolved = self.post("/management/resolve", payload)
        self.check("original_operation_management_resolution_committed", status == 200 and resolved.get("responsibility_retained") is False)
        status, after = self.post("/management/report", {"run_id": run})
        self.check("new_resolution_and_original_evidence_verified_by_manager", status == 200
                   and after.get("schema") == REPORT_SCHEMA and after.get("proof_kind") == "stopped_removed"
                   and all(after.get(key) is True for key in ("resolution_signature_verified", "original_evidence_verified", "management_proof_verified",
                       "cleanup_confirmed", "target_lock_absent", "reservations_settled"))
                   and after["execution_outcome"] in {"error", "cancelled"} and after["execution_state"] == after["execution_outcome"]
                   and after["cleanup_state"] == "cleaned" and after["responsibility_retained"] is False
                   and after["observation_id"] is not None and after["resolution_seq"] > 0)
        code, replay = self.post("/management/resolve", payload)
        self.check("same_management_command_replays_one_resolution_and_observation", code == 200 and replay.get("replayed") is True
                   and all(replay[key] == after[key] for key in ("resolution_digest", "resolution_seq", "observation_id", "row_version")))
        code, conflict = self.post("/management/resolve", {**payload, "expected_version": payload["expected_version"] + 1})
        self.check("same_key_changed_payload_rejected_after_commit", code in {403, 409} and conflict.get("ok") is False)
        original_raw = regular_path(Path(case["original"]["unknown"]["path"])).read_bytes()
        self.check("original_unknown_raw_bytes_unchanged", sha(original_raw) == case["original"]["unknown"]["sha256"])
        original_journal_raw = regular_path(Path(case["original"]["journal"]["path"])).read_bytes()
        self.check("original_journal_raw_bytes_unchanged", sha(original_journal_raw) == case["original"]["journal"]["sha256"])
        original_envelope = strict_json(original_raw)
        original = verify(original_envelope, a.receipt_public_key)
        proof = verify(after["resolution_envelope"], a.receipt_public_key)
        self.check("both_original_and_new_envelope_signatures_bound", sha(canonical(original_envelope)) == after["unknown_digest"]
                   and sha(canonical(after["resolution_envelope"])) == after["resolution_digest"]
                   and proof["unknown_digest"] == after["unknown_digest"] and proof["request_digest"] == sha(canonical(payload))
                   and proof["case_sha256"] == sha(case_raw))
        self.check("new_stopped_proof_preserves_original_unknown_and_has_no_business_action", original["status"] == "unknown"
                   and original["error"] == "DOCKER_STOP_UNCONFIRMED" and original["started_at"] is not None
                   and original["cleanup"]["confirmed"] is True and proof["schema"] == "d4-stopped-removed-proof/v1"
                   and proof["proof_kind"] == "stopped_removed" and proof["new_business_actions"] == 0
                   and proof["source_execution_platform_version"] == "0.4.0rc4"
                   and proof["source_execution_baseline_sha256"] == SOURCE_BASELINE
                   and proof["management_platform_version"] == __version__ and proof["management_baseline_sha256"] == baseline
                   and proof["stopped_removed"]["original_receipt_sha256"] == sha(original_raw)
                   and proof["stopped_removed"]["journal_sha256"] == sha(original_journal_raw)
                   and proof["stopped_removed"]["first_stop_diagnostics"] == "not_recorded_in_original"
                   and proof["stopped_removed"]["intake_files"] == original["intake"]["files"])
        original_manifest_raw = regular_path(Path(case["original"]["manifest"]["path"])).read_bytes()
        original_manifest = strict_json(original_manifest_raw)
        self.check("export_target_revision_from_original_bound_manifest", sha(original_manifest_raw) == case["original"]["manifest"]["sha256"]
                   and sha(canonical(original_manifest)) == original["manifest_digest"] == case["original"]["manifest"]["digest"])
        store = D4EvidenceStore(a.store_root)
        manifest_raw = regular_path(a.store_root / "evidence" / run / "manifest.json").read_bytes()
        reference = {"manifest_ref": "evidence/" + run + "/manifest.json", "manifest_sha256": sha(manifest_raw)}
        checked = store.verify(reference, expected_subject=evidence_subject(original))
        self.check("export_original_files_match_original_signed_intake", checked["available"] is True and checked["files"] == original["intake"]["files"])
        export = {reference["manifest_ref"]: manifest_raw, "original-unknown.json": original_raw, "original-manifest.json": original_manifest_raw,
                  "original-journal.json": original_journal_raw,
                  "resolution.json": canonical(after["resolution_envelope"]) + b"\n",
                  "management-report.json": canonical(after) + b"\n", "source/renderer.py": source_raw,
                  "source/report-template.md": template_raw}
        for item in checked["files"]:
            raw = regular_path(a.store_root / "evidence" / run / item["path"]).read_bytes()
            self.check("export_original_byte_match:" + item["path"], len(raw) == item["size_bytes"] and sha(raw) == item["sha256"])
            export["evidence/" + run + "/" + item["path"]] = raw
        ref = after["proof_reference"]
        proof_manifest_raw = regular_path(a.management_proof_root / ref["manifest_ref"]).read_bytes()
        proof_manifest = strict_json(proof_manifest_raw)
        self.check("export_management_manifest_and_signed_filelist_bound", sha(proof_manifest_raw) == ref["manifest_sha256"]
                   and proof_manifest["files"] == proof["files"] and proof_manifest["envelope_digest"] == after["resolution_digest"])
        export["management/proof-manifest.json"] = proof_manifest_raw
        for item in proof["files"]:
            self.check("management_proof_export_path:" + item["path"], PurePosixPath(item["path"]).name == item["path"] and item["path"] not in {".", ".."})
            raw = regular_path(a.management_proof_root / case["bindings"]["operation_id"] / "proof" / item["path"]).read_bytes()
            self.check("management_proof_export_sha:" + item["path"], len(raw) == item["size_bytes"] and sha(raw) == item["sha256"])
            export["management/" + item["path"]] = raw
        prefix = "evidence/" + run + "/" + original["task_id"] + "/"
        observation = strict_json(export[prefix + "observation.json"])
        execution_raw, junit_raw = export[prefix + "pytest/execution.json"], export[prefix + "pytest/junit.xml"]
        execution = strict_json(execution_raw)
        parsed = observe_pytest(execution["exit_code"], junit_raw, exit_reason=execution["exit_reason"])
        counts = (parsed.get("junit") or {}).get("counts")
        self.check("original_xml_one_pass_is_separate_from_original_empty_formal_checks", parsed["collection_error"] is None
                   and parsed["tool_status"] == "observed_consistent" and execution["exit_code"] == 0
                   and counts == {"records": 1, "passed": 1, "failed": 0, "errors": 0, "skipped": 0, "xfail": 0}
                   and observation["checks"] == [] and observation["coverage"]["nodes"]["started"] == 1
                   and observation["coverage"]["pytest"] == {"records": None, "failures": None, "errors": None, "skipped": None}
                   and observation["error"] == original["error"])
        # This is a separate management projection. It never edits the raw
        # observation, original coverage, XML or original signed receipt.
        generated = now()
        elapsed = (datetime.fromisoformat(execution["finished_at"].replace("Z", "+00:00"))
                   - datetime.fromisoformat(execution["started_at"].replace("Z", "+00:00"))).total_seconds()
        export["report.md"] = render_record(template_raw, {
            "target": original["target_ref"], "snapshot": original["target_snapshot_id"],
            "revision": original_manifest["project"]["startup"]["snapshot"]["revision"], "run_id": run,
            "original_error": original["error"], "source_version": original["execution_platform_version"], "source_baseline": SOURCE_BASELINE,
            "started_at": execution["started_at"], "finished_at": execution["finished_at"], "elapsed_seconds": f"{elapsed:.3f}",
            "exit_code": execution["exit_code"], "exit_reason": execution["exit_reason"],
            "junit_records": counts["records"], "junit_passed": counts["passed"], "junit_failed": counts["failed"], "junit_errors": counts["errors"], "junit_skipped": counts["skipped"],
            "formal_checks": len(observation["checks"]), "observed_at": proof["observed_at"], "execution_outcome": after["execution_outcome"],
            "evidence_manifest": reference["manifest_ref"], "execution_path": prefix + "pytest/execution.json", "junit_path": prefix + "pytest/junit.xml", "observation_path": prefix + "observation.json",
            "execution_sha256": sha(execution_raw), "junit_sha256": sha(junit_raw), "management_version": __version__, "management_baseline": baseline,
            "template_version": TEMPLATE, "generated_at": generated, "renderer_sha256": sha(export["source/renderer.py"]), "template_sha256": sha(template_raw)})
        self.check("portable_report_relative_links_resolve_to_exact_original_members", portable_export(export))
        bundle = self.output / "management-record.zip"
        with zipfile.ZipFile(bundle, "x", compression=zipfile.ZIP_DEFLATED) as archive:
            for path, raw in sorted(export.items()):
                archive.writestr(path, raw)
        with zipfile.ZipFile(bundle) as archive:
            self.check("portable_zip_originals_reopened_and_verified", set(archive.namelist()) == set(export)
                       and all(archive.read(name) == raw for name, raw in export.items()))
        self.check("final_full_platform_baseline_unchanged", bootstrap_release(a.platform_root, a.baseline_path) == baseline)
        self.check("executed_client_source_unchanged_during_acceptance", regular_path(Path(__file__)).read_bytes() == source_raw)
        put(self.output / "report-before.json", before)
        put(self.output / "report-after.json", after)
        return {"run_id": run, "operation_id": case["bindings"]["operation_id"], "resolution_digest": after["resolution_digest"],
                "resolution_seq": after["resolution_seq"], "execution_outcome": after["execution_outcome"],
                "report_zip": bundle.name, "report_zip_sha256": sha(bundle.read_bytes()), "source_execution_binding": after["source_execution_binding"],
                "management_binding": after["management_binding"], "responsibility_retained": False,
                "resumed_from_committed_fact": resumed, "proof_kind": "stopped_removed", "original_formal_checks": len(observation["checks"]),
                "original_junit_records": counts, "template_version": TEMPLATE, "template_sha256": sha(template_raw),
                "renderer_sha256": sha(export["source/renderer.py"])}

    def execute(self):
        output_root = isolated_output_root(self.args)
        self.output = output_root / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8])
        self.output.mkdir(parents=True, exist_ok=False)
        result, error = {}, None
        try:
            result = self.run()
        except Exception as exc:
            error = getattr(exc, "code", str(exc) if isinstance(exc, ValueError) else type(exc).__name__)
        body = {"schema": "d4-management-acceptance/v1", "started_at": self.started, "finished_at": now(),
                "elapsed_seconds": time.monotonic() - self.tick, "successful": error is None, "error": error,
                "checks": self.checks, "calls": self.calls, "result": result, "business_actions": 0,
                "proof_kind": "stopped_removed", "original_execution_not_repeated": True,
                "human_hours": None, "human_hours_source": "not registered; never inferred from machine time"}
        put(self.output / "result.json", body)
        print(json.dumps({"result": str(self.output / "result.json"), "successful": error is None,
                          "error": error, "checks": len(self.checks)}, ensure_ascii=False))
        return 0 if error is None else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("client-settings", "platform-root", "baseline-path", "case-path", "receipt-public-key", "store-root", "management-proof-root", "output-root"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args(argv)
    if not args.execute:
        print(json.dumps({"prepared_only": True, "side_effects": "none", "scope": "approved original operation only"}))
        return 0
    return Acceptance(args).execute()


if __name__ == "__main__":
    raise SystemExit(main())
