"""External-client protocol/ZIP checks; no TLS server, PG, daemon or project.

The HTTP/report boundary is an explicit fixture. Original receipt signatures
use the collected public key; NEW fixture proofs use an independent test key.
This does not assert real database commit or real stopped-resource observation.
"""
from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_d4_stopped_recovery as client
from test_d4_recovery_control import StoppedFixture, temporary
from quality_platform.d2_common import canonical, verify
from quality_platform.d4_control import evidence_subject, digest


class ClientTests(unittest.TestCase):
    def prepare(self, folder, *, committed=False):
        f = StoppedFixture(folder)
        private = f.root / "private"; private.mkdir()
        public = f.root / "original-public.pem"; public.write_bytes(f.raws["receipt-public.pem"])
        f.payload.update(expected_version=7, idempotency_key="approved-stopped-removed-" + client.RUN)
        request = canonical(f.payload) + b"\n"
        (f.directory / "request.json").write_bytes(request)
        f.files["request.json"] = request
        for entry in f.body["files"]:
            if entry["path"] == "request.json":entry.update(size_bytes=len(request), sha256=client.sha(request))
        path = private / "case.json"; case_raw = canonical(f.case) + b"\n"; path.write_bytes(case_raw)
        f.repo.case_sha256 = f.body["case_sha256"] = client.sha(case_raw)
        f.body["request_digest"] = digest(f.payload)
        envelope = f.envelope()
        f.repo.validate_proof(envelope, f.m, f.original, f.payload)
        proof_ref = f.repo.persist_proof(envelope, f.body)
        inputs = {f.m["task_id"] + "/" + name[len("intake/"):]: raw for name, raw in f.raws.items() if name.startswith("intake/")}
        f.repo.store.finish(f.repo.store.stage("pytest", evidence_subject(f.original), inputs))
        settings = private / "operator-client.json"
        settings.write_bytes(canonical({"url": "https://127.0.0.1:18557", "cert": "unused", "key": "unused", "ca": "unused",
                                       "project_ref": f.m["project_ref"], "scope_id": f.m["scope_id"]}))
        after = {"schema": client.REPORT_SCHEMA, "proof_kind": "stopped_removed", "run_id": client.RUN, "operation_id": client.OPERATION,
            "unknown_digest": client.UNKNOWN_DIGEST, "source_execution_binding": f.source, "management_binding": f.management,
            "resolution_digest": digest(envelope), "resolution_seq": 11, "resolution_envelope": envelope, "proof_reference": proof_ref,
            "observation_id": str(uuid4()), "row_version": 9, "execution_state": "cancelled", "execution_outcome": "cancelled", "cleanup_state": "cleaned",
            "cleanup_confirmed": True, "responsibility_retained": False, "target_lock_absent": True, "reservations_settled": True,
            "resolution_signature_verified": True, "original_evidence_verified": True, "management_proof_verified": True,
            "pending_management_request": None}
        before = {**deepcopy(after), "resolution_digest": None, "resolution_seq": None, "resolution_envelope": None, "proof_reference": None,
            "observation_id": None, "row_version": 7, "execution_state": "cancel_requested", "execution_outcome": "cancel_requested", "cleanup_state": "pending",
            "cleanup_confirmed": False, "responsibility_retained": True, "target_lock_absent": False, "reservations_settled": False,
            "resolution_signature_verified": False, "original_evidence_verified": False, "management_proof_verified": False}
        args = SimpleNamespace(client_settings=settings, platform_root=f.root / "new-platform", baseline_path=f.root / "new-baseline.json",
            case_path=path, receipt_public_key=public, store_root=f.root / "store", management_proof_root=f.repo.management_root, output_root=f.root / "public")
        state = {"committed": committed, "accepted_claims": 0, "requests": []}
        def post(operation, route, payload):
            state["requests"].append((route, deepcopy(payload)))
            if route == "/management/report":status, response = 200, deepcopy(after if state["committed"] else before)
            elif route == "/management/resolve":
                if set(payload) != set(f.payload):status, response = 403, {"ok": False, "error": "D4_FIELDS_INVALID"}
                elif payload["run_id"] != client.RUN or payload["unknown_digest"] != client.UNKNOWN_DIGEST:
                    status, response = 403, {"ok": False, "error": "D4_MANAGEMENT_CASE_DENIED"}
                elif payload != f.payload:status, response = 403, {"ok": False, "error": "D4_MANAGEMENT_INTENT_REPLAY_CONFLICT" if state["committed"] else "CAS_MISMATCH"}
                else:
                    response = deepcopy(after); response["replayed"] = state["committed"]
                    if not state["committed"]:state["accepted_claims"] += 1
                    state["committed"] = True; status = 200
            else:raise AssertionError("no business or arbitrary route is allowed")
            operation.calls.append({"route": route, "payload": payload, "status": status, "response": response})
            return status, response
        def independently_verify(envelope, unused_path):
            # The original public key/private key never leaves its provenance.
            # New component proofs are signed by a separate temporary test key.
            return verify(envelope, public if envelope == f.original_envelope else f.pub)
        return f, args, state, post, independently_verify

    def execute_fixture(self, folder, *, committed=False):
        f, args, state, post, verify_fixture = self.prepare(folder, committed=committed)
        with patch.object(client, "bootstrap_release", return_value="b" * 64), patch.object(client.Acceptance, "post", new=post), \
                patch("quality_platform.__version__", "0.4.0rc5"), patch("quality_platform.d2_common.verify", side_effect=verify_fixture), \
                patch.object(sys, "path", list(sys.path)), redirect_stdout(StringIO()):
            operation = client.Acceptance(args)
            self.assertEqual(operation.execute(), 0)
        return f, args, state, operation, json.loads((operation.output / "result.json").read_bytes())

    def test_default_performs_no_task_io_or_remote_request(self):
        argv = []
        for name in ("client-settings", "platform-root", "baseline-path", "case-path", "receipt-public-key", "store-root", "management-proof-root", "output-root"):
            argv.extend(["--" + name, "nonexistent-" + name])
        with patch.object(client.Acceptance, "execute", side_effect=AssertionError("unexpected task IO")), redirect_stdout(StringIO()) as output:
            self.assertEqual(client.main(argv), 0)
        self.assertEqual(json.loads(output.getvalue())["side_effects"], "none")

    def test_fixed_tls_transport_never_uses_old_or_normal_service_port(self):
        args = SimpleNamespace(); operation = client.Acceptance(args)
        operation.client = {"ca": "unused", "cert": "unused", "key": "unused"}
        from unittest.mock import Mock
        connection = Mock(); response = connection.getresponse.return_value
        response.status = 200; response.read.return_value = b'{"ok":true}'
        with patch.object(client.ssl, "create_default_context"), patch.object(client.http.client, "HTTPSConnection", return_value=connection) as constructor:
            self.assertEqual(operation.post("/management/report", {"run_id": client.RUN}), (200, {"ok": True}))
        self.assertEqual(constructor.call_args.args[:2], ("127.0.0.1", 18557))
        connection.close.assert_called_once()

    def test_fresh_protocol_rejects_wrong_case_resource_and_stale_before_one_accepted_command(self):
        with temporary() as folder:
            f, args, state, operation, result = self.execute_fixture(folder)
            self.assertTrue(result["successful"]); self.assertEqual(state["accepted_claims"], 1)
            self.assertEqual(result["business_actions"], 0)
            names = {item["name"] for item in result["checks"]}
            self.assertTrue({"wrong_run_rejected", "wrong_unknown_digest_rejected", "caller_container_path_rejected", "stale_cas_rejected_before_management_intent"} <= names)
            self.assertEqual({route for route, payload in state["requests"]}, {"/management/report", "/management/resolve"})
            self.assertEqual(result["result"]["original_formal_checks"], 0)
            self.assertEqual(result["result"]["original_junit_records"]["passed"], 1)
            self.assertEqual(result["result"]["execution_outcome"], "cancelled")

    def test_zip_preserves_raw_originals_and_all_links_without_duplicate_extracted_report(self):
        with temporary() as folder:
            f, args, state, operation, result = self.execute_fixture(folder)
            bundle = operation.output / result["result"]["report_zip"]
            with zipfile.ZipFile(bundle) as archive:
                report = archive.read("report.md").decode("utf-8")
                for key in ("目标：", "0.4.0rc4", "0.4.0rc5", "原正式检查明细仍为 0", "cancelled", "不做质量/安全判定", "not_recorded_in_original", client.TEMPLATE):self.assertIn(key, report)
                self.assertNotIn("C:/", report); self.assertNotIn("/srv/", report); self.assertNotIn("created_never_started", report)
                for name in ("manifest", "journal", "unknown"):
                    self.assertEqual(archive.read("original-" + name + ".json"), f.raws[name + ".json"])
                for name, raw in f.raws.items():
                    if name.startswith("intake/"):self.assertEqual(archive.read("evidence/" + client.RUN + "/" + f.m["task_id"] + "/" + name[len("intake/"):]), raw)
                export = {name: archive.read(name) for name in archive.namelist()}
                self.assertTrue(client.portable_export(export))
                self.assertEqual(archive.read("source/report-template.md"), Path(client.__file__).with_name(client.TEMPLATE_FILE).read_bytes())
                self.assertEqual(archive.read("source/renderer.py"), Path(client.__file__).read_bytes())
            self.assertFalse((operation.output / "report.md").exists())

    def test_committed_resume_uses_original_signed_command_without_a_second_claim(self):
        with temporary() as folder:
            f, args, state, operation, result = self.execute_fixture(folder, committed=True)
            self.assertTrue(result["result"]["resumed_from_committed_fact"])
            self.assertEqual(state["accepted_claims"], 0)
            self.assertNotIn("stale_cas_rejected_before_management_intent", {x["name"] for x in result["checks"]})

    def test_portable_members_and_links_reject_absolute_escape_backslash_and_missing_target(self):
        for path in ("/absolute", "../escape", "C:/secret", "dir\\file", "a/../b"):
            with self.subTest(path=path), self.assertRaises(ValueError):client.portable_export({"report.md": b"[x](./ok)", "ok": b"1", path: b"x"})
        for target in ("https://example.invalid", "../outside", "./missing"):
            with self.subTest(target=target), self.assertRaises(ValueError):client.portable_export({"report.md": ("[x](" + target + ")").encode()})

    def test_template_is_fixed_and_missing_fields_are_not_silently_hidden(self):
        raw = Path(client.__file__).with_name(client.TEMPLATE_FILE).read_bytes()
        self.assertEqual(client.sha(raw), client.TEMPLATE_SHA256)
        with self.assertRaises(KeyError):client.render_record(raw, {})


if __name__ == "__main__":unittest.main(verbosity=2)
