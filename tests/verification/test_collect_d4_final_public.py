"""Offline collector boundary tests; no VM/network/database/Docker access."""
from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
import base64
import io
import json
from pathlib import Path
import stat
import sys
import tarfile
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import collect_d4_final_public as collect

RUN = "031c6914-9cf8-48ed-8b1b-de1d427d4156"
BATCH = "20261023T040000Z-1234abcd"


def pack_zip(files, *, extra=None):
    memory = io.BytesIO()
    with zipfile.ZipFile(memory, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, value in files.items(): archive.writestr(name, value)
        if extra is not None: archive.writestr(*extra)
    return memory.getvalue()


def normal_files():
    value = b"original stdout bytes\n"
    file_path = "task/stdout.log"
    prefix = "evidence/" + RUN + "/"
    manifest = {"schema": "d4-evidence-manifest/v1", "kind": "pytest", "subject": {"run_id": RUN},
        "files": [{"path": file_path, "size_bytes": len(value), "sha256": collect.sha(value)}]}
    return {"report.md": ("# Report\n[manifest](./" + prefix + "manifest.json)\n[stdout](./" + prefix + file_path + ")\n").encode(),
        "report_context.json": collect.encoded({"run": {"run_id": RUN}}), prefix + "manifest.json": collect.encoded(manifest), prefix + file_path: value}


def management_files():
    files = normal_files(); del files["report_context.json"]
    values = {name: b"{}\n" for name in collect.MANAGEMENT_FILES}
    rows = [{"path": name, "size_bytes": len(value), "sha256": collect.sha(value)} for name, value in sorted(values.items())]
    envelope = {"body": {"schema": "d4-created-never-started-proof/v1", "run_id": RUN, "files": rows}, "signature": "public-signature"}
    proof = {"schema": "d4-management-proof-manifest/v1", "files": rows, "envelope_digest": collect.sha(collect.canonical(envelope))}
    files.update({"management/" + name: value for name, value in values.items()})
    files.update({name: b"{}\n" for name in ("original-unknown.json", "original-manifest.json", "original-journal.json", "management-report.json")})
    files.update({"resolution.json": collect.encoded(envelope), "management/proof-manifest.json": collect.encoded(proof), "source/renderer.py": b"# original renderer bytes\n"})
    return files


class PublicCollectionTests(unittest.TestCase):
    def test_default_cli_never_reads_own_source_or_private_transport(self):
        output = StringIO()
        with patch.object(Path, "read_bytes", side_effect=AssertionError("no task I/O")), redirect_stdout(output):
            self.assertEqual(collect.main(["--phase", "normal"]), 0)
        self.assertEqual(json.loads(output.getvalue())["network_requests"], 0)

    def test_only_exact_fixed_acceptance_batch_paths_are_allowed(self):
        root = collect.GUEST
        collect.validate_result_path(root + "/acceptance/recovery-rc4/" + BATCH + "/result.json", "management")
        collect.validate_result_path(root + "/acceptance/rc4/paperless/" + BATCH + "/result.json", "normal")
        for value, phase in ((root + "/control-secrets/rc4/settings.json", "normal"),
            (root + "/acceptance/rc4/other/" + BATCH + "/result.json", "normal"),
            (root + "/acceptance/rc4/inventree/../" + BATCH + "/result.json", "normal"),
            (root + "/acceptance/rc4/inventree/" + BATCH + "/result.json", "management")):
            with self.subTest(value=value), self.assertRaises(ValueError): collect.validate_result_path(value, phase)

    def test_failed_results_are_preserved_without_inventing_packages_or_success(self):
        failed = {"schema": "d4-real-project-acceptance/v1", "successful": False, "error": {"code": "UNKNOWN"}, "runs": [{"run_id": RUN, "completed": False}]}
        rows = collect.chosen_files(failed, "normal")
        self.assertEqual({row["name"] for row in rows}, {"result.json", "verifier.executed.py", "baseline.executed.json"})
        self.assertFalse(failed["successful"])

    def test_package_selector_cannot_be_used_to_read_arbitrary_files(self):
        result = {"schema": "d4-real-project-acceptance/v1", "runs": [{"run_id": RUN, "entry": "pytest", "package": {"path": "../../db.json", "sha256": "a" * 64}}]}
        with self.assertRaises(ValueError): collect.chosen_files(result, "normal")

    def test_declarative_credential_reference_is_public_but_literal_or_encoded_auth_is_not(self):
        selector = {"password": {"credential_ref": "registered-reference", "field": "password"}}
        self.assertIsNone(collect.public_issue(collect.encoded(selector), "manifest.json"))
        self.assertEqual(collect.public_issue(collect.encoded({"password": "do-not-copy"}), "result.json"), "concrete_credential_or_capability")
        self.assertIsNotNone(collect.public_issue(b'{"details":"\\u0042earer abcdef0123456789abcdef"}', "result.json"))
        self.assertIsNone(collect.public_issue(collect.encoded({"Authorization": "[REDACTED]"}), "request.json"))

    def test_normal_zip_all_original_bytes_and_relative_links_are_verified_in_memory(self):
        raw = pack_zip(normal_files()); before = collect.sha(raw)
        qa = collect.inspect_package(raw, "normal")
        self.assertEqual(qa["run_id"], RUN); self.assertEqual(len(qa["members"]), 4)
        self.assertEqual(len(qa["relative_links_verified"]), 2)
        self.assertFalse(qa["database_commit_verified_by_collector"])
        self.assertFalse(qa["signatures_verified_by_collector"])
        self.assertEqual(collect.sha(raw), before)

    def test_changed_evidence_bytes_or_context_run_are_rejected(self):
        for name, value in (("evidence/" + RUN + "/task/stdout.log", b"changed"),
            ("report_context.json", collect.encoded({"run": {"run_id": "other"}}))):
            files = normal_files(); files[name] = value
            with self.subTest(name=name), self.assertRaises(ValueError): collect.inspect_package(pack_zip(files), "normal")

    def test_zip_absolute_traversal_reserved_duplicate_and_symlink_members_are_rejected(self):
        for name in ("../escape", "/absolute", "C:/data", "evidence/CON.txt", "evidence/file. ", "REPORT.md"):
            with self.subTest(name=name), self.assertRaises(ValueError): collect.inspect_package(pack_zip(normal_files(), extra=(name, b"data")), "normal")
        member = zipfile.ZipInfo("evidence/linked"); member.create_system = 3; member.external_attr = (stat.S_IFLNK | 0o777) << 16
        with self.assertRaises(ValueError): collect.inspect_package(pack_zip(normal_files(), extra=(member, b"../../private")), "normal")

    def test_report_link_escape_and_missing_target_are_rejected(self):
        for link in ("../private.json", "./missing.json", "file:///C:/private.json", "./%2e%2e/private.json"):
            files = normal_files(); files["report.md"] = ("[evidence](" + link + ")").encode()
            with self.subTest(link=link), self.assertRaises(ValueError): collect.inspect_package(pack_zip(files), "normal")

    def test_nonpublic_log_excludes_entire_original_package_without_redaction(self):
        files = normal_files(); name = "evidence/" + RUN + "/task/stdout.log"
        files[name] = b"PASSWORD=concrete-secret-value\n"
        raw = pack_zip(files); before = collect.sha(raw)
        with self.assertRaisesRegex(ValueError, "nonpublic_package_member"): collect.inspect_package(raw, "normal")
        self.assertEqual(collect.sha(raw), before)

    def test_management_package_keeps_exact_sixteen_proof_originals_and_separate_resolution(self):
        raw = pack_zip(management_files()); qa = collect.inspect_package(raw, "management")
        self.assertEqual(len([row for row in qa["members"] if row["path"].startswith("management/")]), 17)
        files = management_files(); files["management/request.json"] += b" "
        with self.assertRaisesRegex(ValueError, "byte digest"): collect.inspect_package(pack_zip(files), "management")

    def transfer(self, *, member_name=None):
        raw_zip = pack_zip(normal_files()); name = "normal/inventree/" + BATCH + "/pytest-" + RUN + ".zip"
        qa = {"archive_path": name, **collect.inspect_package(raw_zip, "normal")}
        manifest = {"schema": collect.SCHEMA, "phase": "normal", "files": [{"archive_path": name, "size_bytes": len(raw_zip), "sha256": collect.sha(raw_zip)}], "zip_qa": [qa]}
        values = {name: raw_zip, "acquisition.json": collect.encoded(manifest)}
        memory = io.BytesIO()
        with tarfile.open(fileobj=memory, mode="w:gz") as archive:
            for path, value in values.items():
                member = tarfile.TarInfo(member_name or path); member.size = len(value); archive.addfile(member, io.BytesIO(value))
        raw = memory.getvalue()
        return {"schema": "d4-final-public-acquisition-transfer/v1", "archive_b64": base64.b64encode(raw).decode(),
            "archive_size_bytes": len(raw), "archive_sha256": collect.sha(raw), "manifest_sha256": collect.sha(values["acquisition.json"])}

    def test_local_transfer_rechecks_tar_manifest_originals_and_zip_qa(self):
        raw, files, manifest, qa = collect.verify_transfer(self.transfer(), "normal")
        self.assertEqual(len(manifest["files"]), 1); self.assertEqual(len(qa), 1)
        changed = self.transfer(); changed["manifest_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "manifest byte mismatch"): collect.verify_transfer(changed, "normal")

    def test_local_transfer_rejects_tar_traversal_before_writing_any_original(self):
        with self.assertRaises(ValueError): collect.verify_transfer(self.transfer(member_name="../escape"), "normal")


if __name__ == "__main__": unittest.main()
