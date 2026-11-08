"""Offline RC7 ZIP member bounds; no network, DB or execution."""
import io
import json
import unittest
from uuid import uuid4
import zipfile

from verification import collect_d4_rc7_public as collect


def padded_json(size, value=None):
    raw = json.dumps(value if value is not None else {"openapi": "3.0.3", "paths": {}}).encode()
    return raw + b" " * (size - len(raw))


def package(size, *, kind="openapi", wrong_task=False, filename="source.json", ordinary=False, raw=None):
    run, task = str(uuid4()), str(uuid4())
    path_task = str(uuid4()) if wrong_task else task
    prefix = "evidence/" + run + "/"
    path = path_task + ("/first/response.json" if ordinary else "/contract/" + filename)
    value = padded_json(size) if raw is None else raw
    manifest = {"schema": "d4-evidence-manifest/v1", "kind": kind,
                "subject": {"run_id": run, "task_id": task, "execution_platform_version": collect.VERSION},
                "files": [{"path": path, "size_bytes": len(value), "sha256": collect.sha(value)}]}
    files = {prefix + "manifest.json": collect.encoded(manifest), prefix + path: value,
             "report.md": ("[source](./" + prefix + path + ")\n").encode(),
             "report_context.json": collect.encoded({"run": {"run_id": run, "execution_platform_version": collect.VERSION}})}
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return stream.getvalue()


class RC7CollectorLimits(unittest.TestCase):
    def test_exact_original_json_schema_member_at_four_mib_remains_byte_and_link_verified(self):
        result = collect.inspect_package(package(collect.MAX_SCHEMA_MEMBER), "normal")
        self.assertTrue(result["relative_links_verified"])
        self.assertTrue(any(item["size_bytes"] == collect.MAX_SCHEMA_MEMBER for item in result["members"]))

    def test_schema_member_one_extra_byte_is_rejected(self):
        with self.assertRaises(ValueError):
            collect.inspect_package(package(collect.MAX_SCHEMA_MEMBER + 1), "normal")

    def test_kind_task_filename_and_http_group_cannot_obtain_schema_member_allowance(self):
        for change in ({"kind": "flow"}, {"kind": "pytest"}, {"wrong_task": True},
                       {"filename": "other.json"}, {"ordinary": True}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                collect.inspect_package(package(collect.MAX_MEMBER + 1, **change), "normal")

    def test_actual_credential_guard_is_retained_for_schema_source(self):
        raw = padded_json(collect.MAX_MEMBER + 1, {"openapi": "3.0.3", "password": "explicit-test-only-literal"})
        with self.assertRaisesRegex(ValueError, "nonpublic_package_member"):
            collect.inspect_package(package(len(raw), raw=raw), "normal")

    def test_other_archive_limits_are_unchanged(self):
        self.assertEqual((collect.MAX_MEMBER, collect.MAX_ZIP_TOTAL, collect.MAX_TOTAL), (2097152, 16777216, 67108864))
        self.assertEqual(collect.MAX_FILES, 64)


if __name__ == "__main__":
    unittest.main(verbosity=2)
