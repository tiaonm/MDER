# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Offline package checks with non-authenticating text fixtures, no target use."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import struct
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/d8_lab"))
import delivery
import shape_scan


class PackageShapeChecks(unittest.TestCase):
    def package(self, directory, files, *, comment=b"", member_comment=None):
        path = Path(directory) / "fixture.zip"
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.comment = comment
            for name, body in files:
                info = zipfile.ZipInfo(name)
                if member_comment:
                    info.comment = member_comment
                archive.writestr(info, body)
        return path

    def test_every_member_and_all_required_shapes_are_inventoried(self):
        body = (b"a" * 64 + b"\nCookie: D8SID=synthetic-only\n"
                b"Set-Cookie: example=synthetic-only\npassword=synthetic-only\n"
                b"passwd: synthetic-only\nsecret=synthetic-only\n" + b"Q" * 44
                + b"\nAuthorization: Bearer synthetic-only\nAuthorization: Basic synthetic-only\n")
        with tempfile.TemporaryDirectory(prefix="d8-shape-") as directory:
            archive = self.package(directory, [("original/input.txt", body), ("report.md", b"plain")])
            result = shape_scan.scan_public_zip(archive)
        self.assertEqual(result["members_scanned"], 2)
        kinds = {item["kind"] for item in result["shape_hits"]}
        self.assertTrue({"lowercase_hex_64", "cookie_assignment", "d8sid_assignment", "secret_key_value",
                         "long_base64", "authorization_credential"}.issubset(kinds))
        self.assertFalse(result["raw_secret_value_comparison_performed"])
        self.assertFalse(result["export_authorized"])
        self.assertNotIn("synthetic-only", json.dumps(result))

    def test_digest_shaped_values_are_not_silently_ignored(self):
        with tempfile.TemporaryDirectory(prefix="d8-shape-") as directory:
            archive = self.package(directory, [("result.json", json.dumps({"sha256": "a" * 64}).encode())])
            result = shape_scan.scan_public_zip(archive)
        self.assertEqual(result["status"], "requires_provenance_review")
        self.assertTrue(any(item["kind"] == "lowercase_hex_64" for item in result["shape_hits"]))
        self.assertNotIn("a" * 64, json.dumps(result))

    def test_member_names_and_zip_metadata_are_not_outside_scan_scope(self):
        with tempfile.TemporaryDirectory(prefix="d8-shape-") as directory:
            archive = self.package(directory, [("a" * 64, b"plain")],
                                   comment=b"password=synthetic-only", member_comment=b"secret=synthetic-only")
            result = shape_scan.scan_public_zip(archive)
        locations = {item["location"] for item in result["shape_hits"]}
        self.assertTrue({"member_name", "member_comment", "archive_comment"}.issubset(locations))
        self.assertNotIn("synthetic-only", json.dumps(result))

    def test_no_shapes_is_still_not_permission_to_publish(self):
        with tempfile.TemporaryDirectory(prefix="d8-shape-") as directory:
            archive = self.package(directory, [("report.md", b"plain report")])
            result = shape_scan.scan_public_zip(archive)
        self.assertEqual(result["shape_hits"], [])
        self.assertEqual(result["status"], "shape_scan_complete")
        self.assertFalse(result["export_authorized"])

    def test_local_header_only_extra_bytes_are_scanned(self):
        marker = b"password=synthetic-only"
        with tempfile.TemporaryDirectory(prefix="d8-shape-") as directory:
            path = Path(directory) / "local-extra.zip"
            info = zipfile.ZipInfo("plain.txt")
            info.extra = struct.pack("<HH", 0xCAFE, len(marker)) + b"x" * len(marker)
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr(info, b"plain")
            raw = path.read_bytes()
            changed = raw.replace(b"x" * len(marker), marker, 1)
            path.write_bytes(changed)
            result = shape_scan.scan_public_zip(path)
        self.assertTrue(any(hit["kind"] == "secret_key_value" and hit["location"] == "archive_raw_bytes"
                            for hit in result["shape_hits"]))
        self.assertNotIn("synthetic-only", json.dumps(result))

    def test_prefix_and_trailer_bytes_are_scanned(self):
        with tempfile.TemporaryDirectory(prefix="d8-shape-") as directory:
            path = self.package(directory, [("plain.txt", b"plain")])
            path.write_bytes(b"secret=synthetic-only\n" + path.read_bytes() + b"\npasswd=synthetic-only")
            result = shape_scan.scan_public_zip(path)
        hits = [hit for hit in result["shape_hits"] if hit["location"] == "archive_raw_bytes"
                and hit["kind"] == "secret_key_value"]
        self.assertGreaterEqual(len(hits), 2)

    def test_nul_truncated_member_name_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix="d8-shape-") as directory:
            path = self.package(directory, [("plainXsuffix", b"plain")])
            path.write_bytes(path.read_bytes().replace(b"plainXsuffix", b"plain\x00suffix"))
            with self.assertRaises(shape_scan.ShapeScanError):
                shape_scan.scan_public_zip(path)

    def test_unsafe_or_casefold_colliding_members_are_rejected(self):
        for names in (("../escape",), ("Name", "name")):
            with self.subTest(names=names), tempfile.TemporaryDirectory(prefix="d8-shape-") as directory:
                archive = self.package(directory, [(name, b"plain") for name in names])
                with self.assertRaises(shape_scan.ShapeScanError):
                    shape_scan.scan_public_zip(archive)

    def test_unknown_and_missing_nested_fields_both_refuse(self):
        schema = {"confirmed": bool, "process": {"pid": int}}
        delivery.require_closed_fields({"confirmed": False, "process": {"pid": 123}}, schema)
        for value in ({"confirmed": True, "process": {"pid": 123, "debug": "extra"}},
                      {"confirmed": True, "process": {}},
                      {"confirmed": True, "process": {"pid": 123}, "extra": False}):
            with self.assertRaises(delivery.DeliveryBlocked):
                delivery.require_closed_fields(value, schema)

    def test_boolean_cannot_masquerade_as_integer_process_fact(self):
        with self.assertRaises(delivery.DeliveryBlocked):
            delivery.require_closed_fields({"pid": True}, {"pid": int})


if __name__ == "__main__":
    unittest.main()
