# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
# 归档可移植性反例：临时样例与固定旧客户包分开；本轮未执行任何用例或改旧包。
"""Offline portability regressions. Only locations and summary counts are printed."""
from __future__ import annotations

import hashlib
from io import BytesIO
import json
from pathlib import Path
import stat
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.delivery_guard.shape_scan import ShapeScanError, scan_archive_bytes, scan_public_zip


# 验证扫描能拒绝不可信格式，也验证输出不回显宿主路径；扫描通过仍不授予导出。
class DeliveryJsonPathsTests(unittest.TestCase):
    # 每用例独占临时ZIP，清理由unittest生命周期登记，不使用历史包作可变夹具。
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="delivery-json-paths-")
        self.addCleanup(self.temp.cleanup)
        self.archive = Path(self.temp.name) / "public.zip"

    # 只在临时归档写入合成成员，压掉重复成员警告以便专门测试拒绝。
    def write_zip(self, members, *, comment=b""):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(self.archive, "w", zipfile.ZIP_DEFLATED) as output:
                output.comment = comment
                for name, body in members:
                    if not isinstance(body, (bytes, str)):
                        body = json.dumps(body, ensure_ascii=True)
                    output.writestr(name, body)
        return self.archive

    # 把合成JSON放进真实ZIP路径走生产扫描接口，不直接伪造扫描结果。
    def scan_json(self, value):
        self.write_zip([("evidence.json", json.dumps(value))])
        return scan_public_zip(self.archive)

    # 阻断需同时满足状态、portability_passed和export_authorized，不只核一个布尔。
    def assert_blocked(self, result, kind=None):
        self.assertFalse(result["portability_passed"])
        self.assertEqual(result["status"], "blocked")
        self.assertFalse(result["export_authorized"])
        if kind:
            self.assertIn(kind, result["finding_counts"])

    # 未知字段、嵌套数组也须扫描，Pointer中/和~需正确转义。
    def test_nested_arrays_unknown_fields_and_json_pointer_escaping(self):
        result = self.scan_json({"unknown": {"a/b~c": [0, {"argv": "tool --out=\"C:/fixture/public\""}]}})
        self.assert_blocked(result, "windows_drive_absolute")
        self.assertEqual(result["findings"][0]["json_pointer"], "/unknown/a~1b~0c/1/argv")
        self.assertEqual(result["coverage"]["json_object_keys_scanned"], 3)

    # 路径可藏在命令参数中间，不只检查字段名或字符串开头。
    def test_all_host_path_forms_at_arbitrary_offsets(self):
        samples = [
            ("prefixC:\\fixture\\public", "windows_drive_absolute"),
            ("python -o='z:/fixture/out'", "windows_drive_absolute"),
            ("copy \\\\fixture-host\\share\\out", "windows_unc_absolute"),
            ("copy '//fixture-host/share/out'", "forward_unc_absolute"),
            ("argv --src=/home/fixture/out", "unix_home_absolute"),
            ("argv --src=/Users/fixture/out", "mac_users_absolute"),
            ("argv --src=/mnt/c/fixture/out", "wsl_drive_absolute"),
            ("open file:///C:/fixture/out", "windows_drive_absolute"),
            ("open file:///home/fixture/out", "unix_home_absolute"),
            ("open file://fixture-host/share/out", "file_url_unc_absolute"),
            ("open file://localhost/Users/fixture/out", "mac_users_absolute"),
            ("inspect /var/lib/docker/containers/item", "docker_host_state_absolute"),
            ("inspect /var/lib/containerd/io.containerd/item", "containerd_host_state_absolute"),
            ("inspect /run/desktop/mnt/host/item", "desktop_host_state_absolute"),
            ("file:///var/lib/docker/containers/item", "docker_host_state_absolute"),
            ("file:///var/lib/containerd/io.containerd/item", "containerd_host_state_absolute"),
            ("file:///run/desktop/mnt/host/item", "desktop_host_state_absolute"),
        ]
        for value, kind in samples:
            with self.subTest(kind=kind):
                self.assert_blocked(self.scan_json({"argv": value}), kind)

    # JSON转义解码后的路径要命中，扫描输出不得再泄露原字符串。
    def test_json_escape_decoding_and_no_value_disclosure(self):
        raw = br'{"argv":"prefix \u0043:\\fixture\\out","net":"\\\\fixture-host\\share\\out"}'
        self.write_zip([("escaped.json", raw)])
        result = scan_public_zip(self.archive)
        self.assert_blocked(result, "windows_drive_absolute")
        self.assertIn("windows_unc_absolute", result["finding_counts"])
        serialized = json.dumps(result)
        self.assertNotIn("fixture", serialized)
        for finding in result["findings"]:
            self.assertTrue({"member", "json_pointer", "kind"}.issubset(finding))

    # 对象键本身也查路径，风险键不能拼进公开Pointer。
    def test_path_field_names_are_checked_without_echoing_them(self):
        result = self.scan_json({"safe": {"C:\\fixture\\private": "ordinary", "/home/fixture/item": "ordinary"}})
        self.assert_blocked(result, "windows_drive_absolute")
        self.assertIn("unix_home_absolute", result["finding_counts"])
        self.assertTrue(all(item["json_pointer"] == "/safe" for item in result["findings"]))
        self.assertNotIn("fixture", json.dumps(result))

    # 父键含路径时，后代风险定位也不能把父键泄露回来。
    def test_path_field_name_cannot_leak_via_descendant_pointer(self):
        result = self.scan_json({"C:/fixture/hidden": {"item": "/Users/fixture/public"}})
        self.assert_blocked(result, "mac_users_absolute")
        self.assertNotIn("fixture", json.dumps(result))
        self.assertTrue(any(item.get("pointer_redacted") for item in result["findings"]))

    # 键里嵌完整JSON仍递归检查并标记来源，不执行其中内容。
    def test_complete_json_encoded_inside_field_name_is_checked(self):
        encoded_key = r'{"argv":"\u0043:\\fixture\\out"}'
        result = self.scan_json({"safe": {encoded_key: "ordinary"}})
        self.assert_blocked(result, "windows_drive_absolute")
        self.assertEqual(result["findings"][0]["json_pointer"], "/safe/argv")
        self.assertTrue(result["findings"][0]["embedded_from_object_key"])
        self.assertNotIn("fixture", json.dumps(result))

    # raw／stdout／log／bin完整JSON都要查；纯文本明确计未覆盖。
    def test_complete_json_in_all_extensions_and_nested_json_strings(self):
        nested = json.dumps({"unknown": [json.dumps({"argv": "emit --out=C:\\fixture\\out"})]})
        self.write_zip([
            ("capture.raw", json.dumps({"payload": nested})),
            ("capture.stdout", json.dumps(["/home/fixture/out"])),
            ("capture.log", json.dumps("file:///Users/fixture/out")),
            ("unknown.bin", json.dumps({"x": "/mnt/z/fixture/out"})),
            ("plain.txt", "ordinary text that is not a JSON document"),
        ])
        result = scan_public_zip(self.archive)
        self.assert_blocked(result)
        self.assertEqual(result["coverage"]["json_members_scanned"], 4)
        self.assertEqual(result["coverage"]["non_json_members"], 1)
        self.assertEqual(result["coverage"]["embedded_json_documents_scanned"], 2)
        self.assertEqual(result["coverage"]["member_bodies_read"], 5)

    # 完整UTF-16 JSON也经JSON解析检查，不能只看UTF-8扩展名。
    def test_utf16_complete_json_is_scanned(self):
        self.write_zip([("capture.raw", json.dumps({"x": "C:/fixture/out"}).encode("utf-16"))])
        self.assert_blocked(scan_public_zip(self.archive), "windows_drive_absolute")

    # 普通URL、摘要、包内相对引用与明确容器路径不能误判成宿主泄露；通过仍非导出许可。
    def test_ordinary_urls_hashes_relative_and_container_paths_are_allowed(self):
        result = self.scan_json({"values": [
            "https://example.test/advisory?id=abc", "http://example.test/notes",
            "sha256:" + "a" * 64, "evidence/source.json", "/usr/local/bin/python",
            "/work/report.json", "/tmp/cache", "file:///work/report.json",
        ]})
        self.assertTrue(result["portability_passed"])
        self.assertFalse(result["export_authorized"])
        self.assertEqual(result["findings"], [])

    # .json成员解析失败／非标准数必须阻断，不能悄悄按普通文本略过。
    def test_invalid_or_nonstandard_required_json_is_blocked(self):
        for body in (b'{"broken":', b'not json', b'{"x": NaN}', b'\xff\xfe\xff'):
            with self.subTest(body_length=len(body)):
                self.write_zip([("unknown.JSON", body)])
                result = scan_public_zip(self.archive)
                self.assert_blocked(result, "invalid_json")
                self.assertEqual(result["coverage"]["invalid_json_members"], 1)

    # 不同扩展名中的重复键都应拒绝，防后值覆盖隐藏风险。
    def test_duplicate_fields_block_json_and_complete_json_in_other_extensions(self):
        for name in ("evidence.json", "evidence.raw"):
            with self.subTest(member=name):
                self.write_zip([(name, '{"outer":{"duplicate":"first","duplicate":"second"}}')])
                result = scan_public_zip(self.archive)
                self.assert_blocked(result, "duplicate_json_key")
                self.assertEqual(result["findings"][0]["json_pointer"], "/outer")

    # 字符串内部JSON的重复字段也在覆盖范围。
    def test_duplicate_fields_in_json_encoded_string_block(self):
        result = self.scan_json({"payload": '{"duplicate":1,"duplicate":2}'})
        self.assert_blocked(result, "duplicate_json_key")
        self.assertEqual(result["findings"][0]["json_pointer"], "/payload")

    # 扫描后追加文件必须产生新包SHA和新扫描，旧通过不能覆盖新成员。
    def test_digest_binds_exact_archive_and_append_requires_rescan(self):
        self.write_zip([("safe.json", {"value": "/work/public"})])
        first = scan_public_zip(self.archive)
        self.assertEqual(first["archive_sha256"], hashlib.sha256(self.archive.read_bytes()).hexdigest())
        with zipfile.ZipFile(self.archive, "a", zipfile.ZIP_DEFLATED) as output:
            output.writestr("later.json", json.dumps({"argv": "tool --out=C:/fixture/out"}))
        second = scan_public_zip(self.archive)
        self.assertTrue(first["portability_passed"])
        self.assertNotEqual(first["archive_sha256"], second["archive_sha256"])
        self.assertEqual(second["members_scanned"], 2)
        self.assert_blocked(second, "windows_drive_absolute")

    # 路径与bytes接口对同一实际ZIP应同结果，不重打包；bytearray输入应拒绝。
    def test_bytes_api_scans_same_actual_archive_without_repacking(self):
        self.write_zip([("evidence.json", {"x": "/work/public"})])
        raw = self.archive.read_bytes()
        from_path = scan_public_zip(self.archive)
        from_bytes = scan_archive_bytes(raw)
        self.assertEqual(from_path["archive_sha256"], from_bytes["archive_sha256"])
        self.assertEqual(from_path["coverage"], from_bytes["coverage"])
        self.assertEqual(from_path["findings"], from_bytes["findings"])
        self.assertEqual(from_bytes["archive_sha256"], hashlib.sha256(raw).hexdigest())
        with self.assertRaises(ShapeScanError):
            scan_archive_bytes(bytearray(raw))

    # 嵌套ZIP按后缀／实际内容都检查，不改名为bin就略过。
    def test_opaque_zip_is_blocked_regardless_of_suffix(self):
        inner = BytesIO()
        with zipfile.ZipFile(inner, "w", zipfile.ZIP_DEFLATED) as output:
            output.writestr("hidden.json", json.dumps({"x": "C:/fixture/out"}))
        for name, body in (("inner.zip", inner.getvalue()), ("opaque.bin", inner.getvalue()), ("unknown.zip", b"opaque")):
            with self.subTest(member=name):
                self.write_zip([(name, body)])
                result = scan_public_zip(self.archive)
                self.assert_blocked(result, "opaque_nested_archive")
                self.assertEqual(result["coverage"]["opaque_nested_archives"], 1)

    # 父级跳转、绝对路径、保留名、大小写碰撞及文件／目录冲突均需拒绝。
    def test_unsafe_member_names_and_case_collisions_are_rejected(self):
        groups = [
            [("../outside.json", "{}")], [("/absolute.json", "{}")],
            [("C:/public.json", "{}")],
            [("CON.json", "{}")], [("a/../b.json", "{}")],
            [("a.json", "{}"), ("A.JSON", "{}")],
            [("folder", "{}"), ("folder/child.json", "{}")],
        ]
        for index, members in enumerate(groups):
            with self.subTest(case_index=index):
                self.write_zip(members)
                with self.assertRaises(ShapeScanError):
                    scan_public_zip(self.archive)
        # On Windows ZipInfo normalizes backslashes during creation; mutate both
        # headers in this disposable fixture to exercise an actual unsafe name.
        self.write_zip([("a/b.json", "{}")])
        self.archive.write_bytes(self.archive.read_bytes().replace(b"a/b.json", b"a\\b.json"))
        with self.assertRaises(ShapeScanError):
            scan_public_zip(self.archive)

    # 链接模式及未知extra字段不能混入普通文件集合。
    def test_symbolic_links_and_opaque_extra_metadata_are_rejected(self):
        link = zipfile.ZipInfo("linked.json")
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        extra = zipfile.ZipInfo("extra.json")
        extra.extra = b"\x99\x99\x04\x00text"
        for entry in (link, extra):
            with self.subTest(kind=entry.filename):
                self.write_zip([(entry, "{}")])
                with self.assertRaises(ShapeScanError):
                    scan_public_zip(self.archive)

    # 包注释与成员注释也可能泄露路径，扫描结果只保留类别不回显值。
    def test_archive_and_member_comments_are_checked(self):
        info = zipfile.ZipInfo("safe.json")
        info.comment = b"argv --out=C:/fixture/out"
        self.write_zip([(info, "{}")], comment=b"path=/home/fixture/public")
        result = scan_public_zip(self.archive)
        self.assert_blocked(result, "windows_drive_absolute")
        self.assertIn("unix_home_absolute", result["finding_counts"])
        self.assertNotIn("fixture", json.dumps(result))

    # ZIP元数据里的完整JSON及嵌套JSON同样需检查。
    def test_json_encoded_metadata_is_checked(self):
        comment = json.dumps({"payload": r'{"x":"\u0043:\\fixture\\out"}'}).encode("utf-16")
        self.write_zip([("safe.json", "{}")], comment=comment)
        result = scan_public_zip(self.archive)
        self.assert_blocked(result, "windows_drive_absolute")
        self.assertEqual(result["coverage"]["metadata_json_documents_scanned"], 1)
        self.assertNotIn("fixture", json.dumps(result))

    # 中央目录与本地头分别变异，确保只核中央元数据不能蒙混过门。
    def test_encrypted_flag_and_local_only_extra_metadata_are_rejected(self):
        self.write_zip([("safe.json", "{}")])
        original = self.archive.read_bytes()
        encrypted = bytearray(original)
        central = encrypted.index(b"PK\x01\x02")
        struct.pack_into("<H", encrypted, 6, 1)
        struct.pack_into("<H", encrypted, central + 8, 1)
        with self.assertRaises(ShapeScanError):
            scan_archive_bytes(bytes(encrypted))
        # Add an extra field to only the local header; the central entry still
        # claims no extras. Its end-directory offset must move with the insert.
        local_only = bytearray(original)
        name_length = struct.unpack_from("<H", local_only, 26)[0]
        insertion = 30 + name_length
        extra = b"\x99\x99\x00\x00"
        local_only[insertion:insertion] = extra
        struct.pack_into("<H", local_only, 28, len(extra))
        eocd = local_only.rindex(b"PK\x05\x06")
        struct.pack_into("<I", local_only, eocd + 16, central + len(extra))
        with self.assertRaises(ShapeScanError):
            scan_archive_bytes(bytes(local_only))

    # 有效ZIP前后附加未解释字节不能仍称全包已扫。
    def test_prefix_and_trailer_are_rejected(self):
        self.write_zip([("safe.json", "{}")])
        original = self.archive.read_bytes()
        for changed in (b"prefix" + original, original + b"trailer"):
            self.archive.write_bytes(changed)
            with self.assertRaises(ShapeScanError):
                scan_public_zip(self.archive)

    # 压小各预算作故障注入，超限必须失败而不是截断后pass。
    def test_size_count_and_depth_budgets_fail_closed(self):
        self.write_zip([("safe.json", "{}")])
        for budget in ("MAX_ARCHIVE_BYTES", "MAX_MEMBER_BYTES", "MAX_EXPANDED_BYTES", "MAX_MEMBERS"):
            with self.subTest(budget=budget):
                with patch("tools.delivery_guard.shape_scan." + budget, 0):
                    with self.assertRaises(ShapeScanError):
                        scan_public_zip(self.archive)
        with patch("tools.delivery_guard.shape_scan.MAX_JSON_DEPTH", 1):
            self.assert_blocked(self.scan_json({"nested": {"x": "/work/public"}}), "json_depth_limit")

    # 报告必须正面保留base64／非JSON／秘密形态未覆盖边界。
    def test_coverage_states_encoding_and_non_json_limits(self):
        result = self.scan_json({"encoded": "QzovZml4dHVyZS9vdXQ="})
        self.assertTrue(result["portability_passed"])
        self.assertFalse(result["coverage_limits"]["base64_or_arbitrary_encoding_decoded"])
        self.assertFalse(result["coverage_limits"]["secret_shape_gate_replaced"])
        self.assertFalse(result["coverage_limits"]["non_json_member_text_scanned"])

    # 只读历史客户ZIP核真实旧问题和前后SHA不变，不修写原件或把回归称为新目标检查。
    def test_current_old_customer_archive_exposes_paths_without_echoing_values(self):
        old = ROOT / "runtime/d13/deliveries/d13-20261026T123827Z-1c9c9b4e-report-v3.zip"
        self.assertTrue(old.is_file(), "Frozen old customer package must be available for this regression")
        before = hashlib.sha256(old.read_bytes()).hexdigest()
        result = scan_public_zip(old)
        self.assert_blocked(result, "windows_drive_absolute")
        self.assertEqual(result["archive_sha256"], before)
        self.assertEqual(hashlib.sha256(old.read_bytes()).hexdigest(), before)
        self.assertGreater(result["coverage"]["json_members_scanned"], 0)
        self.assertTrue(all("value" not in finding for finding in result["findings"]))
        # Neither unittest output nor assertion messages include original values.


if __name__ == "__main__":
    unittest.main(verbosity=2)
