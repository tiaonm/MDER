# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""No-network operator boundaries; not a substitute for the controlled VM run."""
import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("d7_operator_under_test", Path(__file__).resolve().parents[2] / "tools/d7_lab/operate.py")
operator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(operator)


class OperatorBoundaries(unittest.TestCase):
    def test_missing_ssh_reference_never_exposes_resolved_filename(self):
        with tempfile.TemporaryDirectory() as tmp:
            secret_path = str(Path(tmp) / "private-missing-file")
            with patch.dict("os.environ", {"D7_SSH_KEY": secret_path, "D7_KNOWN_HOSTS": secret_path}), self.assertRaises(RuntimeError) as caught:
                operator.transport(Path(tmp), Path(tmp), {}, "missing-ref")
            self.assertNotIn(secret_path, str(caught.exception))

    def test_bound_retest_rejects_an_unrelated_original_analysis(self):
        guest_spec = importlib.util.spec_from_file_location("d7_guest_under_test", Path(__file__).resolve().parents[2] / "tools/d7_lab/guest.py")
        guest = importlib.util.module_from_spec(guest_spec)
        guest_spec.loader.exec_module(guest)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            original = root / "cases/V/original"
            original.mkdir(parents=True)
            (original / "scope.json").write_text(json.dumps({"analysis_id": "actual-original"}))
            with self.assertRaisesRegex(ValueError, "original_analysis_id_mismatch"):
                guest.bound_original(root, {"retest_of": "unrelated-string"})

    def test_collected_evidence_cannot_escape_case_directory(self):
        for path in ("../escaped", "/absolute", "C:/private", "a\\b", "a/%2e%2e/b", "a//b"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                operator.safe_relative(path)

    def test_collection_hash_mismatch_is_rejected_before_writing(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "new-case"
            with self.assertRaises(ValueError):
                operator.save_collected(out, {"files": {"original/fact.json": {"base64": "e30=", "sha256": "0" * 64}}})
            self.assertFalse(out.exists())

    def test_collection_roundtrip_preserves_bytes_and_wont_overwrite(self):
        raw = b'{"actual":"synthetic"}\n'
        bundle = {"files": {"original/http/body.bin": {"base64": base64.b64encode(raw).decode(), "sha256": hashlib.sha256(raw).hexdigest()}}}
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "case"
            operator.save_collected(out, bundle)
            self.assertEqual((out / "original/http/body.bin").read_bytes(), raw)
            with self.assertRaises(FileExistsError):
                operator.save_collected(out, bundle)

    def test_complete_release_file_set_is_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "release"
            root.mkdir()
            (root / "tool.py").write_bytes(b"approved source\n")
            baseline = Path(tmp) / "baseline.json"
            baseline.write_text(json.dumps({"version": "test", "files": {"tool.py": hashlib.sha256((root / "tool.py").read_bytes()).hexdigest()}}))
            operator.verify_release(root, baseline)
            (root / "extra.py").write_bytes(b"unaccounted\n")
            with self.assertRaises(ValueError):
                operator.verify_release(root, baseline)


if __name__ == "__main__":
    unittest.main()
