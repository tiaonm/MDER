"""Pure operator image provenance guards; no VM, Docker, install or project IO."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from prepare_d4_application_images import (EXECUTION_LABEL_PREFIX, PREPARATION_LABEL_PREFIX,
    main, preparation_labels, require_clean_execution_labels, requirements_projection)


class ApplicationImagePreparationTests(unittest.TestCase):
    def test_unlabeled_original_base_and_separate_preparation_labels_are_accepted(self):
        self.assertEqual(require_clean_execution_labels({"Config": {"Labels": None}}), {})
        labels = preparation_labels("one-owned-job", "inventree")
        self.assertTrue(all(key.startswith(PREPARATION_LABEL_PREFIX) for key in labels))
        self.assertFalse(any(key.startswith(EXECUTION_LABEL_PREFIX) for key in labels))
        self.assertEqual(require_clean_execution_labels({"Config": {"Labels": labels}}), {})

    def test_old_image_labels_are_rejected_without_loosening_the_execution_namespace(self):
        old = {"quality-platform.d4.session": "original-session",
               "quality-platform.d4.application-image-job": "old-owned-job",
               "quality-platform.d4.application-project": "inventree"}
        for key, value in old.items():
            with self.subTest(label=key):
                with self.assertRaisesRegex(ValueError, "reserved to the execution owner"):
                    require_clean_execution_labels({"Config": {"Labels": {key: value}}})
        labels = preparation_labels("new-job", "paperless") | {"quality-platform.d4.operation_id": "wrong-owner"}
        with self.assertRaises(ValueError):
            require_clean_execution_labels({"Config": {"Labels": labels}})

    def test_label_repair_does_not_change_exact_install_hash_projection(self):
        original = [{"name": "registered-package", "version": "1.0", "wheel_sha256": "a" * 64}]
        expected = b"registered-package==1.0 --hash=sha256:" + b"a" * 64 + b"\n"
        self.assertEqual(requirements_projection(original), expected)
        for records in ([original[0], original[0]], [{**original[0], "name": "--index-url"}],
                        [{**original[0], "version": "1.0\n--extra-index-url=bad"}], [{**original[0], "wheel_sha256": "placeholder"}]):
            with self.assertRaises(ValueError):
                requirements_projection(records)

    def test_default_remains_inert_with_no_local_or_remote_input_paths(self):
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(main(["--project", "paperless"]), 0)
        value = json.loads(output.getvalue())
        self.assertFalse(value["read_files"])
        self.assertFalse(value["written_files"])
        self.assertEqual(value["network_requests"], 0)
        self.assertEqual(value["project_executions"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
