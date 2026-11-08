"""D1 archive selection must not use another imported platform version."""
from pathlib import Path
import unittest

import run_d1_checks as verifier


class ArchiveReleaseTests(unittest.TestCase):
    def test_selected_archive_helpers_and_digest_use_archived_release(self):
        archive = verifier.ROOT / "releases/platform-0.1.0"
        baseline = verifier.ROOT / "runtime/d1/baselines/platform-0.1.0.json"
        error, health = verifier.lifecycle_api(archive.resolve())
        self.assertTrue(Path(health.__code__.co_filename).resolve().is_relative_to(archive.resolve()))
        self.assertTrue(Path(error.__init__.__code__.co_filename).resolve().is_relative_to(archive.resolve()))
        self.assertTrue(verifier.release_matches(archive, baseline))


if __name__ == "__main__":
    unittest.main()
