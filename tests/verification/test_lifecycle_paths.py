# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Prevent runtime path aliases from writing into the frozen release."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "platform/src"))
from quality_platform.lifecycle import LifecycleError, LocalLifecycle


class RuntimePathBoundaryTests(unittest.TestCase):
    def test_direct_and_dotdot_aliases_are_rejected_before_runtime_writes(self):
        with tempfile.TemporaryDirectory() as folder:
            root = pathlib.Path(folder)
            release = working_path(root, 'platform')
            release.mkdir()
            (root / "staging").mkdir()
            for runtime in (release, root / "staging/../platform", release / "new-data", root):
                with self.subTest(runtime=runtime), self.assertRaises(LifecycleError) as error:
                    LocalLifecycle(platform_root=release, runtime_root=runtime, baseline_path=root / "baseline.json")
                self.assertEqual(error.exception.code, "RUNTIME_MUST_BE_OUTSIDE_RELEASE")
                self.assertEqual(list(release.iterdir()), [])

    def test_canonical_outside_runtime_can_be_created(self):
        with tempfile.TemporaryDirectory() as folder:
            root = pathlib.Path(folder)
            release = working_path(root, 'platform')
            release.mkdir()
            lifecycle = LocalLifecycle(platform_root=release, runtime_root=root / "runtime/data", baseline_path=root / "baseline.json")
            self.assertEqual(lifecycle.runtime_root, (root / "runtime/data").resolve())
            self.assertEqual(list(release.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
