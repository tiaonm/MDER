# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Four authored guard contracts. Fake bases do not launch OS processes."""

from pathlib import Path
import hashlib
import sys
import unittest

from .process_policy import PopenPolicy, ProcessDenied, guarded_popen_class

ROOT = Path(__file__).resolve().parents[3]
SCRIPTS = ["import sys\nsys.path.insert(0," + repr(str(ROOT)) + ")\n# benign contract marker " + str(i) + "\n" for i in range(6)]
APPROVED = {"tool.case." + str(i): hashlib.sha256(s.encode("utf-8")).hexdigest() for i, s in enumerate(SCRIPTS)}


def policy(stage="S04"):
    return PopenPolicy(root=ROOT, executable=sys.executable, stage=stage, approved=APPROVED)


def command(i=0):
    return [sys.executable, "-I", "-X", "utf8", "-B", "-c", SCRIPTS[i]]


class FakeBase:
    creations = 0

    def __init__(self, args, **kwargs):
        FakeBase.creations += 1
        self.args = args

    def wait(self):
        return 0

    def communicate(self):
        return b"", b""


class ProcessPolicyTests(unittest.TestCase):
    def setUp(self):
        FakeBase.creations = 0

    def test_g01_class_and_subclass_contract(self):
        p = policy()
        guarded = guarded_popen_class(FakeBase, p)
        class WindowsStyleSubclass(guarded):
            pass
        self.assertTrue(isinstance(guarded, type))
        self.assertTrue(issubclass(WindowsStyleSubclass, FakeBase))
        instance = WindowsStyleSubclass(command())
        self.assertEqual(instance.wait(), 0)
        self.assertEqual(instance.communicate(), (b"", b""))
        self.assertEqual((p.reserved, p.created, FakeBase.creations), (1, 1, 1))

    def test_g02_exact_command_and_option_denials(self):
        p = policy()
        guarded = guarded_popen_class(FakeBase, p)
        unknown = command()
        unknown[-1] += "# not frozen\n"
        wrong_exe = command()
        wrong_exe[0] = str(ROOT / "not-python.exe")
        for argv, kwargs in ((unknown, {}), (wrong_exe, {}), (command(), {"shell": True}),
                             (command(), {"executable": sys.executable}),
                             (command(), {"env": {"D71_TEST": "1"}}),
                             (command(), {"cwd": str(ROOT.parent)})):
            with self.assertRaises(ProcessDenied):
                guarded(argv, **kwargs)
        self.assertEqual((p.reserved, p.created, FakeBase.creations), (0, 0, 0))

    def test_g03_six_unique_calls_no_retry(self):
        p = policy()
        guarded = guarded_popen_class(FakeBase, p)
        for i in range(6):
            guarded(command(i))
        self.assertEqual((p.reserved, p.created, FakeBase.creations), (6, 6, 6))
        with self.assertRaises(ProcessDenied):
            guarded(command())
        self.assertEqual((p.reserved, p.created), (6, 6))

    def test_g04_stage_and_failed_creation_keep_budget(self):
        for stage in ("S01", "S02", "S03"):
            p = policy(stage)
            with self.assertRaises(ProcessDenied):
                guarded_popen_class(FakeBase, p)(command())
            self.assertEqual(p.reserved, 0)
        class FailingBase:
            def __init__(self, args, **kwargs):
                raise OSError("synthetic creation failure, not an OS call")
        p = policy()
        guarded = guarded_popen_class(FailingBase, p)
        with self.assertRaises(OSError):
            guarded(command())
        self.assertEqual((p.reserved, p.created, p.creation_errors), (1, 0, 1))
        with self.assertRaises(ProcessDenied):
            guarded(command())
        self.assertEqual(p.reserved, 1)
