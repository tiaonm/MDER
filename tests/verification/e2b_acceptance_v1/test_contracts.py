"""Eight pure supervisor methods, authored only; no process launches."""

from pathlib import Path
import hashlib
import os
import sys
import tempfile
import unittest

from .policy import Denied, DockerPolicy, ScriptPolicy, guarded_popen, claim
from .receipts import identity, compare_members, read_ref, write_json
from .resources import ExitObservation, staging_eligible, resource_gate, directory_size


class _Base:
    calls = 0

    def __init__(self, argv, **kwargs):
        _Base.calls += 1
        self.argv = argv

    def wait(self):
        return 0

    def communicate(self):
        return b"out", b"err"


class SupervisionContractTests(unittest.TestCase):
    def setUp(self):
        # Keep all method inputs, including failures, in the owned fresh run.
        base = os.environ.get("E2B_STAGE_TMP")
        if not base or not Path(base).is_dir():
            raise RuntimeError("explicit owned stage scratch required")
        self.root = Path(tempfile.mkdtemp(prefix="m-contract-", dir=base))
        _Base.calls = 0

    def test_bm001_popen_subclass_guard(self):
        script = "print('benign identity only')"
        policy = ScriptPolicy(sys.executable, {"a": hashlib.sha256(script.encode()).hexdigest()}, allowed=True)
        guard = guarded_popen(_Base, policy)
        class Child(guard):
            pass
        self.assertIsInstance(guard, type)
        self.assertTrue(issubclass(Child, _Base))
        item = Child([sys.executable, "-I", "-X", "utf8", "-B", "-c", script])
        self.assertEqual(item.wait(), 0)
        self.assertEqual(item.communicate(), (b"out", b"err"))
        self.assertEqual((policy.reserved, policy.created, _Base.calls), (1, 1, 1))

    def test_bm002_exact_allowlist_no_retry(self):
        script = "print('frozen')"
        p = ScriptPolicy(sys.executable, {"a": hashlib.sha256(script.encode()).hexdigest()}, allowed=True)
        argv = [sys.executable, "-I", "-X", "utf8", "-B", "-c", script]
        guard = guarded_popen(_Base, p)
        with self.assertRaises(Denied):
            guard(argv, env={})
        with self.assertRaises(Denied):
            guard(argv[:-1] + [script + "# changed"])
        self.assertEqual(p.reserved, 0)
        class Fails:
            def __init__(self, args, **kwargs):
                raise OSError("synthetic creation failure, no OS process")
        with self.assertRaises(OSError):
            guarded_popen(Fails, p)(argv)
        with self.assertRaises(Denied):
            guard(argv)
        self.assertEqual((p.reserved, p.created, p.creation_errors), (1, 0, 1))
        self.assertEqual(_Base.calls, 0)

    def test_bm003_resource_receipt_before_gate(self):
        seen = []
        with self.assertRaises(Denied):
            resource_gate(lambda: {"free": 2}, seen.append, {"free": 3})
        self.assertEqual(seen, [{"free": 2}])
        with self.assertRaises(Denied):
            resource_gate(lambda: {"free": None}, seen.append, {"free": 1})
        self.assertEqual(seen[-1], {"free": None})
        self.assertEqual(resource_gate(lambda: {"free": 3}, seen.append, {"free": 3})["free"], 3)

    def test_bm004_scoped_argv_no_global_switch(self):
        p = DockerPolicy(str(self.root / "docker.exe"), "e2b-abcdefgh")
        image = "sha256:" + "1" * 64
        argv = p.create("BM009", image=image, inputs=self.root / "in", output=self.root / "out", bootstrap_sha="2" * 64)
        self.assertEqual(argv[1:3], ("--context", "desktop-linux"))
        for value in ("none", "1073741824", "10001:10001", "--read-only", "--pull", "never"):
            self.assertIn(value, argv)
        self.assertNotIn("build", argv)
        self.assertNotIn("pull", argv)
        with self.assertRaises(Denied):
            p.action("start", "BM009")
        cid = "3" * 64
        p.bind("BM009", cid)
        self.assertEqual(p.action("start", "BM009")[-1], cid)
        with self.assertRaises(Denied):
            p.bind("BM009", "4" * 64)
        with self.assertRaises(Denied):
            p.action("prune", "BM009")
        with self.assertRaises(Denied):
            p.action("remove", "some-other-container")

    def test_bm005_raw_bytes_and_log_threshold(self):
        raw = b"\x00\xff\xfe\r\nUTF8:\xe4\xb8\xad\n"
        path = self.root / "original.bin"
        path.write_bytes(raw)
        ref = identity(self.root, "original.bin")
        self.assertEqual(read_ref(self.root, ref), raw)
        size, count = directory_size(self.root)
        self.assertEqual((size, count), (len(raw), 1))
        with self.assertRaises(Denied):
            read_ref(self.root, ref, maximum=len(raw) - 1)
        self.assertEqual(path.read_bytes(), raw)

    def test_bm006_terminal_is_not_os_exit(self):
        self.assertFalse(staging_eligible(True, True, ExitObservation(0, False, False, False)))
        self.assertFalse(staging_eligible(True, True, ExitObservation(0, True, False, True)))
        self.assertFalse(staging_eligible(True, True, ExitObservation(0, True, True, True, "deadline")))
        self.assertFalse(staging_eligible(True, True, ExitObservation(7, True, True, True)))
        self.assertTrue(staging_eligible(True, True, ExitObservation(0, True, True, True)))

    def test_bm007_once_identity_fail_closed(self):
        claim(self.root, "attempt", {"one": True})
        with self.assertRaises(FileExistsError):
            claim(self.root, "attempt", {"one": True})
        item = self.root / "input.dat"
        item.write_bytes(b"before")
        ref = identity(self.root, "input.dat")
        item.write_bytes(b"after!")
        with self.assertRaises(Denied):
            read_ref(self.root, ref)
        self.assertTrue((self.root / "attempt.json").is_file())

    def test_bm008_history_and_input_preservation(self):
        path = self.root / "history.dat"
        path.write_bytes(b"history")
        before = identity(self.root, "history.dat")
        write_json(self.root / "new-result.json", {"source": before, "status": "not_run"})
        self.assertEqual(compare_members(self.root, [before]), [])
        with self.assertRaises(FileExistsError):
            write_json(self.root / "new-result.json", {"replace": True})
        self.assertEqual(path.read_bytes(), b"history")
        path.write_bytes(b"deliberate scratch-only negative")
        differences = compare_members(self.root, [before])
        self.assertEqual(differences[0]["before"], before)
        self.assertNotEqual(differences[0]["after"]["sha256"], before["sha256"])
