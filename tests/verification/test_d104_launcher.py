"""Launcher bookkeeping only: no process, Docker, parser, target or model runs."""
import json
from pathlib import Path
import tempfile
import unittest

from tools.e2b_native_v4 import finish_once_v3 as launcher


class LauncherBookkeepingTests(unittest.TestCase):
    def setUp(self):
        root = launcher.ROOT / 'runtime/d104/launcher-maintenance-20261102-v1/engineering-temp'
        root.mkdir(parents=True, exist_ok=True)
        self.tmp = tempfile.TemporaryDirectory(dir=root)
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.out = self.root / 'outer'
        self.native = self.root / 'native'
        self.out.mkdir()

    def receipt(self, value):
        path = launcher.supervisor_log(self.out) / 'receipt.json'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value), encoding='utf8')
        return path

    def test_01_supervisor_log_is_scoped_to_attempt(self):
        first = launcher.supervisor_log(self.out)
        second = launcher.supervisor_log(self.root / 'other')
        self.assertNotEqual(first, second)
        self.assertTrue(first.is_relative_to(self.out))

    def test_02_shared_old_log_cannot_collide(self):
        old = self.root / 'processes/independent-R2-supervisor'
        old.mkdir(parents=True)
        self.assertNotEqual(old, launcher.supervisor_log(self.out))
        self.assertFalse(launcher.dispatch_state(self.out, self.native)['native_dispatched'])

    def test_03_request_marker_is_not_a_created_child(self):
        (self.out / 'dispatch.json').write_text('{"state":"requested_not_confirmed"}', encoding='utf8')
        state = launcher.dispatch_state(self.out, self.native)
        self.assertIs(state['native_dispatched'], False)
        self.assertIs(state['cleanup_unknown'], False)

    def test_04_empty_directory_is_not_a_child(self):
        launcher.supervisor_log(self.out).mkdir(parents=True)
        self.assertEqual(launcher.dispatch_state(self.out, self.native)['dispatch_state'], 'not_created')

    def test_05_explicit_no_pid_is_not_dispatched(self):
        self.receipt({'pid': None, 'stop_reason': 'supervision_failure'})
        state = launcher.dispatch_state(self.out, self.native)
        self.assertIs(state['native_dispatched'], False)
        self.assertIs(state['cleanup_unknown'], False)

    def test_06_actual_pid_keeps_cleanup_responsibility(self):
        self.receipt({'pid': 12345})
        state = launcher.dispatch_state(self.out, self.native)
        self.assertIs(state['native_dispatched'], True)
        self.assertIs(state['cleanup_unknown'], True)
        self.assertEqual(state['supervisor_pid'], 12345)

    def test_07_missing_receipt_after_claim_is_unknown(self):
        log = launcher.supervisor_log(self.out)
        log.mkdir(parents=True)
        (log / 'launch.json').write_text('{"pid":null}', encoding='utf8')
        state = launcher.dispatch_state(self.out, self.native)
        self.assertIsNone(state['native_dispatched'])
        self.assertIs(state['cleanup_unknown'], True)

    def test_08_malformed_receipt_cannot_clear_responsibility(self):
        path = self.receipt({'pid': None})
        path.write_bytes(b'{')
        self.assertIs(launcher.dispatch_state(self.out, self.native)['cleanup_unknown'], True)

    def test_09_boolean_or_negative_pid_is_not_creation_proof(self):
        for pid in (True, False, -1, 0, '123'):
            with self.subTest(pid=pid):
                self.receipt({'pid': pid})
                state = launcher.dispatch_state(self.out, self.native)
                self.assertIsNone(state['native_dispatched'])
                self.assertIs(state['cleanup_unknown'], True)

    def test_10_native_output_contradicts_no_child_claim(self):
        self.receipt({'pid': None})
        self.native.mkdir()
        state = launcher.dispatch_state(self.out, self.native)
        self.assertIsNone(state['native_dispatched'])
        self.assertIs(state['cleanup_unknown'], True)
