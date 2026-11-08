"""Six positive and fourteen negative framing cases. Written, not run in D51.

D50 bytes are immutable historical replay, NOT a new engine observation.
All other bytes are synthetic engineering data, never customer evidence.
"""
import base64
import unittest
from .common import EvidenceError, digest, encoded, strict_json, verify_file
from .framing import core_json, cli_json, MAX_STREAM_BYTES
from .test_engineering import ROOT, synthetic_fixture, RUN, BIND
from . import verdict

REPLAY = ROOT / 'verification/offline_a1_v2_inputs/0.2.0-rc2/replay/expected.json'


def replace_stdout(record, raw):
    record['stdout_base64'] = base64.b64encode(raw).decode('ascii')
    record['stdout_sha256'] = digest(raw)


class Framing20(unittest.TestCase):
    def reject(self, function, *args):
        with self.assertRaises(EvidenceError):
            function(*args)

    def test_F01(self):
        expected = strict_json(REPLAY.read_bytes())
        raw = verify_file(ROOT / expected['raw_copy']['path'], expected['raw_copy'])
        self.assertEqual(raw, verify_file(ROOT / expected['original_raw']['path'], expected['original_raw']))
        value, audit = core_json(raw)
        self.assertEqual(audit['raw']['sha256'], expected['raw_copy']['sha256'])
        self.assertEqual(audit['progress_bytes'], 2)
        self.assertEqual(audit['progress'][0]['kind'], 'completed_file')
        self.assertEqual(audit['json'], expected['expected_json_span'])
        self.assertEqual(audit['trailing_whitespace'], expected['expected_trailing_span'])
        self.assertEqual(value['version'], '1.179.0')
        self.assertEqual(value['paths']['scanned'], [])
        self.assertTrue(audit['framing_only_not_acceptance'])
        self.assertFalse(expected['changes_old_A1_acceptance'])

    def test_F02(self):
        value, audit = core_json(b'{"x":1}')
        self.assertEqual(value, {'x': 1})
        self.assertEqual(audit['progress'], [])
        self.assertEqual(audit['json']['offset'], 0)
        self.assertEqual(cli_json(b'{"x":1}')[0], value)

    def test_F03(self):
        _, audit = core_json(b'0\n.\n{"x":1}')
        self.assertEqual([x['kind'] for x in audit['progress']], ['extra_targets', 'completed_file'])
        self.assertEqual(audit['extra_targets'], 0)
        self.assertEqual(audit['json']['offset'], 4)

    def test_F04(self):
        obj = encoded({'note': '材料定位'})
        raw = b'.\n' + obj + b' \t\r\n'
        value, audit = core_json(raw)
        self.assertEqual(value['note'], '材料定位')
        self.assertEqual(audit['json'], {'offset': 2, 'bytes': len(obj), 'sha256': digest(obj)})
        self.assertEqual(audit['trailing_whitespace']['bytes'], 4)
        self.assertEqual(audit['raw']['sha256'], digest(raw))

    def test_F05(self):
        obj = {'message': '.\n0\n{"literal":1}', 'n': '123\n'}
        self.assertEqual(core_json(b'.\n' + encoded(obj))[0], obj)

    def test_F06(self):
        f = synthetic_fixture()
        first = f['records'][0]
        replace_stdout(first, b'.\n' + base64.b64decode(first['stdout_base64']))
        observed = verdict.final(f['records'], f['lock'], RUN, BIND, f['cleanup'])
        self.assertTrue(observed['accepted'])
        self.assertFalse(observed['A2_gate_automatically_open'])
        self.assertEqual(observed['observed']['normal'][0]['framing']['completed_file_records'], 1)

    def test_F07(self):
        for raw in (b'log\n{}', b' \n{}', b' {}', b'.\nlog\n{}', b'!{}'):
            with self.subTest(raw=raw): self.reject(core_json, raw)

    def test_F08(self):
        for raw in (b'.', b'0', b'.{}', b'0{}'):
            with self.subTest(raw=raw): self.reject(core_json, raw)

    def test_F09(self):
        for raw in (b'.\n', b'0\n', b''):
            with self.subTest(raw=raw): self.reject(core_json, raw)

    def test_F10(self):
        self.reject(core_json, b'.\n{}\n{}')

    def test_F11(self):
        for raw in (b'.\n{}garbage', b'{}\n.\n', b'{}\x00'):
            with self.subTest(raw=raw): self.reject(core_json, raw)

    def test_F12(self):
        for raw in (b'.\n{', b'.\n{"x":1,"x":2}', b'{"x":NaN}', b'{"x":1e999}'):
            with self.subTest(raw=raw): self.reject(core_json, raw)

    def test_F13(self):
        for token in (b'+0', b'-0', b'00', b'01', b'1.0', b'0x0', b'0 ', b'00000000000'):
            with self.subTest(token=token): self.reject(core_json, token + b'\n{}')

    def test_F14(self):
        for token in (b'1', b'2', b'4294967295'):
            with self.subTest(token=token): self.reject(core_json, token + b'\n{}')

    def test_F15(self):
        for raw in (b'0\n' * 65 + b'{}', b'.\n.\n{}', b'0' * 4097 + b'\n{}', b'{' + b' ' * MAX_STREAM_BYTES):
            with self.subTest(length=len(raw)): self.reject(core_json, raw)

    def test_F16(self):
        for raw in (b'.\n{"x":"\xff"}', b'\xef\xbb\xbf{}', b'.\r\n{}', b'0\r\n{}', b'{"x":1}\xc2\xa0'):
            with self.subTest(raw=raw): self.reject(core_json, raw)

    def test_F17(self):
        for raw in (b'.\n{}', b'0\n{}'):
            with self.subTest(raw=raw): self.reject(cli_json, raw)
        f = synthetic_fixture(); last = f['records'][-1]
        replace_stdout(last, b'.\n' + base64.b64decode(last['stdout_base64']))
        self.reject(verdict.meta, last, f['lock'])

    def test_F18(self):
        f = synthetic_fixture(); row = f['records'][0]
        row['stdout_sha256'] = '0' * 64
        self.reject(verdict.frame_record, row)
        row.pop('stdout_base64')
        self.reject(verdict.frame_record, row)
        row['stdout_base64'] = '!invalid!'
        self.reject(verdict.frame_record, row)

    def test_F19(self):
        f = synthetic_fixture(); row = f['records'][0]
        replace_stdout(row, b'.\n' + base64.b64decode(row['stdout_base64']))
        err = (ROOT / 'runtime/d46/acceptance/a1-27228aeb7e044610bdf4a26d5878fd81/native-stderr.log').read_bytes()
        self.assertTrue(err)
        row['stderr_base64'] = base64.b64encode(err).decode()
        row['stderr_sha256'] = digest(err)
        normal = next(x for x in f['lock']['materials'] if x['role'] == 'normal')
        self.reject(verdict.normal, row, normal)

    def test_F20(self):
        f = synthetic_fixture(); row = f['records'][0]
        replace_stdout(row, b'.\n' + base64.b64decode(row['stdout_base64']))
        self.assertTrue(verdict.frame_record(row)[2]['framing_only_not_acceptance'])
        self.reject(verdict.final, [row], f['lock'], RUN, BIND, f['cleanup'])
