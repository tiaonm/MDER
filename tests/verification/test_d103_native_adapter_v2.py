"""D103 adapter contracts only; no Docker, source execution or models."""
from pathlib import Path
import tempfile
import unittest
from tools.e2b_native_v4.common import HOME, DOCKER, PRIOR, raw, read, write, ref, verify, verify_methods
from tools.e2b_native_v4.driver import OverlayPolicy
from tools.e2b_native_v4.materials import make_case


class AdapterTests(unittest.TestCase):
    def setUp(self):
        location = HOME / 'engineering/tmp'
        location.mkdir(parents=True, exist_ok=True)
        self.tmp = tempfile.TemporaryDirectory(dir=location)
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def rows(self):
        return {'planned': 2, 'started': 2, 'passed': 2, 'methods': [
            {'id': 'one', 'status': 'passed'}, {'id': 'two', 'status': 'passed'}]}

    def policy_args(self):
        return list(OverlayPolicy(str(DOCKER), 'e2b-d103-engineering').create('BM009',
            image='sha256:' + '1' * 64, inputs=self.root, output=self.root / 'output', bootstrap_sha='2' * 64))

    def test_01_same_raw_file_roundtrip(self):
        p = self.root / 'raw.bin'; p.write_bytes(b'\xef\xbb\xbfabc\r\n')
        self.assertEqual(verify(self.root, ref(p, self.root)), p.resolve())

    def test_02_changed_bytes_rejected(self):
        p = self.root / 'raw.bin'; p.write_bytes(b'first'); original = ref(p, self.root); p.write_bytes(b'other')
        with self.assertRaises(ValueError): verify(self.root, original)

    def test_03_escape_rejected(self):
        with self.assertRaises(ValueError): verify(self.root, {'path': '../outside', 'bytes': 0, 'sha256': '0' * 64})

    def test_04_unknown_ref_field_rejected(self):
        with self.assertRaises(ValueError): verify(self.root, {'path': 'a', 'bytes': 0, 'sha256': '0' * 64, 'trusted': True})

    def test_05_write_once_keeps_original(self):
        path = self.root / 'once.json'; write(path, {'original': True})
        with self.assertRaises(FileExistsError): write(path, {'original': False})
        self.assertEqual(read(path), {'original': True})

    def test_06_complete_exact_method_order(self):
        self.assertEqual(len(verify_methods(self.rows(), ['one', 'two'])), 2)

    def test_07_partial_not_promoted(self):
        value = self.rows(); value['started'] = 1
        with self.assertRaises(ValueError): verify_methods(value, ['one', 'two'])

    def test_08_skip_not_promoted(self):
        value = self.rows(); value['methods'][0]['status'] = 'skipped'
        with self.assertRaises(ValueError): verify_methods(value, ['one', 'two'])

    def test_09_duplicate_not_promoted(self):
        with self.assertRaises(ValueError): verify_methods(self.rows(), ['one', 'one'])

    def test_10_reordered_not_promoted(self):
        with self.assertRaises(ValueError): verify_methods(self.rows(), ['two', 'one'])

    def test_11_readonly_implementation_mount(self):
        args = self.policy_args()
        self.assertIn('type=bind,source=' + str(HOME / 'context/project') + ',target=/opt/project,readonly', args)
        self.assertIn('type=bind,source=' + str(self.root.resolve()) + ',target=/approved,readonly', args)

    def test_12_no_network_and_original_caps(self):
        args = self.policy_args()
        for flag, value in [('--network', 'none'), ('--memory', '1073741824'), ('--memory-swap', '1073741824'),
                            ('--cpus', '2'), ('--pids-limit', '64'), ('--user', '10001:10001')]:
            self.assertEqual(args[args.index(flag) + 1], value)
        self.assertIn('--read-only', args)

    def test_13_only_fixed_interpreter_entry(self):
        args = self.policy_args()
        self.assertEqual(args[args.index('--entrypoint') + 1], 'python')
        self.assertIn('/opt/project/verification/e2b_acceptance_v2/run_once.py', args)
        self.assertEqual(args[-1], 'BM009')

    def test_14_no_foreign_case(self):
        with self.assertRaises(Exception):
            OverlayPolicy(str(DOCKER), 'e2b-d103-engineering').create('unknown', image='sha256:' + '1' * 64,
                inputs=self.root, output=self.root / 'out', bootstrap_sha='2' * 64)

    def test_15_actual_material_source_set_and_grants(self):
        import engine_protocol.semantic_revision1 as ep
        directory = self.root / 'actual-material'
        source = (HOME / 'context/project/d103-source-set.json').read_bytes()
        case = make_case(directory, 'BM009', None, source, sorted((PRIOR / 'wheels').glob('*.whl')),
                         read(HOME / 'scope.json'))
        self.assertEqual((directory / case['source_set_manifest']['path']).read_bytes(), source)
        grant = read(directory / case['admission']['grants'][0]['path'])
        allowed = {ep.ref_key(x) for x in grant['allowed_refs']}
        self.assertTrue(all(ep.ref_key(x['ref']) in allowed for x in case['objects']))
        self.assertEqual(case['admission']['model_descriptors'], [])
        self.assertEqual(case['admission']['e1_inputs'], [])
        self.assertNotEqual(case['authority']['trusted_deviation_digests'], [])

    def test_16_unknown_wheel_not_materialized(self):
        bad = self.root / 'bad.whl'; bad.write_bytes(b'not an accepted wheel')
        with self.assertRaises(ValueError):
            make_case(self.root / 'denied', 'BM009', None, b'{}', [bad], {'untrusted': True})
        self.assertFalse((self.root / 'denied').exists())
