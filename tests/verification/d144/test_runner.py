"""固定来源执行器的纯契约；只用良性临时原件/替身，不派发引擎或Docker。"""
from contextlib import nullcontext
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import zipfile

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tests'))
from verification.d144 import runner as r


class BasicTests(unittest.TestCase):
    def test_frozen_original_loader_keeps_exact_method_and_limits(self):
        core = r.load_core()
        self.assertEqual(core.REVISION, 'e0015-i3')
        self.assertEqual(core.HOME, r.HOME)
        self.assertEqual(core.BUDGET, r.BUDGET)
        self.assertEqual((r.BUDGET['docker_commands_maximum'], r.BUDGET['cleanup_reserve']), (80, 40))
        self.assertEqual((r.BUDGET['host_minimum_bytes'], r.BUDGET['file_deadline_ms']), (4 * 1024**3, 5000))
        self.assertEqual(r.PACK, 'e-development-mechanisms/0.2.3-rc1')

    def test_changed_frozen_source_is_refused_before_compilation(self):
        with tempfile.TemporaryDirectory(prefix='d144-frozen-pure-') as name:
            root = Path(name); path = root / r.FROZEN['runner'][0]
            path.parent.mkdir(parents=True); path.write_bytes(b'raise AssertionError("never execute")')
            with patch.object(r, 'ROOT', root), self.assertRaisesRegex(ValueError, 'FROZEN_RUNNER_CHANGED'):
                r.load_frozen('runner')

    def test_duplicate_json_and_nonfinite_numbers_are_not_accepted(self):
        for raw in (b'{"scope":1,"scope":2}', b'{"value":NaN}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                r.document(raw)


class FixtureTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='d144-metadata-pure-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve(); self.home = self.root / 'runtime/d144'
        self.home.mkdir(parents=True)
        self.stack = []
        for name, value in (('ROOT', self.root), ('HOME', self.home)):
            item = patch.object(r, name, value); item.start(); self.addCleanup(item.stop)

    def write(self, name, value):
        path = self.root / name; path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value if type(value) is bytes else r.encoded(value))
        return path

    def binding(self):
        source = self.write('runtime/d144/benign.txt', b'benign metadata\n')
        method = self.write('runtime/d142/primary/candidate-install.json', b'{"benign":true}')
        author = self.write('tests/verification/d144/runner.py', b'# benign author identity\n')
        scope = self.write('runtime/d144/evaluation-scope.json', {'method_ref': r.ref(method),
            'source_ref': r.ref(source)})
        body = {'schema': 'd144-independent-evaluation-binding/1', 'version': r.VERSION,
            'revision': r.REVISION, 'rule_pack': r.PACK, 'scope': r.ref(scope),
            'files': [r.ref(author)], 'inputs': [r.ref(scope), r.ref(method), r.ref(source)]}
        template = b'python fixed-entry --binding-sha256 ' + b'0' * 64 + b'\r\n'
        body['launcher_masked_sha256'] = hashlib.sha256(template).hexdigest()
        self.write('runtime/d144/actual-binding.json', body)
        digest = r.sha(self.home / 'actual-binding.json')
        self.write('Run-Semantic-Acceptance.cmd', template.replace(b'0' * 64, digest.encode()))
        return digest, r.ref(method)

    def test_binding_covers_exact_scope_sources_and_single_masked_entry(self):
        digest, method = self.binding()
        with patch.object(r, 'METHOD_REF', method):
            self.assertEqual(r.verify_binding(digest)['scope']['path'], 'runtime/d144/evaluation-scope.json')
            self.write('Run-Semantic-Acceptance.cmd', b'changed')
            with self.assertRaisesRegex(ValueError, 'LAUNCHER_CHANGED'):
                r.verify_binding(digest)

    def test_changed_source_is_rejected_not_refreshed_from_output(self):
        digest, method = self.binding(); self.write('runtime/d144/benign.txt', b'edited original')
        with patch.object(r, 'METHOD_REF', method), self.assertRaisesRegex(ValueError, 'REFERENCE_CHANGED'):
            r.verify_binding(digest)

    def test_counter_includes_failed_intents_and_never_counts_other_round(self):
        self.write('runtime/d144/run-fixture/projects/a/management/one.intent.json', {})
        self.write('runtime/d144/run-fixture/projects/a/management/two.intent.json', {})
        self.write('runtime/d142/run-fixture/management/old.intent.json', {})
        self.assertEqual(r.count(), 2)

    def test_unknown_prior_wall_holds_and_known_wall_is_carried(self):
        directory = self.home / 'run-20261107-000000-abcdef'; directory.mkdir()
        with self.assertRaisesRegex(ValueError, 'PRIOR_WALL_UNKNOWN'):
            r.wall_spent(self.home / 'run-new')
        self.write('runtime/d144/run-20261107-000000-abcdef/wall-accounting.json', {'seconds': 17.5})
        self.assertEqual(r.wall_spent(self.home / 'run-new'), 17.5)

    def test_orphan_management_or_unclosed_project_cannot_be_released(self):
        self.write('runtime/d144/run-native-fixture/projects/a/management/one.intent.json', {})
        self.assertFalse(r.released(SimpleNamespace()))
        self.write('runtime/d144/run-native-fixture/projects/a/launch-intent.json', {})
        self.write('runtime/d144/run-native-fixture/projects/a/request.json', {})
        module = SimpleNamespace(strict_json=r.document, read=lambda p: p.read_bytes(),
            release_proof=lambda *_: {'released': False})
        self.assertFalse(r.released(module))

    def test_scratch_archive_preserves_failed_diagnostic_before_cleanup(self):
        out = self.home / 'run-fixture'; out.mkdir()
        scratch = self.root / 'private-scratch'; scratch.mkdir()
        (scratch / 'benign.log').write_bytes(b'benign failure diagnostic\n')
        lease = SimpleNamespace(path=scratch, run_id='owned-fixture')
        self.assertTrue(r.save_evidence(out, lease, {'passed': False, 'primary_status': 'mismatch'}))
        with zipfile.ZipFile(out / 'scratch-diagnostics.zip') as archive:
            self.assertEqual(archive.read('benign.log'), b'benign failure diagnostic\n')
        self.assertTrue((scratch / 'benign.log').exists())
        self.assertTrue((out / 'evidence-index.json').is_file())

    def test_reference_effect_counts_stay_separate_from_formal_unknown_and_extra(self):
        out = self.home / 'run-fixture'; out.mkdir()
        def report(directory, project, workspace):
            expected = [('positive', False), ('normal', False)] if project['name'] == 'first' else [('normal', True), ('gap', False)]
            return {'cases': [{'case_id': str(i), 'expected': kind, 'candidate_observed': hit,
                    'gap_observed': True, 'outcome': 'unknown', 'evidence': []}
                    for i, (kind, hit) in enumerate(expected)], 'unlabelled_candidate_ids': ['candidate.fixture']}
        scope = {'workspace': r.WORKSPACE, 'projects': [{'name': 'first'}, {'name': 'second'}]}
        execution = {'projects': [{'name': name, 'directory': str(out / name), 'passed': True}
                                  for name in ('first', 'second')]}
        fake = SimpleNamespace(compare_project=Mock(side_effect=report))
        with patch.object(r, 'load_frozen', return_value=fake):
            result = r.evaluate(execution, scope, out)
        self.assertEqual(fake.compare_project.call_count, 2)
        self.assertEqual(result['counts']['positive_not_reported'], 1)
        self.assertEqual(result['counts']['normal_without_candidate'], 1)
        self.assertEqual(result['counts']['normal_with_candidate'], 1)
        self.assertEqual(result['counts']['gap_observed'], 1)
        self.assertEqual(result['matched_case_count'], 2)
        self.assertEqual(result['observation_match_rate'], 0.5)
        self.assertFalse(result['observations_all_matched'])
        self.assertEqual(len(result['unlabelled_extra_candidates']), 2)
        self.assertIsNone(result['precision']); self.assertIsNone(result['recall'])
        self.assertEqual(result['formal_verdict'], 'unknown')

    def test_execution_incomplete_is_not_a_safe_normal_or_formal_false_negative(self):
        out = self.home / 'run-fixture'; out.mkdir()
        dataset = {'manifest': {'cases': [{'id': 'normal-case', 'expected': 'normal'}]}}
        scope = {'workspace': r.WORKSPACE, 'projects': [{'name': 'first', 'dataset_ref': {}}]}
        with patch.object(r, 'load_frozen', return_value=SimpleNamespace()), patch.object(r, 'read_ref', return_value=b'{}'), \
                patch.object(r, 'validate_dataset_manifest', return_value=dataset):
            result = r.evaluate({'projects': []}, scope, out)
        self.assertEqual(result['counts']['execution_incomplete'], 1)
        self.assertEqual(result['counts']['normal_without_candidate'], 0)
        self.assertIsNone(result['projects'][0]['cases'][0]['candidate_observed'])


class ExecuteTests(unittest.TestCase):
    setUp = FixtureTests.setUp
    write = FixtureTests.write
    def arrange(self, matched=True, gate='ready'):
        source = self.write('runtime/d144/evaluation-scope.json', {'frozen': True})
        binding = {'scope': r.ref(source)}
        self.order = []
        self.core = SimpleNamespace(gate=Mock(return_value={'state': gate}),
            run=Mock(side_effect=lambda *_: self.order.append('run') or {
                'passed': True, 'projects': [{'name': 'first', 'reused': False}, {'name': 'second', 'reused': False}]}))
        self.freeze = Mock(side_effect=lambda *_: self.order.append('freeze'))
        self.effect = Mock(side_effect=lambda *_: self.order.append('evaluate') or {'observations_all_matched': matched})
        class Lease:
            def __init__(inner, *_args, **_kwargs):
                inner.path = self.root / 'scratch-fixture'; inner.path.mkdir(exist_ok=True); inner.run_id = 'fixture-owned'
            def environment(inner): return nullcontext()
            def cleanup(inner, **kw): return {'deleted': True, **kw}
        for name, value in (('verify_binding', Mock(return_value=binding)), ('load_core', Mock(return_value=self.core)),
                ('freeze_oracles', self.freeze), ('evaluate', self.effect), ('released', Mock(return_value=True)),
                ('save_evidence', Mock(return_value=True)), ('ScratchLease', Lease), ('process_observer', Mock(return_value=None))):
            item = patch.object(r, name, value); item.start(); self.addCleanup(item.stop)

    def test_execute_freezes_before_dispatch_and_does_not_repeat_complete_jobs(self):
        self.arrange()
        self.assertEqual(r.execute('a' * 64), 0)
        self.assertEqual(self.order, ['freeze', 'run', 'evaluate'])
        self.assertEqual(r.execute('a' * 64), 0)
        self.assertEqual(self.core.run.call_count, 1)

    def test_effect_mismatch_saves_result_without_rule_change_or_automatic_retry(self):
        self.arrange(matched=False)
        self.assertEqual(r.execute('a' * 64), 1)
        self.assertEqual(r.execute('a' * 64), 1)
        self.assertEqual(self.core.run.call_count, 1)
        self.assertEqual(self.effect.call_count, 1)

    def test_resource_only_failure_has_no_job_and_can_resume_same_frozen_input(self):
        self.arrange(gate='blocked_resource')
        self.assertEqual(r.execute('a' * 64), 2)
        self.core.run.assert_not_called()
        self.core.gate.return_value = {'state': 'ready'}
        self.assertEqual(r.execute('a' * 64), 0)
        self.assertEqual(self.core.run.call_count, 1)


if __name__ == '__main__':
    unittest.main()
