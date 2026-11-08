"""v4组成与真实诊断接口桥接；不调用解析器、引擎、Docker或目标源码。"""
from contextlib import contextmanager
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT), str(ROOT / 'src')]
from tools.native_i3_v4 import worker as w, diagnostics as d


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()


class WorkerTests(unittest.TestCase):
    def test_diagnostic_initialisation_failure_does_not_skip_or_repeat_analysis(self):
        calls, written = [], []
        def initialise():
            raise ValueError('合法ID被诊断旁路拒绝')
        self.assertEqual(w.observed_analysis(lambda: calls.append('analyze') or 42,
                                            initialise, written.append), 42)
        self.assertEqual(calls, ['analyze'])
        self.assertEqual(written, [b'NATIVE_I3_DIAGNOSTIC_FAILURE diagnostic_capture_unavailable\n'])

    def test_unwritable_stderr_does_not_replace_analysis_error(self):
        @contextmanager
        def manager():
            yield
        class Collector:
            def finish(self):
                return b'benign'
        def analyze():
            raise ValueError('ORIGINAL_ANALYSIS_ERROR')
        def write(_):
            raise OSError('stderr unavailable')
        with self.assertRaisesRegex(ValueError, '^ORIGINAL_ANALYSIS_ERROR$'):
            w.observed_analysis(analyze, lambda: (Collector(), manager()), write)

    def test_diagnostic_exit_failure_preserves_success_and_original_error(self):
        class Manager:
            def __enter__(self):
                return self
            def __exit__(self, *_):
                raise RuntimeError('diagnostic exit only')
        class Collector:
            def finish(self):
                return b'benign'
        self.assertEqual(w.observed_analysis(lambda: 7, lambda: (Collector(), Manager()), lambda _: None), 7)
        def analyze():
            raise ValueError('ANALYSIS_FIRST_CAUSE')
        with self.assertRaisesRegex(ValueError, '^ANALYSIS_FIRST_CAUSE$'):
            w.observed_analysis(analyze, lambda: (Collector(), Manager()), lambda _: None)

    def composition(self, root, pack, *, helper=True):
        rows = []
        for name in (w.WORKER, 'tools/native_i3_v4/diagnostics.py') if helper else (w.WORKER,):
            path = root / name; path.parent.mkdir(parents=True, exist_ok=True)
            raw = b'# benign maintained component\n'; path.write_bytes(raw)
            rows.append({'path': name, 'bytes': len(raw), 'sha256': sha256(raw).hexdigest()})
        value = {'schema': 'native-source-composition/1', 'version': 'm-author',
                 'source_execution': False, 'rule_pack': pack, 'files': rows,
                 'parent_composition_sha256': 'a' * 64, 'base_binding_sha256': 'b' * 64,
                 'base_only_b2_source_manifest': {}, 'e_increment_manifest_sha256': 'c' * 64,
                 'e_increment_archive_sha256': 'd' * 64}
        raw = encoded(value); (root / 'composition-manifest.json').write_bytes(raw)
        return sha256(raw).hexdigest()

    def test_new_and_two_legacy_packs_are_explicit(self):
        self.assertEqual(w.PACKS, {w.PACK, 'e-development-mechanisms/0.2.2-rc1',
                                  'e-development-mechanisms/0.2.1-rc1'})
        for pack in w.PACKS:
            with self.subTest(pack=pack), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp); digest = self.composition(root, pack)
                with patch.dict(os.environ, NATIVE_COMPOSITION_SHA256=digest):
                    self.assertEqual(w.checked_composition(root)['rule_pack'], pack)

    def test_unknown_pack_cannot_inherit_legacy_admission(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); digest = self.composition(root, 'unapproved/0.0.1')
            with patch.dict(os.environ, NATIVE_COMPOSITION_SHA256=digest):
                with self.assertRaisesRegex(ValueError, 'COMPOSITION_SCHEMA'):
                    w.checked_composition(root)

    def test_diagnostic_helper_is_a_bound_member(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); digest = self.composition(root, w.PACK, helper=False)
            with patch.dict(os.environ, NATIVE_COMPOSITION_SHA256=digest):
                with self.assertRaisesRegex(ValueError, 'UNLISTED_MEMBER'):
                    w.checked_composition(root)

    def test_modified_component_cannot_pass_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); digest = self.composition(root, w.PACK)
            (root / w.WORKER).write_bytes(b'changed')
            with patch.dict(os.environ, NATIVE_COMPOSITION_SHA256=digest):
                with self.assertRaisesRegex(ValueError, 'MEMBER_CHANGED'):
                    w.checked_composition(root)

    def test_legacy_hashes_match_actual_frozen_parent_documents(self):
        parent = ROOT / 'runtime/security/native-engine/v1/compositions/d141-i3-r1'
        manifest = (parent / 'composition-manifest.json').read_bytes()
        self.assertEqual(sha256(manifest).hexdigest(), '6b5b73969264f3e9baa2a65d590385100af8a2144b457d7f9212e3214e5b50e2')
        for pack, expected in w.LEGACY.items():
            actual = tuple(sha256(encoded(json.loads((parent / 'rules' / pack / leaf).read_bytes()))).hexdigest()
                           for leaf in ('rules.json', 'models.json'))
            self.assertEqual(actual, expected)

    def test_actual_E_capture_roundtrip_does_not_record_values(self):
        # 真正E接口+完整B1 Origin，不用两套手造事件误认为生产者/消费者互认。
        path = ROOT / 'src/security_engine/diagnostics.py'
        spec = importlib.util.spec_from_file_location('_d142_E_diag_bridge', path)
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        from security_engine.semantics.ir import Origin
        from security_engine.semantics.domain import Value
        raw = b'benign\r\n'; digest = sha256(raw).hexdigest()
        job = {'task_id': 'task-d142', 'workspace': 'workspace-d142', 'project_id': 'project-d142',
               'snapshot_id': 'snapshot-d142', 'composition_sha256': 'a' * 64,
               'rule_pack_sha256': 'b' * 64, 'model_pack_sha256': 'c' * 64,
               'files': [{'path': 'benign.py', 'bytes': len(raw), 'sha256': digest}]}
        span = {'schema': 'se.source_span/1', 'protocol_version': '1.0.0-rc1',
                'workspace_id': job['workspace'], 'snapshot_id': job['snapshot_id'],
                'project_id': job['project_id'], 'path': 'benign.py', 'file_sha256': digest,
                'start_byte': 0, 'end_byte': 6, 'start_line': 1, 'end_line': 1,
                'start_column_byte': 0, 'end_column_byte': 6}
        origin = Origin('span', 'benign.py', digest, tuple(span.items()))
        collector = d.DiagnosticCollector(job, source_reader=lambda entry: raw)
        with module.capture(collector.observe, max_events=511):
            module.emit('evaluation', origin=origin, function_id='function.author', node_id='node.author',
                        value=Value.literal('str', 'SENTINEL_SECRET_NOT_FOR_LOGS'),
                        normal_before=True, normal_after=False, reason='read_unbound')
        stderr = collector.finish()
        self.assertNotIn(b'SENTINEL_SECRET_NOT_FOR_LOGS', stderr)
        result = d.parse_eval_diagnostics(stderr, job, source_reader=lambda entry: raw)
        self.assertEqual(result['state'], 'complete', result.get('errors'))
        observed = result['events'][0]['event']
        self.assertTrue(observed['normal_before']); self.assertFalse(observed['normal_after'])
        self.assertEqual(observed['span']['end_byte'], 6)
        self.assertFalse(result['candidate_evidence'])


if __name__ == '__main__':
    unittest.main()
