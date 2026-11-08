"""实际私有IR引擎到诊断/发布接线；观测不能补候选或改变分析结果。"""
import unittest

from security_engine.diagnostics import capture
from security_engine.rules.evidence import candidates
from security_engine.rules.runner import publication_rules
from types import SimpleNamespace
from .test_ambient_shapes import complex_shape, project as python_project
from .test_possible_receiver_shapes import bundle_case, project as may_project


class EngineObservationTests(unittest.TestCase):
    def test_complex_python_observation_preserves_result_and_actual_sink_argument_source(self):
        case = complex_shape()
        baseline = python_project(case)[0]
        events = []
        with capture(events.append, source_sha256s=(case[0].source.sha256,), function_ids=(case[1].id,)):
            observed = python_project(complex_shape())[0]
        self.assertEqual([r['fingerprint'] for r in baseline], [r['fingerprint'] for r in observed])
        sinks = [r for r in events if r.get('node_id') == case[4].id and r.get('sink_evaluated') is True]
        self.assertTrue(sinks)
        self.assertTrue(any(any(t.startswith('source:') for t in e['args'][0]['sources']) for e in sinks))
        self.assertTrue(all(e['span'] is not None and e['file_sha256'] == case[0].source.sha256 for e in sinks))
        self.assertTrue(any(e['stage'] == 'summary' for e in events))

    def test_certain_local_exception_is_observed_without_inventing_sink_or_cause(self):
        case = complex_shape(local_shadow=True)
        events = []
        with capture(events.append, function_ids=(case[1].id,)):
            rows, _, _, _, _ = python_project(case)
        self.assertFalse(rows)
        stopped = [e for e in events if e.get('first_normal_stop') is True and e['stage'] == 'evaluation']
        self.assertTrue(stopped)
        self.assertTrue(all(e['normal_before'] is True and e['normal_after'] is False for e in stopped))
        self.assertFalse(any(e.get('node_id') == case[4].id and e.get('sink_evaluated') is True for e in events))
        self.assertTrue(any(e['stage'] == 'site_summary' and e.get('node_id') == case[4].id
                            and e['reason'] == 'registered_eval_not_observed' for e in events))

    def test_observer_failure_does_not_manufacture_or_remove_hypothesis_candidate(self):
        case = bundle_case()
        baseline = may_project(case)[0]
        def failed(_event):
            raise OSError('private diagnostic output unavailable')
        with capture(failed, max_events=32):
            rows, bound, _, _, facts = may_project(bundle_case())
        self.assertEqual([r['fingerprint'] for r in baseline], [r['fingerprint'] for r in rows])
        call = case[-1]
        self.assertNotIn(call.id, bound.calls)
        self.assertEqual(next(c for c in facts['calls'] if c['id'] == call.id)['resolution'], 'unknown')

    def test_concrete_hypothesis_never_grants_unselected_rule_publication(self):
        case = bundle_case()
        _, bound, engine, _, facts = may_project(case)
        units = case[0]
        entries = {u.path: {'path': u.path, 'bytes': len(u.source.raw), 'sha256': u.source.sha256} for u in units}
        selected = publication_rules(facts, ('native.command',))
        self.assertEqual(selected, [])
        rows, _, _ = candidates(engine, bound.catalogue, selected, entries,
            {u.path: u.source.raw for u in units}, SimpleNamespace(workspace='author', snapshot_id='author'))
        self.assertEqual(rows, [])
