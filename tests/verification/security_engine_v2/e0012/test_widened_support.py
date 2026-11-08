"""TOP来源恢复的证据破坏负例；不运行目标、不以标签或fixture取代实际父边。"""
from dataclasses import replace
from types import SimpleNamespace
import unittest

from security_engine.rules.evidence import candidates
from security_engine.semantics.ir import Origin, stable_id
from security_engine.semantics.limits import Bounds, Budget, BudgetStop
from .test_try_path import analyze


class WidenedPathSupportTests(unittest.TestCase):
    def setUp(self):
        rows, _, self.engine, _, _, _, self.opened = analyze()
        self.assertEqual(len(rows), 1)
        self.requests = [request for _, request in self.engine.sinks.values()
                         if request.site == self.opened.id]
        self.assertTrue(self.requests)
        # 此处只恢复已有精确证据，不允许把抽象Value本身从TOP偷偷改窄。
        self.assertTrue(all(request.arguments[0].sources == frozenset(('*',))
                            for request in self.requests))
        self.join_keys = [key for key, (_, request) in self.engine.model_calls.items()
                          if self.engine.bindings.calls.get(request.site, {}).get('target') == 'os.path.join']
        self.assertTrue(self.join_keys)

    def recompute(self):
        units = self.engine.program.units
        entries = {u.source.path: {'path': u.source.path, 'bytes': len(u.source.raw),
                                   'sha256': u.source.sha256} for u in units}
        data = {u.source.path: u.source.raw for u in units}
        return candidates(self.engine, self.engine.catalogue, ('native.path',), entries, data,
                          SimpleNamespace(workspace='author', snapshot_id='author'))

    def no_candidate(self):
        rows, suppressed, gaps = self.recompute()
        self.assertEqual(rows, [])
        self.assertEqual(suppressed, 0)
        self.assertTrue(all(request.arguments[0].sources == frozenset(('*',))
                            for request in self.requests))
        return gaps

    def join_steps(self):
        # key由真实caller/context/site生成，不能用任意测试名称冒充调用证明。
        return [stable_id('proof', caller, context, site) for caller, context, site in self.join_keys]

    def test_closed_path_argument_support_recovers_only_conditional_candidate_under_top(self):
        rows, _, _ = self.recompute()
        self.assertEqual(len(rows), 1)
        self.assertIn('known_path_source_support_under_top', rows[0]['evidence']['gaps'])
        self.assertEqual(rows[0]['classification'], 'candidate_only')
        self.assertFalse(rows[0]['evidence']['runtime_trace'])
        self.assertFalse(rows[0]['evidence']['security_confirmation'])
        self.assertTrue(rows[0]['evidence']['paths'])
        self.assertTrue(all(request.arguments[0].sources == frozenset(('*',))
                            for request in self.requests))

    def test_unregistered_join_call_is_not_assumed_transparent_from_its_label(self):
        for key in self.join_keys:
            del self.engine.model_calls[key]
        self.no_candidate()

    def test_model_id_mismatch_cannot_supply_a_path_flow_edge(self):
        for key in self.join_keys:
            model, actual = self.engine.model_calls[key]
            self.engine.model_calls[key] = ({**model, 'id': 'invented-path-model'}, actual)
        self.no_candidate()

    def test_two_matching_forged_model_ids_are_not_catalogue_proof(self):
        for key in self.join_keys:
            model, actual = self.engine.model_calls[key]
            forged = {**model, 'id': 'invented-path-model'}
            self.engine.model_calls[key] = (forged, actual)
            bound = dict(self.engine.bindings.calls[actual.site])
            bound['model'] = forged
            self.engine.bindings.calls[actual.site] = bound
        self.no_candidate()

    def test_nonpath_target_cannot_inherit_path_descriptor_return_flow(self):
        for key in self.join_keys:
            _, actual = self.engine.model_calls[key]
            self.engine.bindings.calls[actual.site] = {
                **self.engine.bindings.calls[actual.site], 'target': 'requests.get'}
        self.no_candidate()

    def test_sink_or_opaque_role_is_not_a_registered_return_flow(self):
        for key in self.join_keys:
            model, actual = self.engine.model_calls[key]
            forged = {**model, 'role': 'opaque'}
            self.engine.model_calls[key] = (forged, actual)
            self.engine.bindings.calls[actual.site] = {
                **self.engine.bindings.calls[actual.site], 'model': forged}
        self.no_candidate()

    def test_removed_actual_source_record_is_not_recreated_from_evidence_token(self):
        self.engine.bindings.sources.clear()
        self.no_candidate()

    def test_source_origin_mismatch_rejects_otherwise_named_token(self):
        # 另一处有效span不是该source的原点；不能因同一文件/标签就接受错位支撑。
        wrong_origin = self.requests[0].origin
        for token, source in tuple(self.engine.bindings.sources.items()):
            self.engine.bindings.sources[token] = {**source, 'origin': wrong_origin}
        self.no_candidate()

    def test_removed_join_actual_parent_edges_do_not_create_implicit_source_path(self):
        for key in self.join_steps():
            self.engine.evidence[key] = replace(self.engine.evidence[key], parents=())
        self.no_candidate()

    def test_spread_argument_shape_cannot_reuse_unexpanded_actual_edges(self):
        for key in self.join_keys:
            model, actual = self.engine.model_calls[key]
            labels = ('*',) + ('',) * (len(actual.arguments) - 1)
            self.engine.model_calls[key] = (model, replace(actual, labels=labels))
        self.no_candidate()

    def test_missing_precise_intermediate_span_does_not_get_filled_from_sink(self):
        for request in self.requests:
            key = request.argument_steps[0]
            step = self.engine.evidence[key]
            self.engine.evidence[key] = replace(step, origin=Origin('file', step.origin.path,
                                                                    step.origin.file_sha256))
        self.no_candidate()

    def test_summary_reference_is_not_silently_expanded_as_local_argument_flow(self):
        for key in self.join_steps():
            self.engine.evidence[key] = replace(self.engine.evidence[key], summary_refs=('unexpanded-summary',))
        self.no_candidate()

    def test_missing_actual_model_revision_is_not_replaced_by_matching_descriptor_label(self):
        for key in self.join_steps():
            self.engine.evidence[key] = replace(self.engine.evidence[key], model_refs=())
        self.no_candidate()

    def test_witness_budget_truncation_does_not_turn_partial_search_into_support(self):
        self.engine.budget = Budget(Bounds(witness_steps=1))
        gaps = self.no_candidate()
        self.assertTrue(any(message.endswith(':path_source_support_budget') for message in gaps))

    def test_cancellation_is_not_caught_as_a_partial_success(self):
        self.engine.budget = Budget(Bounds(poll_items=1), cancelled=lambda: True)
        with self.assertRaises(BudgetStop) as raised:
            self.recompute()
        self.assertEqual(raised.exception.reason, 'cancelled')
