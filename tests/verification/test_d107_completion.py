"""D107 exact positives/negatives. Native methods never substitute host parsing."""
from copy import deepcopy
from dataclasses import replace
import sys
import unittest

import engine_protocol.semantic_revision1 as legacy
import engine_protocol.semantic_revision2 as ep
from security_engine.semantics.completion import closed, excluded_blocks
from security_engine.semantics.closeout import initial_population
from security_engine.semantics.artifacts import Projection, package
from security_engine.semantics.limits import Budget, Bounds
from security_engine.semantics.worker import run
from verification.security_engine_v2.support_semantic_bridge import (
    pure_run, projected, bootstrap, cancel_request)


class CompletionTests(unittest.TestCase):
    def test_c01_actual_fixed_point_receipts_close(self):
        *_, result = pure_run()
        self.assertTrue(result.functions)
        self.assertTrue(all(closed(row) for row in result.functions))

    def test_c02_bottom_blocks_preserved_and_classified(self):
        *_, engine, projection, bundle = projected()
        rows = [r for r in bundle.records if r.schema_id == 'se.semantic_cfg_block_record/1']
        self.assertEqual(len(rows), sum(len(r.cfg.blocks) for r in engine.results.values()))
        self.assertTrue(all(r['processing_state'] == 'complete' for r in rows))
        self.assertTrue(any(r.schema_id == 'se.semantic_diagnostic_record/1' and
                            r['code'] == 'abstract_unreachable_classified' for r in bundle.records))

    def test_c03_missing_receipt_cannot_certify_bottom(self):
        *_, result = pure_run()
        self.assertFalse(closed(replace(result.functions[0], closure=None)))

    def test_c04_unfinished_queue_cannot_certify_bottom(self):
        *_, result = pure_run(); row = result.functions[0]
        self.assertFalse(closed(replace(row, closure=replace(row.closure, queue_empty=False))))

    def test_c05_missing_edge_receipt_rejected(self):
        *_, result = pure_run(); row = next(x for x in result.functions if x.closure.edges)
        self.assertFalse(closed(replace(row, closure=replace(row.closure, edges=row.closure.edges[:-1]))))

    def test_c06_wrong_context_receipt_rejected(self):
        *_, result = pure_run(); row = result.functions[0]
        self.assertFalse(closed(replace(row, closure=replace(row.closure, context=('other',)))))

    def test_c07_partial_result_cannot_certify_bottom(self):
        *_, result = pure_run(); row = result.functions[0]
        self.assertFalse(closed(replace(row, processing_state='partial')))

    def test_c08_missing_actual_context_cannot_certify_bottom(self):
        *_, engine, result = pure_run(); row = result.functions[0]
        self.assertFalse(excluded_blocks(row.function_id, result.functions,
                                        (row.context, ('missing',)), engine.budget))

    def test_c09_unknown_constants_remain_unknown(self):
        *_, bundle = projected()
        roots = [r for r in bundle.records if r.schema_id == 'se.semantic_operation_record/1' and r['op'] == 'parameter']
        self.assertTrue(roots)
        for row in roots:
            self.assertIsNone(row['value']['constants'])
            self.assertIn('constant_value_unknown', row['value']['unknown_reasons'])

    def test_c10_query_and_path_source_support_complete(self):
        *_, bundle = projected()
        queries = [r for r in bundle.records if r.schema_id == 'se.semantic_witness_query_record/1']
        paths = [r for r in bundle.records if r.schema_id == 'se.semantic_witness_path_record/1']
        self.assertTrue(queries and paths)
        self.assertTrue(all(r['processing_state'] == 'complete' for r in queries))
        self.assertTrue(all(r['complete_source_support'] and not r['runtime_trace'] and not r['security_confirmation'] for r in paths))

    def test_c11_corrected_public_verifier_checks_actual_bundle(self):
        fixture, admitted, *_, bundle = projected()
        verified = ep.validate_evidence_closure(bundle.records, external_records=(),
            source_entries=admitted.source_entries, model_bundle=fixture.inputs.material.model_bundle,
            context=fixture.contexts[0], grants=fixture.inputs.material.grants)
        self.assertEqual([r['id'] for r in verified], [r['id'] for r in bundle.records])

    def test_c12_legacy_verifier_not_silently_changed(self):
        fixture, admitted, *_, bundle = projected()
        with self.assertRaises(legacy.SemanticProtocolError):
            legacy.validate_evidence_closure(bundle.records, external_records=(),
                source_entries=admitted.source_entries, model_bundle=fixture.inputs.material.model_bundle,
                context=fixture.contexts[0], grants=fixture.inputs.material.grants)

    def test_c13_no_record_removed_from_coverage_partition(self):
        *_, bundle = projected()
        ep.validate_coverage(bundle.coverage, population=bundle.population, records=bundle.records)
        for dim in bundle.coverage['dimensions']:
            if dim['known_total'] is not None:
                self.assertEqual(sum(dim[k] for k in ('complete', 'partial', 'failed', 'not_run')), dim['known_total'])

    def test_c14_declaration_target_is_write_not_unobserved_read(self):
        *_, bundle = projected()
        targets = [r for r in bundle.records if r.schema_id == 'se.semantic_operation_record/1' and r['op'] == 'write']
        self.assertTrue(targets)
        self.assertTrue(all(r['processing_state'] == 'complete' for r in targets))

    def test_c15_cancel_and_budget_do_not_gain_complete_receipts(self):
        *_, result = pure_run(budget=Budget(Bounds(state_publications=1), clock=lambda: 0.0))
        self.assertEqual(result.processing_state, 'partial')
        self.assertTrue(all(not closed(row) for row in result.functions))

    def test_c16_missing_receipt_keeps_unprocessed_population(self):
        fixture, admitted, program, permit, engine, result = pure_run()
        result = replace(result, functions=tuple(replace(r, closure=None) for r in result.functions))
        projection = Projection(admitted, initial_population(fixture.inputs), program, engine.budget)
        population, coverage, rows = projection.project(result, engine)
        self.assertEqual(coverage['processing_state'], 'partial')
        self.assertTrue(any(u.processing_state == 'not_run' for u in population.units))


class SourceDomainTests(unittest.TestCase):
    def setUp(self):
        *_, bundle = projected()
        self.query = next(r.as_dict() for r in bundle.records if r.schema_id == 'se.semantic_witness_query_record/1')
        destination = self.query['destination_ref']['target']['record_id']
        self.row = next(r.as_dict() for r in bundle.records if r['id'] == destination)
        self.source = self.query['source_token_ref']

    def test_p01_constant_top_only_does_not_erase_source_support(self):
        self.assertTrue(ep.source_support_complete(self.row, self.source))

    def test_p02_source_top_stays_unproved(self):
        self.row['value']['sources'] = {'kind': 'top', 'reason': 'source_support_unavailable'}
        self.assertFalse(ep.source_support_complete(self.row, self.source))

    def test_p03_unknown_callee_stays_unproved(self):
        self.row['value']['unknown_reasons'].append('unknown_callee')
        self.assertFalse(ep.source_support_complete(self.row, self.source))

    def test_p04_alias_top_stays_unproved(self):
        self.row['value']['points_to'] = {'kind': 'top', 'reason': 'allocation_target_unknown'}
        self.assertFalse(ep.source_support_complete(self.row, self.source))

    def test_p05_function_top_stays_unproved(self):
        self.row['value']['function_refs'] = {'kind': 'top', 'reason': 'function_target_unknown'}
        self.assertFalse(ep.source_support_complete(self.row, self.source))

    def test_p06_maybe_initialized_stays_unproved(self):
        self.row['value']['initialization'] = 'maybe'
        self.assertFalse(ep.source_support_complete(self.row, self.source))

    def test_p07_unknown_source_identity_stays_unproved(self):
        self.row['value']['sources']['items'] = []
        self.assertFalse(ep.source_support_complete(self.row, self.source))

    def test_p08_precision_loss_stays_unproved(self):
        self.row['precision_loss_refs'] = [self.source]
        self.assertFalse(ep.source_support_complete(self.row, self.source))

    def test_p09_opaque_steps_stay_unproved(self):
        self.row['op'] = 'opaque'
        self.assertFalse(ep.source_support_complete(self.row, self.source))

    def test_p10_truncated_step_stays_unproved(self):
        self.row['processing_state'] = 'partial'
        self.assertFalse(ep.source_support_complete(self.row, self.source))

    def test_p11_field_ambiguity_stays_unproved(self):
        self.row['value']['field_depth'] = 1
        self.assertFalse(ep.source_support_complete(self.row, self.source))

    def test_p12_top_value_cannot_omit_precision_reason(self):
        self.row['value']['unknown_reasons'] = []
        self.assertFalse(ep.source_support_complete(self.row, self.source))


class VerifierNegativeTests(unittest.TestCase):
    def setUp(self):
        self.fixture, self.admitted, *_, bundle = projected()
        self.rows = [r.as_dict() for r in bundle.records]
        query = next(r for r in self.rows if r['schema'] == 'se.semantic_witness_query_record/1')
        self.destination = next(r for r in self.rows if r['id'] == query['destination_ref']['target']['record_id'])

    def denied(self):
        with self.assertRaises(ep.SemanticProtocolError):
            ep.validate_evidence_closure(tuple(ep.validate(r['schema'], r) for r in self.rows),
                external_records=(), source_entries=self.admitted.source_entries,
                model_bundle=self.fixture.inputs.material.model_bundle,
                context=self.fixture.contexts[0], grants=self.fixture.inputs.material.grants)

    def test_v01_full_verifier_rejects_actual_unknown_effect(self):
        self.destination['value']['unknown_reasons'].append('unproven_effect')
        self.destination['value']['unknown_reasons'].sort()
        self.denied()

    def test_v02_full_verifier_rejects_missing_support_edge(self):
        self.destination['premise_refs'] = []
        self.denied()

    def test_v03_full_verifier_rejects_source_not_present_in_value(self):
        self.destination['value']['sources']['items'] = []
        self.denied()

    def test_v04_full_verifier_rejects_nonparameter_root(self):
        root = next(r for r in self.rows if r['schema'] == 'se.semantic_operation_record/1' and r['op'] == 'parameter')
        root['op'] = 'read'
        self.denied()


class NativeCompletionTests(unittest.TestCase):
    def setUp(self):
        if sys.platform != 'linux' or sys.version_info[:3] != (3, 12, 16):
            raise RuntimeError('Actual fixed Linux/CPython3.12.16 environment required')

    def actual(self, files):
        fixture = bootstrap(files)
        outcome = run(fixture.inputs)
        self.assertIsNone(outcome.original_error)
        self.assertIsNotNone(outcome.bundle)
        self.assertFalse(outcome.commit_authorized)
        return fixture, outcome

    def test_n01_python_identity_complete_with_constant_unknown(self):
        _, outcome = self.actual((('a.py', 'python', b'def identity(value):\n    return value\n'),))
        self.assertEqual(outcome.result['processing_state'], 'complete')

    def test_n02_javascript_identity_complete_with_constant_unknown(self):
        _, outcome = self.actual((('a.js', 'javascript', b'function identity(value) { return value; }\n'),))
        self.assertEqual(outcome.result['processing_state'], 'complete')

    def test_n03_same_two_language_normal_material_complete(self):
        _, outcome = self.actual((('neutral.py', 'python', b'def identity(value):\n    return value\n'),
                                  ('neutral.js', 'javascript', b'function identity(value) { return value; }\n')))
        self.assertEqual(outcome.result['processing_state'], 'complete')
        self.assertTrue(any(r.schema_id == 'se.semantic_witness_path_record/1' and r['complete_source_support'] for r in outcome.bundle.records))

    def test_n04_reachable_unknown_call_is_still_partial(self):
        _, outcome = self.actual((('a.py', 'python', b'def f(value):\n    return unavailable(value)\n'),))
        self.assertEqual(outcome.result['processing_state'], 'partial')

    def test_n05_unreachable_blocks_not_deleted(self):
        _, outcome = self.actual((('a.py', 'python', b'def f(value):\n    if False:\n        return unavailable(value)\n    return value\n'),))
        rows = [r for r in outcome.bundle.records if r.schema_id == 'se.semantic_cfg_block_record/1']
        self.assertGreater(len(rows), 3)
        dim = next(d for d in outcome.coverage['dimensions'] if d['kind'] == 'cfg_blocks')
        self.assertEqual(dim['known_total'], len(rows))

    def test_n06_unsupported_syntax_remains_partial(self):
        _, outcome = self.actual((('a.py', 'python', b'def f(value):\n    with value as other:\n        return other\n'),))
        self.assertEqual(outcome.result['processing_state'], 'partial')

    def test_n07_cancel_still_prevents_completion(self):
        fixture = bootstrap((('a.py', 'python', b'def f(value):\n    return value\n'),))
        fixture.cancellations.append(cancel_request(fixture.inputs))
        outcome = run(fixture.inputs)
        self.assertEqual(outcome.stop_reason, 'cancelled')
        self.assertNotEqual(outcome.result['processing_state'], 'complete')

    def test_n08_no_runtime_or_security_confirmation_in_static_proof(self):
        _, outcome = self.actual((('a.js', 'javascript', b'function f(value) { return value; }\n'),))
        for row in outcome.bundle.records:
            if row.schema_id == 'se.semantic_witness_path_record/1':
                self.assertFalse(row['runtime_trace'])
                self.assertFalse(row['security_confirmation'])
