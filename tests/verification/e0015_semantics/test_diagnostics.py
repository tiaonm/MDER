"""有界私有诊断的原创元数据检查；不读取私有正文或执行目标源码。"""
from dataclasses import replace
import json
import unittest

from security_engine.diagnostics import FIELDS, PREFIX, capture, emit
from security_engine.semantics.domain import Atom, Value
from security_engine.semantics.ir import Origin
from verification.security_engine_v2.e0007.support import Unit


ORIGIN = Origin('span', 'original_author.py', 'a' * 64, (
    ('start_byte', 0), ('end_byte', 4), ('start_line', 1), ('end_line', 1),
    ('start_column_byte', 0), ('end_column_byte', 4)))


def event(stage='evaluation', **fields):
    emit(stage, origin=ORIGIN, function_id='fn.author', node_id='node.author', **fields)


def wire(row):
    return (PREFIX + ' ' + json.dumps(row, ensure_ascii=False, separators=(',', ':'), allow_nan=False) + '\n').encode('utf-8')


class DiagnosticsTests(unittest.TestCase):
    def test_disabled_emit_does_not_touch_or_render_objects(self):
        class Forbidden:
            def __getattribute__(self, name):
                raise AssertionError('diagnostic_disabled_touched_object')
            def __repr__(self):
                raise AssertionError('diagnostic_disabled_rendered_object')
        emit('evaluation', origin=Forbidden(), value=Forbidden(), arguments=(Forbidden(),))

    def test_only_whitelisted_fields_without_constants_heap_or_secrets(self):
        rows = []
        value = Value(constants=frozenset((Atom('str', 'do-not-log-author-secret'),)),
                      points=frozenset(('do-not-log-address',)), functions=frozenset(('do-not-log-function',)),
                      sources=frozenset(('source:actual',)), unknowns=frozenset(('known_gap',)), types=frozenset(('str',)))
        with capture(rows.append):
            event(value=value, arguments=(value,), context=('call.actual',), normal_before=True, normal_after=True)
        self.assertTrue(rows)
        self.assertTrue(all(set(row) <= FIELDS for row in rows))
        raw = b''.join(wire(row) for row in rows)
        self.assertNotIn(b'do-not-log', raw)
        self.assertEqual(rows[0]['sources'], ['source:actual'])
        self.assertEqual(rows[0]['args'][0]['sources'], ['source:actual'])

    def test_missing_observation_is_null_not_false_empty(self):
        rows = []
        with capture(rows.append):
            event(value=None, arguments=None)
        row = rows[0]
        for key in ('sources', 'unknowns', 'init', 'types', 'args', 'argument_count',
                    'normal_before', 'normal_after', 'sink_evaluated'):
            self.assertIsNone(row[key])

    def test_actual_empty_collections_and_context_are_preserved(self):
        rows = []
        with capture(rows.append):
            event(value=Value(), arguments=(), context=())
        self.assertEqual(rows[0]['sources'], [])
        self.assertEqual(rows[0]['context'], [])
        self.assertEqual(rows[0]['args'], [])
        self.assertEqual(rows[0]['argument_count'], 0)

    def test_filters_are_intersection_of_nonempty_dimensions(self):
        rows = []
        with capture(rows.append, source_sha256s=('a' * 64,), function_ids=('fn.author',), node_ids=('node.author',)):
            event(value=Value())
            emit('evaluation', origin=ORIGIN, function_id='other', node_id='node.author')
            emit('evaluation', origin=replace(ORIGIN, file_sha256='b' * 64), function_id='fn.author', node_id='node.author')
            emit('evaluation', origin=ORIGIN, function_id='fn.author', node_id='other')
        self.assertEqual([row['stage'] for row in rows], ['evaluation', 'summary'])

    def test_registration_without_evaluation_emits_noncausal_site_summary(self):
        rows = []
        with capture(rows.append):
            event('binding', registered=True, target='approved.api', model_id='approved.model')
        site = next(row for row in rows if row['stage'] == 'site_summary')
        self.assertEqual(site['reason'], 'registered_eval_not_observed')
        self.assertIs(site['observed'], False)
        self.assertNotIn('normal_after', site)
        self.assertEqual(rows[-1]['registered_sites_count'], 1)
        self.assertEqual(rows[-1]['observed_sites_count'], 0)

    def test_evaluation_observation_closes_registered_site_in_any_actual_context(self):
        rows = []
        with capture(rows.append):
            event('binding', registered=True)
            event('evaluation', context=('call.context',), observed=True)
        self.assertFalse(any(row['stage'] == 'site_summary' for row in rows))
        self.assertEqual(rows[-1]['observed_sites_count'], 1)

    def test_repeated_identical_event_is_deduplicated(self):
        rows = []
        with capture(rows.append):
            for _ in range(20):
                event(value=Value(), normal_before=True, normal_after=True)
        self.assertEqual(sum(row['stage'] == 'evaluation' for row in rows), 1)
        self.assertGreaterEqual(rows[-1]['dropped'], 19)

    def test_binding_flood_cannot_use_first_normal_stop_or_tail_reserve(self):
        rows = []
        with capture(rows.append, max_events=12):
            for i in range(100):
                emit('binding', origin=ORIGIN, function_id='fn.author', node_id='binding.' + str(i), registered=True)
            event('evaluation', normal_before=True, normal_after=False, reason='read_unbound')
        self.assertLessEqual(len(rows), 12)
        self.assertEqual(rows[-1]['stage'], 'summary')
        self.assertTrue(any(row.get('first_normal_stop') is True and row['stage'] == 'evaluation' for row in rows))
        self.assertTrue(rows[-1]['truncated'])

    def test_one_event_limit_yields_only_tail_summary(self):
        rows = []
        with capture(rows.append, max_events=1):
            event('binding', registered=True)
            event('evaluation', normal_before=True, normal_after=False)
        self.assertEqual([row['stage'] for row in rows], ['summary'])

    def test_line_and_total_caps_include_prefix_utf8_and_newline(self):
        rows = []
        value = Value(sources=frozenset('source:' + str(i) + '中' * 90 for i in range(100)),
                      unknowns=frozenset('gap_' + str(i) for i in range(50)))
        with capture(rows.append, max_bytes=4096, max_line_bytes=1024):
            for i in range(30):
                emit('evaluation', origin=ORIGIN, function_id='fn.author', node_id='node.' + str(i),
                     value=value, arguments=(value,) * 12)
        self.assertLessEqual(sum(len(wire(row)) for row in rows), 4096)
        self.assertTrue(all(len(wire(row)) <= 1024 for row in rows))
        self.assertEqual(rows[-1]['stage'], 'summary')
        self.assertTrue(rows[-1]['truncated'])

    def test_arguments_keep_only_first_eight_slots_and_real_total(self):
        rows = []
        with capture(rows.append):
            event(arguments=tuple(Value() for _ in range(12)))
        self.assertEqual(rows[0]['argument_count'], 12)
        self.assertEqual([arg['slot'] for arg in rows[0]['args']], list(range(8)))
        self.assertTrue(rows[0]['truncated'])

    def test_observer_exceptions_do_not_change_return_or_input_value(self):
        value = Value.parameter('source:author')
        before = value
        def broken(_row):
            raise RuntimeError('do-not-log-observer-secret')
        def operation():
            with capture(broken):
                event(value=value)
                return value
        self.assertIs(operation(), before)

    def test_always_raising_observer_consumes_attempt_and_byte_budgets(self):
        attempts = []
        def broken(row):
            attempts.append(row)
            raise RuntimeError('observer_output_state_unknown')
        with capture(broken, max_events=7, max_bytes=4096, max_line_bytes=1024) as session:
            for at in range(100):
                emit('evaluation', origin=ORIGIN, function_id='f', node_id='attempt.' + str(at),
                     normal_before=True, normal_after=True)
            event(normal_before=True, normal_after=False, reason='read_unbound')
        self.assertLessEqual(len(attempts), 7)
        self.assertLessEqual(sum(len(wire(row)) for row in attempts), 4096)
        self.assertEqual([row['seq'] for row in attempts], list(range(1, len(attempts) + 1)))
        self.assertEqual(session.event_count, len(attempts))
        self.assertGreater(session.dropped, 0)

    def test_accept_then_raise_does_not_refund_an_unknown_output_attempt(self):
        attempts = []
        def fragile(row):
            attempts.append(row)
            if len(attempts) <= 2:
                raise OSError('observer_may_have_written_before_error')
        with capture(fragile, max_events=8, max_bytes=4096, max_line_bytes=1024):
            for at in range(100):
                emit('binding', origin=ORIGIN, function_id='f', node_id='accepted.' + str(at), registered=True)
            event(normal_before=True, normal_after=False, reason='read_unbound')
        self.assertLessEqual(len(attempts), 8)
        self.assertLessEqual(sum(len(wire(row)) for row in attempts), 4096)
        self.assertEqual(attempts[-1]['stage'], 'summary')
        self.assertEqual(attempts[-1]['event_count'], len(attempts))
        self.assertTrue(attempts[-1]['truncated'])
        self.assertGreaterEqual(attempts[-1]['dropped'], 2)
        self.assertEqual([row['seq'] for row in attempts], list(range(1, len(attempts) + 1)))

    def test_unknown_reasons_do_not_relay_exception_messages(self):
        rows = []
        value = Value.unknown('password=do-not-log')
        with capture(rows.append):
            event(value=value, reason='RuntimeError: do-not-log\nsource text')
        raw = b''.join(wire(row) for row in rows)
        self.assertNotIn(b'do-not-log', raw)
        self.assertEqual(rows[0]['reason'], 'non_code_identifier')

    def test_incomplete_or_file_origin_never_gets_a_fabricated_span(self):
        rows = []
        with capture(rows.append):
            emit('evaluation', origin=Origin('file', 'author.py', 'b' * 64), function_id='f', node_id='n')
        self.assertIsNone(rows[0]['span'])

    def test_real_prepared_b1_origin_preserves_only_actual_six_coordinates(self):
        unit = Unit('diagnostic_span.py')
        prepared = unit.source.span(2, 8)
        origin = Origin('span', unit.path, unit.source.sha256, tuple(prepared.items()))
        rows = []
        with capture(rows.append):
            emit('evaluation', origin=origin, function_id='f', node_id='n')
        keys = ('start_byte', 'end_byte', 'start_line', 'end_line', 'start_column_byte', 'end_column_byte')
        self.assertEqual(rows[0]['span'], {key: prepared[key] for key in keys})
        self.assertFalse(rows[0]['truncated'])
        self.assertNotIn('workspace_id', json.dumps(rows))

    def test_missing_wrong_or_mismatched_full_span_stays_null_and_truncated(self):
        unit = Unit('diagnostic_span.py')
        prepared = unit.source.span(2, 8)
        variants = []
        missing = dict(prepared); missing.pop('end_byte'); variants.append(missing)
        wrong = dict(prepared); wrong['end_byte'] = 1; variants.append(wrong)
        boolean = dict(prepared); boolean['start_line'] = True; variants.append(boolean)
        other_path = dict(prepared); other_path['path'] = 'different.py'; variants.append(other_path)
        other_sha = dict(prepared); other_sha['file_sha256'] = 'd' * 64; variants.append(other_sha)
        for coordinates in variants:
            rows = []
            origin = Origin('span', unit.path, unit.source.sha256, tuple(coordinates.items()))
            with capture(rows.append):
                emit('evaluation', origin=origin, function_id='f', node_id='n')
            self.assertIsNone(rows[0]['span'])
            self.assertTrue(rows[0]['truncated'])

    def test_first_normal_stop_has_byte_reserve_as_well_as_event_reserve(self):
        rows = []
        with capture(rows.append, max_bytes=4096, max_line_bytes=1024):
            for at in range(100):
                emit('evaluation', origin=ORIGIN, function_id='f', node_id='before.' + str(at),
                     value=Value(), normal_before=True, normal_after=True)
            event('evaluation', value=Value(), normal_before=True, normal_after=False, reason='read_unbound')
        self.assertTrue(any(row['stage'] == 'evaluation' and row.get('first_normal_stop') for row in rows))
        self.assertLessEqual(sum(len(wire(row)) for row in rows), 4096)
        self.assertEqual(rows[-1]['stage'], 'summary')

    def test_nested_capture_restores_outer_without_cross_session_events(self):
        outer, inner = [], []
        with capture(outer.append):
            event(reason='outer_before')
            with capture(inner.append):
                event(reason='inner_only')
            event(reason='outer_after')
        self.assertEqual({r.get('reason') for r in outer if r['stage'] == 'evaluation'}, {'outer_before', 'outer_after'})
        self.assertEqual({r.get('reason') for r in inner if r['stage'] == 'evaluation'}, {'inner_only'})

    def test_analysis_exception_is_not_replaced_by_observer_or_finish(self):
        class AnalysisFailure(Exception):
            pass
        def broken(_row):
            raise SystemExit('do-not-log')
        with self.assertRaises(AnalysisFailure):
            with capture(broken):
                event(reason='author_gap')
                raise AnalysisFailure('original')
