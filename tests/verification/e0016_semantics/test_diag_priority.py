"""原诊断上界内保留按函数/上下文首断点；过滤不触碰未选择值。"""
from dataclasses import replace
import json
import unittest

from security_engine.diagnostics import FIELDS, PREFIX, capture, emit
from security_engine.semantics.domain import Atom, Value
from security_engine.semantics.ir import Origin


ORIGIN = Origin('span', 'author_observation.js', 'a' * 64, (
    ('start_byte', 0), ('end_byte', 4), ('start_line', 1), ('end_line', 1),
    ('start_column_byte', 0), ('end_column_byte', 4)))


def wire(row):
    return (PREFIX + ' ' + json.dumps(row, ensure_ascii=False, separators=(',', ':'),
                                    allow_nan=False) + '\n').encode('utf-8')


class DiagnosticPriorityTests(unittest.TestCase):
    def test_function_filter_is_checked_before_origin_or_value_protocol(self):
        class NeverInspect:
            def __getattribute__(self, name):
                raise AssertionError('unselected_diagnostic_object_touched')
        rows = []
        with capture(rows.append, function_ids=('selected.function',)) as session:
            emit('evaluation', origin=NeverInspect(), function_id='unselected.function',
                 node_id='not.selected', value=NeverInspect())
        self.assertEqual(session.dropped, 0)
        self.assertEqual([row['stage'] for row in rows], ['summary'])

    def test_node_filter_is_checked_before_origin_projection(self):
        class NeverInspect:
            def __getattribute__(self, name):
                raise AssertionError('unselected_origin_touched')
        rows = []
        with capture(rows.append, node_ids=('selected.node',)) as session:
            emit('evaluation', origin=NeverInspect(), function_id='selected.function',
                 node_id='not.selected', value=NeverInspect())
        self.assertEqual(session.dropped, 0)
        self.assertEqual([row['stage'] for row in rows], ['summary'])

    def test_source_filter_remains_exact_intersection_not_filename_or_substring(self):
        rows = []
        with capture(rows.append, source_sha256s=('a' * 64,), function_ids=('fn.selected',), node_ids=('n.selected',)):
            for origin, function, node in ((ORIGIN, 'fn.selected', 'n.selected'),
                    (replace(ORIGIN, file_sha256='b' * 64), 'fn.selected', 'n.selected'),
                    (ORIGIN, 'fn.selected.extra', 'n.selected'),
                    (ORIGIN, 'fn.selected', 'n.selected.extra')):
                emit('evaluation', origin=origin, function_id=function, node_id=node, value=Value())
        self.assertEqual([row['stage'] for row in rows], ['evaluation', 'summary'])

    def test_evaluation_flood_cannot_hide_first_stop_of_later_selected_function(self):
        rows = []
        with capture(rows.append, function_ids=('fn.a', 'fn.b')):
            for at in range(400):
                emit('evaluation', origin=ORIGIN, function_id='fn.a', context=('open',),
                     node_id='before.' + str(at), normal_before=True, normal_after=True)
            for function in ('fn.a', 'fn.b'):
                emit('evaluation', origin=ORIGIN, function_id=function, context=('open',),
                     node_id='stop.' + function, normal_before=True, normal_after=False, reason='read_tdz')
        stops = [row for row in rows if row['stage'] == 'evaluation' and row.get('first_normal_stop')]
        self.assertEqual({row['function_id'] for row in stops}, {'fn.a', 'fn.b'})
        self.assertLessEqual(len(rows), 512)
        self.assertEqual(rows[-1]['stage'], 'summary')
        self.assertTrue(rows[-1]['truncated'])

    def test_first_stop_is_per_actual_context_and_not_every_repeated_node(self):
        rows = []
        with capture(rows.append):
            for context in (('call.a',), ('call.b',)):
                for at in range(3):
                    emit('evaluation', origin=ORIGIN, function_id='fn.same', context=context,
                         node_id='stop.' + str(at), normal_before=True, normal_after=False)
        stops = [row for row in rows if row['stage'] == 'evaluation' and row.get('first_normal_stop')]
        self.assertEqual([row['context'] for row in stops], [['call.a'], ['call.b']])

    def test_eight_context_reserve_is_bounded_without_expanding_original_limits(self):
        rows = []
        with capture(rows.append):
            for at in range(30):
                emit('evaluation', origin=ORIGIN, function_id='fn.' + str(at), context=('open',),
                     node_id='stopped', normal_before=True, normal_after=False)
        self.assertEqual(sum(bool(row.get('first_normal_stop')) for row in rows if row['stage'] == 'evaluation'), 8)
        self.assertLessEqual(sum(len(wire(row)) for row in rows), 524288)
        self.assertTrue(all(len(wire(row)) <= 8192 for row in rows))
        self.assertTrue(all(set(row) <= FIELDS for row in rows))

    def test_tiny_budget_still_keeps_tail_and_never_logs_constants_or_grows_on_observer_failure(self):
        rows = []
        value = Value(constants=frozenset((Atom('str', 'private-canary-not-for-output'),)),
                      sources=frozenset(('source:actual',)))
        def observer(row):
            rows.append(row)
            raise OSError('unknown output status')
        with capture(observer, max_events=7, max_bytes=4096, max_line_bytes=1024) as session:
            for at in range(50):
                emit('evaluation', origin=ORIGIN, function_id='fn.' + str(at), context=(),
                     node_id='stop', normal_before=True, normal_after=False, value=value)
        raw = b''.join(wire(row) for row in rows)
        self.assertNotIn(b'private-canary', raw)
        self.assertLessEqual(len(rows), 7)
        self.assertLessEqual(len(raw), 4096)
        self.assertTrue(all(len(wire(row)) <= 1024 for row in rows))
        self.assertEqual(rows[-1]['stage'], 'summary')
        self.assertEqual(session.event_count, len(rows))
        self.assertEqual([row['seq'] for row in rows], list(range(1, len(rows) + 1)))
