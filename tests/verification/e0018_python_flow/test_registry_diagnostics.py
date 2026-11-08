"""登记表 binding gate 的只读诊断契约；原创 AST/IR，不执行源码/原生/lower。"""
from dataclasses import fields, is_dataclass
from hashlib import sha256
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from security_engine import diagnostics
from security_engine.rules.engine import RuleEngine
from security_engine.rules.evidence import candidates
from security_engine.rules.python_dispatch import BINDING_GATE_REASONS
from security_engine.semantics.ir import SourcePermit
from verification.e0018_python_flow.test_registry_identity import MATERIALS, registry_case, with_method


FIXED_REASONS = {
    'python_aux_selection': frozenset(('auxiliary_selection_available', 'auxiliary_selection_unavailable')),
    'python_ir_selection': frozenset(('ir_selection_closed', 'ir_selection_unresolved')),
    'python_module_identity': frozenset(('module_identity_closed', 'module_identity_unresolved')),
    'python_constructor_closure': frozenset(('constructor_classes_closed', 'constructor_classes_unresolved')),
    'python_registry_guard': frozenset(('registry_protocol_unresolved', 'registry_guard_accepted',
        'registry_return_escape', 'registry_write', 'registry_alias_escape', 'registry_dynamic_mutation',
        'registry_method_escape', 'registry_argument_escape')),
    'python_registry_published': frozenset(('registry_published',)),
    'python_dispatch_convergence': frozenset(('dispatch_converged', 'dispatch_unresolved')),
    'python_receiver_role': frozenset(('receiver_partitioned', 'receiver_unresolved')),
}
OPERATIONS = frozenset(FIXED_REASONS)

# 保留原 capture 的事件、字节及行限制；不能为让新 gate 可见私自增加诊断配额。
MAX_EVENTS, MAX_BYTES, MAX_LINE_BYTES = 512, 524288, 8192
NOTE = '''from http.server import BaseHTTPRequestHandler, HTTPServer
class NoteReader(BaseHTTPRequestHandler):
    def do_GET(current):
        return open(current.path)
server = HTTPServer(("localhost", 0), NoteReader)
'''
CANARY = 'AUTHOR_DIAGNOSTIC_LITERAL_NOT_FOR_OUTPUT_2819'


def freeze(value):
    """仅编码已知私有纯值为摘要输入；断言只比较摘要，失败也不打印源码/堆。"""
    if value is None or type(value) in (str, int, bool, float):
        return value
    if type(value) is bytes:
        return ['bytes', len(value), sha256(value).hexdigest()]
    if is_dataclass(value):
        return [type(value).__name__, [[field.name, freeze(getattr(value, field.name))]
                                       for field in fields(value)]]
    if isinstance(value, dict):
        pairs = [[freeze(key), freeze(item)] for key, item in value.items()]
        return ['mapping', sorted(pairs, key=lambda pair: json.dumps(pair[0], sort_keys=True))]
    if type(value) in (tuple, list):
        return [type(value).__name__, [freeze(item) for item in value]]
    if type(value) in (set, frozenset):
        return [type(value).__name__, sorted((freeze(item) for item in value),
                                            key=lambda item: json.dumps(item, sort_keys=True))]
    raise AssertionError('unsupported_author_snapshot_type:' + type(value).__name__)


def digest(value):
    raw = json.dumps(freeze(value), ensure_ascii=False, sort_keys=True,
                     separators=(',', ':'), allow_nan=False).encode('utf-8')
    return sha256(raw).hexdigest()


def program_snapshot(program):
    # SourceUnit内部的公共记录不通过repr/任意协议读取；源只按已准入身份摘要比较。
    return digest(tuple((unit.source.path, unit.source.sha256, len(unit.source.raw),
                         unit.module_id, unit.functions, unit.imports, unit.exports,
                         unit.diagnostics, unit.processing_state, unit.syntax, unit.ir_version)
                        for unit in program.units))


def budget_snapshot(budget):
    # 所有语义资源账本均保留；wall-clock/last_poll/items_since_poll属于观察时机，不冒充工作量。
    names = ('nodes', 'edges', 'parse_bytes', 'inventory', 'publications', 'started_rounds',
             'completed_rounds', 'sealed', 'function_ids', 'operations', 'transfer_count',
             'diagnostic_count', 'losses', 'cancel_latched')
    return digest({name: getattr(budget, name) for name in names})


def driver_for(mode):
    if mode == 'accept':
        text = (MATERIALS / 'registry_driver.py.txt').read_text(encoding='utf-8')
    elif mode == 'reject':
        text = with_method('observe(current.entries)')
    else:
        raise ValueError('unregistered_registry_diagnostic_mode')
    return text.replace('    entries = []', '    marker = "' + CANARY + '"\n    entries = []', 1)


def run_case(mode, observer_mode):
    """比较同一原创输入的 off/on/观察器异常；不将诊断对象或日志交给求解器。"""
    rows = []
    def observer(row):
        rows.append(row)
        if observer_mode == 'raises':
            raise RuntimeError('AUTHOR_OBSERVER_ERROR_NOT_FOR_OUTPUT')
    def analyze():
        shape = registry_case(driver=driver_for(mode), extra=(('author/reading_note.py', NOTE),))
        b, units = shape.bindings, shape.units
        before, transformed = program_snapshot(b.program), b.transform()
        permit = SourcePermit(tuple(sorted(units[0].source.prepared.binding.items())),
            frozenset((unit.path, unit.source.sha256, 'python') for unit in units),
            'e0018-registry-diagnostic-author/1')
        engine = RuleEngine(transformed, permit, b.budget, b.catalogue, b)
        result = engine.run()
        entries = {unit.path: {'path': unit.path, 'bytes': len(unit.source.raw), 'sha256': unit.source.sha256}
                   for unit in units}
        output, suppressed, incomplete = candidates(engine, b.catalogue, {'native.path'}, entries,
            {unit.path: unit.source.raw for unit in units},
            SimpleNamespace(workspace='author-e0018-diag', snapshot_id='author-e0018-diag'))
        helper = b.python_http.dispatch
        semantic = {'program': before, 'transformed': program_snapshot(transformed),
            'roles': digest(b.parameter_roles), 'registries': digest(helper.registries),
            'families': digest(helper.families), 'registry_fields': digest(helper.registry_fields),
            'parameter_classes': digest(helper.parameter_classes),
            'parameter_requests': digest(helper.parameter_requests),
            'analysis': digest(result), 'candidates': digest((output, suppressed, incomplete)),
            'budget': budget_snapshot(b.budget)}
        return semantic, shape, bool(output)
    if observer_mode == 'off':
        if diagnostics._ACTIVE.get() is not None:
            raise AssertionError('author_check_requires_default_closed_diagnostics')
        semantic, shape, has_candidate = analyze()
        session = None
    else:
        with diagnostics.capture(observer) as session:
            semantic, shape, has_candidate = analyze()
    return semantic, rows, session, shape, has_candidate


def gate_rows(rows):
    return [row for row in rows if row.get('operation') in OPERATIONS and row.get('stage') == 'binding']


def wire(row):
    return (diagnostics.PREFIX + ' ' + json.dumps(row, ensure_ascii=False,
        separators=(',', ':'), allow_nan=False) + '\n').encode('utf-8')


class RegistryDiagnosticAuthorChecks(unittest.TestCase):
    def test_default_closed_enabled_and_observer_failure_leave_program_semantics_candidates_and_budget_equal(self):
        for mode in ('accept', 'reject'):
            with self.subTest(mode=mode):
                off, off_rows, _session, off_shape, candidate_off = run_case(mode, 'off')
                on, on_rows, _session, _shape, candidate_on = run_case(mode, 'on')
                broken, broken_rows, _session, _shape, candidate_broken = run_case(mode, 'raises')
                self.assertEqual(off_rows, [])
                self.assertFalse(hasattr(off_shape.bindings.python_http.dispatch, '_binding_gate_count'))
                self.assertFalse(hasattr(off_shape.bindings.python_http.dispatch, '_binding_gate_seen'))
                self.assertEqual(off, on)
                self.assertEqual(off, broken)
                self.assertTrue(candidate_off and candidate_on and candidate_broken,
                                '明确HTTPServer第二槽登记的原创handler输入仅确保candidate比较不是全空。')
                self.assertTrue(gate_rows(on_rows))
                self.assertTrue(gate_rows(broken_rows))

    def test_static_gate_events_use_existing_schema_fields_and_never_claim_dynamic_observation(self):
        self.assertEqual(BINDING_GATE_REASONS, FIXED_REASONS)
        _semantic, rows, _session, _shape, _candidate = run_case('accept', 'on')
        gates = gate_rows(rows)
        self.assertTrue(gates)
        for row in gates:
            self.assertEqual(row['schema'], 'e-eval-diag/1')
            self.assertEqual(row['stage'], 'binding')
            self.assertIn(row['operation'], OPERATIONS)
            self.assertIn(row['reason'], FIXED_REASONS[row['operation']])
            self.assertFalse(row['observed'])
            self.assertTrue(set(row) <= diagnostics.FIELDS)
            self.assertIsNone(row['args'])
            self.assertIsNone(row['argument_count'])
            self.assertIsNone(row['sources'])
            self.assertIsNone(row['target'])
            self.assertIsNone(row['model_id'])
            self.assertIsNotNone(row['path'])
            self.assertIsNotNone(row['file_sha256'])
            self.assertTrue(row['reason'].isascii())
            self.assertTrue(all(char.isalnum() or char == '_' for char in row['reason']))
            self.assertEqual(row['registered'], row['operation'] == 'python_registry_published'
                             and row['reason'] == 'registry_published')

    def test_accept_publish_is_real_registry_publication_not_parameter_or_class_count(self):
        _semantic, rows, _session, shape, _candidate = run_case('accept', 'on')
        published = [row for row in gate_rows(rows) if row.get('registered') is True]
        self.assertEqual(len(published), len(shape.bindings.python_http.dispatch.registries))
        self.assertEqual(len(published), 1)
        self.assertTrue(all(row['operation'] == 'python_registry_published'
                            and row['reason'] == 'registry_published' for row in published))

    def test_rejected_real_receiver_escape_has_first_fixed_reason_and_actual_rejection_origin(self):
        _semantic, rows, _session, shape, _candidate = run_case('reject', 'on')
        rejected = [row for row in gate_rows(rows) if row['operation'] == 'python_registry_guard'
                    and row['reason'] not in ('registry_guard_accepted', 'registry_accepted')]
        self.assertTrue(rejected, '原capture若不能保留首拒原因/Origin，应报告最小接口缺口，不能扩配额。')
        self.assertEqual(rejected[0]['reason'], 'registry_argument_escape')
        self.assertFalse(shape.bindings.python_http.dispatch.registries)
        self.assertFalse(any(row.get('registered') is True for row in gate_rows(rows)))
        fixture = shape.fixtures[1]
        expected_line = next(index for index, line in enumerate(fixture.text.splitlines(), 1)
                             if 'observe(current.entries)' in line)
        self.assertEqual(rejected[0]['path'], fixture.unit.path)
        self.assertEqual(rejected[0]['file_sha256'], fixture.unit.source.sha256)
        self.assertEqual(rejected[0]['span']['start_line'], expected_line)
        self.assertEqual(rejected[0]['span']['end_line'], expected_line)

    def test_gate_attempts_are_at_most_24_per_dispatch_without_expanding_capture(self):
        driver = (MATERIALS / 'registry_driver.py.txt').read_text(encoding='utf-8')
        header, body = driver.split('class ReadingList:', 1)
        many = header + '\n'.join('class ReadingList' + str(index) + ':' + body for index in range(12))
        attempts, rows = [], []
        original = diagnostics.Session.emit
        def observe_attempt(session, stage, **fields):
            if stage == 'binding' and fields.get('operation') in OPERATIONS:
                attempts.append(fields['operation'])
            return original(session, stage, **fields)
        with patch.object(diagnostics.Session, 'emit', observe_attempt):
            with diagnostics.capture(rows.append, max_events=10000, max_bytes=10000000,
                                     max_line_bytes=65536) as session:
                shape = registry_case(driver=many)
        self.assertTrue(attempts)
        self.assertLessEqual(len(attempts), 24)
        self.assertEqual(len(shape.bindings.python_http.dispatch.registries), 12)
        self.assertEqual((session.max_events, session.max_bytes, session.max_line_bytes),
                         (MAX_EVENTS, MAX_BYTES, MAX_LINE_BYTES))
        self.assertLessEqual(len(rows[:-1]), 511)
        self.assertEqual(rows[-1]['stage'], 'summary')
        self.assertLessEqual(sum(len(wire(row)) for row in rows), MAX_BYTES)
        self.assertTrue(all(len(wire(row)) <= MAX_LINE_BYTES for row in rows))

    def test_no_xml_body_source_constant_heap_or_observer_error_text_leaks(self):
        _semantic, rows, _session, shape, _candidate = run_case('accept', 'raises')
        raw = b''.join(wire(row) for row in rows)
        self.assertNotIn(CANARY.encode(), raw)
        self.assertNotIn(shape.config.content, raw)
        self.assertNotIn(b'AUTHOR_OBSERVER_ERROR_NOT_FOR_OUTPUT', raw)
        self.assertTrue(all(set(row) <= diagnostics.FIELDS for row in rows))
        self.assertTrue(all('heap' not in row and 'constants' not in row and 'source_text' not in row for row in rows))


if __name__ == '__main__':
    unittest.main()
