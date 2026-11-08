"""原创JS真实私有求值链；跨文件参数、未知效果、词法捕获不等于API或值确定。"""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
import unittest

from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.engine import RuleEngine
from security_engine.rules.evidence import candidates
from security_engine.semantics.domain import Value, source_union
from security_engine.semantics.ir import ImportSpec, Origin, Program, SourcePermit
from security_engine.semantics.limits import Bounds, Budget
from security_engine.source import prepare_owned
from verification.security_engine_v2.e0007.support import Unit


MATERIALS = Path(__file__).with_name('materials') / 'javascript'


def prepared(path, text):
    unit = Unit(path, 'javascript')
    raw, binding = text.encode('utf-8'), dict(unit.source.prepared.binding)
    ref = {**unit.source.content.as_dict(), 'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}
    unit.source = prepare_owned({**binding, 'files': [
        {'path': path, 'language_hint': 'javascript', 'content_ref': ref}]}, path, raw)
    unit.origin = Origin('file', path, unit.source.sha256)
    return unit


def point(unit, text):
    raw = text.encode('utf-8')
    start = unit.source.data.index(raw)
    unit.origin = Origin('span', unit.path, unit.source.sha256,
        tuple(unit.source.span(start, start + len(raw)).items()))


def material(case, name):
    return (MATERIALS / ('value_' + case) / name).read_text('utf-8')


def load_package(unit, name):
    return unit.call(unit.name('require'), unit.literal(name))


def console(unit, value):
    return unit.call(unit.member(unit.name('console'), 'log'), value)


def analyze(units, selected):
    """精确实际ModelBindings→RuleEngine→候选；不lower/执行作者JS或目标源码。"""
    cat, budget = catalogue(), Budget()
    p = Program(tuple(unit.finish() for unit in units))
    bound = ModelBindings(p, cat, budget)
    transformed = bound.transform()
    permit = SourcePermit(tuple(sorted(units[0].source.prepared.binding.items())),
        frozenset((u.path, u.source.sha256, 'javascript') for u in units), 'e0016-original-js-value-flow/1')
    engine = RuleEngine(transformed, permit, budget, cat, bound)
    engine.run()
    entries = {u.path: {'path': u.path, 'bytes': len(u.source.raw), 'sha256': u.source.sha256} for u in units}
    rows, _, incomplete = candidates(engine, cat, selected, entries, {u.path: u.source.raw for u in units},
        SimpleNamespace(workspace='author-e0016-value', snapshot_id='author-e0016-value'))
    return rows, bound, engine, transformed, incomplete


def sql_shape(mode='concat', *, shadow_console=False, replace_console=False, replace_pg=False):
    folder = mode if mode in ('concat', 'template', 'parameterized', 'fixed', 'reassigned', 'shadow') else 'concat'
    texts = {name: material(folder, name) for name in ('store.js', 'route.js')}
    if shadow_console:
        texts['route.js'] = texts['route.js'].replace('requestPacket, replyPacket)', 'requestPacket, replyPacket, console)')
    if replace_console:
        texts['route.js'] = 'console.log = "replaced";\n' + texts['route.js']
    if replace_pg:
        texts['store.js'] = texts['store.js'].replace('function lookupCard', 'connectionPool.query = "replaced";\nfunction lookupCard')
    store, route = (prepared(name, texts[name]) for name in ('store.js', 'route.js'))
    point(store, 'require("pg").Pool')
    store.assign('PoolMaker', store.member(load_package(store, 'pg'), 'Pool'))
    point(store, 'new PoolMaker({})')
    store.assign('connectionPool', store.x('construct', store.name('PoolMaker'), store.obj(), labels=('',)))
    if replace_pg:
        point(store, 'connectionPool.query = "replaced"')
        store.write(store.member(store.name('connectionPool'), 'query'), store.literal('replaced'))
    point(store, 'console.log("lookup requested")')
    prefix_log = store.stmt('eval', (console(store, store.literal('lookup requested')),))
    if mode == 'template':
        point(store, '`SELECT title FROM ledger WHERE label = \'${namePart}\' AND pin = \'${keyPart}\'`')
        statement = store.x('format', store.literal("SELECT title FROM ledger WHERE label = '"),
            store.name('namePart'), store.literal("' AND pin = '"), store.name('keyPart'), store.literal("'"))
    elif mode in ('parameterized', 'fixed'):
        point(store, '"SELECT title FROM ledger WHERE label = $1 AND pin = $2"' if mode == 'parameterized'
              else '"SELECT title FROM ledger WHERE label = \'approved\'"')
        statement = store.literal('SELECT title FROM ledger WHERE label = $1 AND pin = $2' if mode == 'parameterized'
                                  else "SELECT title FROM ledger WHERE label = 'approved'")
    else:
        point(store, '"SELECT title FROM ledger WHERE label = \'" + namePart + "\' AND pin = \'" + keyPart + "\'"')
        statement = store.literal("SELECT title FROM ledger WHERE label = '")
        for component in (store.name('namePart'), store.literal("' AND pin = '"), store.name('keyPart'), store.literal("'")):
            statement = store.x('binary', statement, component, name='+')
    definition = store.stmt('declare', (statement,), (store.name('statementText'),), labels=('const',))
    call_text = 'connectionPool.query(statementText, [namePart, keyPart])' if mode == 'parameterized' else 'connectionPool.query(statementText)'
    point(store, call_text)
    arguments = (store.name('statementText'), store.x('array', store.name('namePart'), store.name('keyPart'))) if mode == 'parameterized' else (store.name('statementText'),)
    sink = store.call(store.member(store.name('connectionPool'), 'query'), *arguments)
    worker = store.define('lookupCard', ('namePart', 'keyPart'), (prefix_log, definition, store.stmt('return', (sink,))))
    point(store, 'module.exports.lookup = lookupCard')
    store.write(store.member(store.member(store.name('module'), 'exports'), 'lookup'), store.name('lookupCard'))

    point(route, 'require("express").Router()')
    route.assign('mount', route.call(route.member(load_package(route, 'express'), 'Router')))
    point(route, 'require("./store")')
    package = load_package(route, './store')
    route.assign('repository', package)
    route.imports.append(ImportSpec('repository', './store', None, True, 0, package.origin))
    if replace_console:
        point(route, 'console.log = "replaced"')
        route.write(route.member(route.name('console'), 'log'), route.literal('replaced'))
    point(route, 'requestPacket.body.memberName')
    name_source = route.member(route.member(route.name('requestPacket'), 'body'), 'memberName')
    name_decl = route.stmt('declare', (name_source,), (route.name('memberName'),), labels=('let',))
    point(route, 'requestPacket.body.memberKey')
    key_source = route.member(route.member(route.name('requestPacket'), 'body'), 'memberKey')
    key_decl = route.stmt('declare', (key_source,), (route.name('memberKey'),), labels=('let',))
    point(route, 'console.log(memberName)')
    log = console(route, route.name('memberName'))
    body = [name_decl, key_decl, route.stmt('eval', (log,))]
    if mode == 'reassigned':
        for name, text in (('memberName', 'approved-name'), ('memberKey', 'approved-key')):
            point(route, name + ' = "' + text + '"')
            body.append(route.stmt('assign', (route.literal(text),), (route.name(name),)))
    point(route, 'repository.lookup(memberName, memberKey)')
    cross = route.call(route.member(route.name('repository'), 'lookup'), route.name('memberName'), route.name('memberKey'))
    body.append(route.stmt('return', (route.x('await', cross),)))
    block = route.stmt('block', body=tuple(body))
    params = ('requestPacket', 'replyPacket', 'repository') if mode == 'shadow' else ('requestPacket', 'replyPacket', 'console') if shadow_console else ('requestPacket', 'replyPacket')
    handler = route.define('renderCard', params, (block,))
    handler = replace(handler, kind='async')
    route.functions[-1] = handler
    point(route, 'mount.post("/ledger/view", renderCard)')
    route.body.append(route.stmt('eval', (route.call(route.member(route.name('mount'), 'post'),
        route.literal('/ledger/view'), route.name('renderCard')),)))
    return [store, route], worker, handler, sink, cross, log, block


def fetch_shape(mode='input', *, shadow_abort=False, replace_abort=False):
    folder = 'fetch_fixed' if mode == 'fixed' else 'fetch_shadow' if mode == 'shadow' else 'fetch'
    text = material(folder, 'route.js')
    if shadow_abort:
        text = text.replace('requestPacket, replyPacket)', 'requestPacket, replyPacket, AbortSignal)')
    if replace_abort:
        text = 'AbortSignal.timeout = "replaced";\n' + text
    unit = prepared('fetch_route.js', text)
    point(unit, 'require("express").Router()')
    unit.assign('mount', unit.call(unit.member(load_package(unit, 'express'), 'Router')))
    if replace_abort:
        point(unit, 'AbortSignal.timeout = "replaced"')
        unit.write(unit.member(unit.name('AbortSignal'), 'timeout'), unit.literal('replaced'))
    point(unit, '"https://documents.invalid/fixed"' if mode == 'fixed' else 'requestPacket.body.destination')
    url = unit.literal('https://documents.invalid/fixed') if mode == 'fixed' else unit.member(
        unit.member(unit.name('requestPacket'), 'body'), 'destination')
    url_decl = unit.stmt('declare', (url,), (unit.name('destination'),), labels=('const',))
    point(unit, 'console.log(destination)')
    log = console(unit, unit.name('destination'))
    point(unit, 'requestPacket.body.clientLabel')
    header = unit.member(unit.member(unit.name('requestPacket'), 'body'), 'clientLabel')
    point(unit, 'AbortSignal.timeout(1200)')
    timeout = unit.call(unit.member(unit.name('AbortSignal'), 'timeout'), unit.x('literal', atom=('int', 1200)))
    options = unit.obj(headers=unit.obj(Label=header), signal=timeout)
    point(unit, 'fetch(destination, { headers: { Label: requestPacket.body.clientLabel }, signal: AbortSignal.timeout(1200) })')
    sink = unit.call(unit.name('fetch'), unit.name('destination'), options)
    body = unit.stmt('block', body=(url_decl, unit.stmt('eval', (log,)), unit.stmt('return', (unit.x('await', sink),))))
    params = ('requestPacket', 'replyPacket', 'fetch') if mode == 'shadow' else ('requestPacket', 'replyPacket', 'AbortSignal') if shadow_abort else ('requestPacket', 'replyPacket')
    handler = unit.define('retrieveDocument', params, (body,))
    unit.functions[-1] = handler = replace(handler, kind='async')
    point(unit, 'mount.post("/document/remote", retrieveDocument)')
    unit.body.append(unit.stmt('eval', (unit.call(unit.member(unit.name('mount'), 'post'),
        unit.literal('/document/remote'), unit.name('retrieveDocument')),)))
    return [unit], handler, sink, timeout, log, body


def capture_shape(mode='input'):
    folder = 'path_fixed' if mode == 'fixed' else 'path_tdz' if mode == 'tdz' else 'path'
    text = material(folder, 'route.js')
    unit = prepared('captured_route.js', text)
    unit.import_('pathApi', 'path', namespace=True)
    unit.import_('fileApi', 'fs', namespace=True)
    point(unit, 'require("express").Router()')
    unit.assign('mount', unit.call(unit.member(load_package(unit, 'express'), 'Router')))
    point(unit, 'pathApi.join(__dirname, "documents")')
    prefix = unit.call(unit.member(unit.name('pathApi'), 'join'), unit.name('__dirname'), unit.literal('documents'))
    unit.assign('DOCUMENT_ROOT', prefix)
    body = []
    if mode == 'tdz':
        point(unit, 'console.log(selectedName)')
        body.append(unit.stmt('eval', (console(unit, unit.name('selectedName')),)))
    point(unit, '"approved.txt"' if mode == 'fixed' else 'requestPacket.query.document')
    source = unit.literal('approved.txt') if mode == 'fixed' else unit.member(
        unit.member(unit.name('requestPacket'), 'query'), 'document')
    body.append(unit.stmt('declare', (source,), (unit.name('selectedName'),), labels=('const',)))
    point(unit, 'pathApi.join(DOCUMENT_ROOT, selectedName)')
    joined = unit.call(unit.member(unit.name('pathApi'), 'join'), unit.name('DOCUMENT_ROOT'), unit.name('selectedName'))
    body.append(unit.stmt('declare', (joined,), (unit.name('selectedPath'),), labels=('const',)))
    point(unit, 'fileApi.readFile(selectedPath)')
    sink = unit.call(unit.member(unit.name('fileApi'), 'readFile'), unit.name('selectedPath'))
    body.append(unit.stmt('return', (sink,)))
    handler = unit.define('readDocument', ('requestPacket', 'replyPacket'), (unit.stmt('block', body=tuple(body)),))
    point(unit, 'mount.get("/document/local", readDocument)')
    unit.body.append(unit.stmt('eval', (unit.call(unit.member(unit.name('mount'), 'get'),
        unit.literal('/document/local'), unit.name('readDocument')),)))
    return [unit], handler, sink, prefix


def actual_sinks(engine, site):
    return [request for _, request in engine.sinks.values() if request.site == site.id]


def expressions(program):
    for fn in program.functions:
        todo = list(fn.body)
        while todo:
            stmt = todo.pop()
            pending = [*stmt.expressions, *stmt.targets]
            while pending:
                expr = pending.pop()
                yield expr
                pending.extend(expr.args)
            todo.extend((*stmt.body, *stmt.alternate, *stmt.cleanup))
            todo.extend(item for handler in stmt.handlers for item in handler.body)


class JsValueFlowTests(unittest.TestCase):
    def assert_supported(self, rows, bound):
        self.assertTrue(rows)
        self.assertTrue(all(row['source_token'] in bound.sources for row in rows))
        self.assertTrue(all(row['evidence']['paths'] for row in rows))
        self.assertTrue(all(any(step['operation'] == 'rule_source' for path in row['evidence']['paths'] for step in path)
                            for row in rows))
        self.assertTrue(all(row['classification'] == 'candidate_only' and row['review_required'] for row in rows))

    def test_named_source_and_extra_unknown_dependency_remain_separate_at_original_bound(self):
        limit = Bounds().sources
        self.assertEqual(source_union(frozenset(('source:observed',)), frozenset(('*',)), limit),
                         frozenset(('source:observed', '*')))
        widened = Value.parameter('source:observed').join(Value.unknown('value_type_unknown'))
        self.assertEqual(widened.sources, frozenset(('source:observed', '*')))
        self.assertTrue(widened.unknowns)
        self.assertEqual(source_union(frozenset('source:' + str(i) for i in range(limit)), frozenset(('*',)), limit),
                         frozenset(('*',)))

    def test_unknown_alone_never_fabricates_named_source(self):
        self.assertEqual(Value.unknown('opaque_effect').sources, frozenset(('*',)))
        self.assertEqual(source_union(frozenset(), frozenset(('*',)), Bounds().sources), frozenset(('*',)))

    def test_actual_cross_file_two_arguments_and_log_then_concat_reach_original_pg_sink(self):
        case = sql_shape()
        rows, bound, engine, _, _ = analyze(case[0], ('native.sql',))
        self.assert_supported(rows, bound)
        self.assertEqual({row['sink_model']['id'] for row in rows}, {'e-dev.pg-query'})
        self.assertIn(case[1].id, engine.graph.edges[case[2].id])
        self.assertEqual(len({row['source_token'] for row in rows}), 2)
        self.assertTrue(any(request.site == case[3].id for _, request in engine.sinks.values()))
        self.assertEqual(bound.calls[case[5].id]['model']['id'], 'e-i3.node-console-log')

    def test_actual_cross_file_template_keeps_each_argument_evidence(self):
        case = sql_shape('template')
        rows, bound, engine, _, _ = analyze(case[0], ('native.sql',))
        self.assert_supported(rows, bound)
        self.assertEqual(len({row['source_token'] for row in rows}), 2)
        self.assertIn(case[1].id, engine.graph.edges[case[2].id])
        self.assertTrue(any(step.operation == 'format' for step in engine.evidence.values()))

    def test_parameterized_sql_keeps_values_out_of_query_text(self):
        case = sql_shape('parameterized')
        rows, bound, engine, _, _ = analyze(case[0], ('native.sql',))
        self.assertEqual(rows, [])
        self.assertEqual(bound.calls[case[3].id]['target'], 'pg.Pool.query')
        self.assertTrue(actual_sinks(engine, case[3]))

    def test_fixed_query_does_not_use_unrelated_handler_sources(self):
        case = sql_shape('fixed')
        rows, _, engine, _, _ = analyze(case[0], ('native.sql',))
        self.assertEqual(rows, [])
        self.assertTrue(actual_sinks(engine, case[3]))

    def test_reassigned_arguments_do_not_recover_stale_request_values(self):
        case = sql_shape('reassigned')
        rows, _, engine, _, _ = analyze(case[0], ('native.sql',))
        self.assertEqual(rows, [])
        self.assertTrue(actual_sinks(engine, case[3]))

    def test_shadowed_module_parameter_does_not_create_cross_file_call_edge(self):
        case = sql_shape('shadow')
        rows, _, engine, _, _ = analyze(case[0], ('native.sql',))
        self.assertEqual(rows, [])
        self.assertNotIn(case[1].id, engine.graph.edges[case[2].id])

    def test_owned_block_cells_are_not_mistaken_for_nonlocal_effects(self):
        case = sql_shape()
        _, _, engine, _, _ = analyze(case[0], ('native.sql',))
        scope = case[-1].id
        for name in ('memberName', 'memberKey'):
            cell = engine.resolver.cell(case[2].id, name, scope)
            self.assertEqual(engine.resolver.layouts[cell.rsplit('#', 1)[0]].owner, case[2].id)

    def test_shadowed_console_is_not_the_new_builtin_model(self):
        case = sql_shape(shadow_console=True)
        _, bound, _, _, _ = analyze(case[0], ('native.sql',))
        self.assertNotIn(case[5].id, bound.calls)

    def test_replaced_console_member_is_not_the_new_builtin_model(self):
        case = sql_shape(replace_console=True)
        _, bound, _, _, _ = analyze(case[0], ('native.sql',))
        self.assertNotIn(case[5].id, bound.calls)

    def test_replaced_pg_query_member_does_not_retain_original_sink_identity(self):
        case = sql_shape(replace_pg=True)
        rows, bound, _, _, _ = analyze(case[0], ('native.sql',))
        self.assertNotIn(case[3].id, bound.calls)
        self.assertEqual(rows, [])

    def test_async_fetch_keeps_actual_first_url_after_unknown_second_argument_effect(self):
        case = fetch_shape()
        rows, bound, engine, _, _ = analyze(case[0], ('native.ssrf',))
        self.assert_supported(rows, bound)
        self.assertEqual(bound.calls[case[3].id]['model']['id'], 'e-i3.node-abort-timeout')
        requests = actual_sinks(engine, case[2])
        self.assertTrue(requests)
        self.assertTrue(any(set(request.arguments[0].sources) & bound.sources.keys() for request in requests))
        self.assertTrue(any('opaque_model_effect' in request.state.unknowns for request in requests))
        self.assertEqual({row['source_model']['target'] for row in rows}, {'express.request.body.destination'})

    def test_fixed_fetch_destination_is_not_tainted_by_unknown_signal_or_request_headers(self):
        case = fetch_shape('fixed')
        rows, _, engine, _, _ = analyze(case[0], ('native.ssrf',))
        self.assertEqual(rows, [])
        self.assertTrue(actual_sinks(engine, case[2]))

    def test_shadowed_fetch_is_not_registered_builtin_sink(self):
        case = fetch_shape('shadow')
        rows, bound, engine, _, _ = analyze(case[0], ('native.ssrf',))
        self.assertNotIn(case[2].id, bound.calls)
        self.assertFalse(actual_sinks(engine, case[2]))
        self.assertEqual(rows, [])

    def test_shadowed_abort_class_does_not_gain_exact_timeout_model(self):
        case = fetch_shape(shadow_abort=True)
        _, bound, _, _, _ = analyze(case[0], ('native.ssrf',))
        self.assertNotIn(case[3].id, bound.calls)

    def test_replaced_abort_member_does_not_gain_exact_timeout_model(self):
        case = fetch_shape(replace_abort=True)
        _, bound, _, _, _ = analyze(case[0], ('native.ssrf',))
        self.assertNotIn(case[3].id, bound.calls)

    def test_path_module_const_initializer_is_actually_evaluated_in_closed_capture(self):
        case = capture_shape()
        rows, bound, engine, transformed, _ = analyze(case[0], ('native.path',))
        self.assert_supported(rows, bound)
        capture_nodes = [expr for expr in expressions(transformed) if expr.kind == 'rule_closed_capture']
        self.assertTrue(capture_nodes)
        self.assertTrue(any(step.operation == 'rule_closed_capture' for step in engine.evidence.values()))
        self.assertTrue(any(step.origin == case[3].origin and step.model_refs for step in engine.evidence.values()))
        self.assertTrue(actual_sinks(engine, case[2]))

    def test_fixed_path_retains_closed_capture_but_no_input_candidate(self):
        case = capture_shape('fixed')
        rows, _, engine, transformed, _ = analyze(case[0], ('native.path',))
        self.assertEqual(rows, [])
        self.assertTrue(any(expr.kind == 'rule_closed_capture' for expr in expressions(transformed)))
        self.assertTrue(actual_sinks(engine, case[2]))

    def test_preceding_tdz_read_prevents_sink_instead_of_reviving_normal_state(self):
        case = capture_shape('tdz')
        rows, _, engine, _, _ = analyze(case[0], ('native.path',))
        self.assertEqual(rows, [])
        self.assertFalse(actual_sinks(engine, case[2]))
