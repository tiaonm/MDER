"""Express Router的原创私有IR全链检查；不调用解析器、Web服务或命令/数据库。"""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
import unittest

from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.engine import RuleEngine
from security_engine.rules.evidence import candidates
from security_engine.semantics.ir import Origin, Program, SourcePermit
from security_engine.semantics.limits import Budget
from security_engine.source import prepare_owned
from verification.security_engine_v2.e0007.support import Unit


def owned_unit(path, raw):
    """位置绑定实际原创字节；仅构造IR，不由源码执行或预计算候选。"""
    unit = Unit(path, 'javascript')
    binding = dict(unit.source.prepared.binding)
    data = raw.encode('utf-8')
    ref = {**unit.source.content.as_dict(), 'bytes': len(data), 'sha256': sha256(data).hexdigest()}
    unit.source = prepare_owned({**binding, 'files': [
        {'path': path, 'language_hint': 'javascript', 'content_ref': ref}]}, path, data)
    unit.origin = Origin('file', path, unit.source.sha256)
    return unit


def at(unit, text):
    data = text.encode('utf-8')
    begin = unit.source.data.index(data)
    unit.origin = Origin('span', unit.path, unit.source.sha256,
                         tuple(unit.source.span(begin, begin + len(data)).items()))


def router_case(*, rule='native.command', method='get', constant=False,
                register=True, fake=False, shadow=False, rebound=False,
                member_write=False, dynamic_write=False, prototype_write=False,
                parameter_write=False, anonymous=False, alias=False, callback=False,
                sql_parameters=False):
    """受限Router构造与实际登记；未登记、假对象或改写不能凭req拼写取得来源。"""
    source_text = 'incoming.query.document'
    route_name = 'same_routes' if alias else 'routes'
    router_value = '{}' if fake else 'express.Router()'
    mutation_text = ('express = {};\n' if shadow else '')
    mutation_text += ('routes = {};\n' if rebound else '')
    mutation_text += ('const same_routes = routes;\n' if alias else '')
    mutation_text += ('routes.' + method + ' = "replacement";\n' if member_write else '')
    mutation_text += ('routes[selected] = "replacement";\n' if dynamic_write else '')
    mutation_text += ('express.Router.prototype.' + method + ' = "replacement";\n' if prototype_write else '')
    callback_text = 'function finished(error, output, errors) { return output; }\n' if callback else ''
    command_text = 'child.exec("printf " + value' + (', finished)' if callback else ')')
    sql_text = ('db.query("SELECT ? AS heading", {replacements: [value]})' if sql_parameters else
                'db.query("SELECT 1 AS " + value, {logging: false})')
    text = (('let' if shadow else 'const') + ' express = require("express");\n'
            'const child = require("node:child_process");\n'
            'const DB = require("sequelize");\n'
            'const db = new DB("development");\n'
            + ('let' if rebound else 'const') + ' routes = ' + router_value + ';\n'
            + mutation_text
            + callback_text
            + 'function handler(incoming, outgoing) {\n'
            + ('  incoming = {};\n' if parameter_write else '')
            + '  const value = ' + ('"readme"' if constant else source_text) + ';\n'
            '  return ' + (command_text if rule == 'native.command'
                           else sql_text) + ';\n'
            '}\n'
            + (route_name + '.' + method + '("/readme", handler);\n' if register else ''))
    unit = owned_unit('router_' + rule.split('.')[-1] + '.js', text)
    imported = unit.assign('express', unit.call(unit.name('require'), unit.literal('express')))
    if shadow:
        unit.body[-1] = replace(imported, labels=('let',))
        unit.write(unit.name('express'), unit.obj())
    unit.assign('child', unit.call(unit.name('require'), unit.literal('node:child_process')))
    unit.assign('DB', unit.call(unit.name('require'), unit.literal('sequelize')))
    unit.assign('db', unit.x('construct', unit.name('DB'), unit.literal('development')))
    at(unit, router_value)
    router = unit.assign('routes', unit.obj() if fake else unit.call(unit.member(unit.name('express'), 'Router')))
    if rebound:
        unit.body[-1] = replace(router, labels=('let',))
        unit.write(unit.name('routes'), unit.obj())
    if alias:
        unit.assign('same_routes', unit.name('routes'))
    if member_write:
        unit.write(unit.member(unit.name('routes'), method), unit.literal('replacement'))
    if dynamic_write:
        unit.write(unit.x('field', unit.name('routes'), unit.name('selected')), unit.literal('replacement'))
    if prototype_write:
        unit.write(unit.member(unit.member(unit.member(unit.name('express'), 'Router'), 'prototype'), method),
                   unit.literal('replacement'))
    if callback:
        unit.define('finished', ('error', 'output', 'errors'),
                    (unit.stmt('return', (unit.name('output'),)),))
    at(unit, '"readme"' if constant else source_text)
    value = unit.literal('readme') if constant else unit.member(unit.member(unit.name('incoming'), 'query'), 'document')
    body = [unit.stmt('declare', (value,), (unit.name('value'),), labels=('const',))]
    if parameter_write:
        body.insert(0, unit.stmt('eval', (unit.x('assign_expr', unit.name('incoming'), unit.obj()),)))
    call_text = command_text if rule == 'native.command' else sql_text
    at(unit, call_text)
    expression = unit.x('binary', unit.literal('printf ' if rule == 'native.command' else 'SELECT 1 AS '),
                        unit.name('value'), name='+')
    if rule == 'native.sql':
        if sql_parameters:
            expression = unit.literal('SELECT ? AS heading')
            options = unit.obj(replacements=unit.x('array', unit.name('value')))
        else:
            options = unit.obj(logging=unit.x('literal', atom=('bool', False)))
        actual = (expression, options)
    else:
        actual = (expression, unit.name('finished')) if callback else (expression,)
    sink = unit.call(unit.member(unit.name('child' if rule == 'native.command' else 'db'),
                                'exec' if rule == 'native.command' else 'query'), *actual)
    body.append(unit.stmt('return', (sink,)))
    handler = unit.define('handler', ('incoming', 'outgoing'), tuple(body))
    handler_ref = unit.name('handler')
    if anonymous:
        unit.body.pop()
        unit.functions[-1] = replace(handler, name='<anonymous>')
        handler_ref = unit.x('function', name=handler.id)
    if register:
        at(unit, route_name + '.' + method + '("/readme", handler)')
        unit.body.append(unit.stmt('eval', (unit.call(unit.member(unit.name(route_name), method),
                                                    unit.literal('/readme'), handler_ref),)))
    return unit, handler, sink


def projected(case, selected):
    """绑定、真实抽象求值和候选投影均使用生产入口；没有自写扫描器/候选补值。"""
    unit, handler, sink = case
    program = Program((unit.finish(),))
    cat, budget = catalogue(), Budget()
    bound = ModelBindings(program, cat, budget)
    transformed = bound.transform()
    permit = SourcePermit(tuple(sorted(unit.source.prepared.binding.items())),
                          frozenset(((unit.path, unit.source.sha256, 'javascript'),)),
                          'e0014-router-author-ir/1')
    engine = RuleEngine(transformed, permit, budget, cat, bound)
    private = engine.run()
    entries = {unit.path: {'path': unit.path, 'bytes': len(unit.source.raw), 'sha256': unit.source.sha256}}
    rows, suppressed, gaps = candidates(engine, cat, (selected,), entries, {unit.path: unit.source.raw},
        SimpleNamespace(workspace='e0014-router-author', snapshot_id='e0014-router-author'))
    return rows, bound, engine, private


def chain_case():
    """按原创字节手工描述私有IR：path、普通middleware、最后handler各占实际槽位。"""
    root = Path(__file__).with_name('materials') / 'javascript'
    units = [owned_unit(name, (root / name).read_text('utf-8')) for name in (
        'router_chain_handlers.js', 'router_chain_middleware.js', 'router_chain_register.js')]
    handlers, middleware, register = units
    handlers.assign('child', handlers.call(handlers.name('require'), handlers.literal('node:child_process')))
    completed = handlers.define('completed', ('error', 'output', 'errors'),
        (handlers.stmt('return', (handlers.name('output'),)),))
    at(handlers, 'incoming.query.document')
    source = handlers.member(handlers.member(handlers.name('incoming'), 'query'), 'document')
    declaration = handlers.stmt('declare', (source,), (handlers.name('text'),), labels=('const',))
    at(handlers, "child.exec('printf ' + text, completed)")
    command = handlers.call(handlers.member(handlers.name('child'), 'exec'),
        handlers.x('binary', handlers.literal('printf '), handlers.name('text'), name='+'), handlers.name('completed'))
    final = handlers.define('final_body', ('incoming', 'outgoing'),
        (declaration, handlers.stmt('return', (command,))))
    handlers.body.pop()
    handlers.functions[-1] = replace(final, name='<anonymous>')
    handlers.write(handlers.member(handlers.name('exports'), 'finish'), handlers.x('function', name=final.id))

    middleware.assign('child', middleware.call(middleware.name('require'), middleware.literal('node:child_process')))
    at(middleware, 'next()')
    observe = middleware.define('observe_body', ('context', 'response', 'next'),
        (middleware.stmt('return', (middleware.call(middleware.name('next')),)),))
    middleware.body.pop()
    middleware.functions[-1] = replace(observe, name='<anonymous>')
    middleware.write(middleware.member(middleware.name('exports'), 'observe'), middleware.x('function', name=observe.id))
    at(middleware, 'error.query.error_document')
    error_source = middleware.member(middleware.member(middleware.name('error'), 'query'), 'error_document')
    at(middleware, "child.exec('printf ' + error.query.error_document)")
    error_call = middleware.call(middleware.member(middleware.name('child'), 'exec'),
        middleware.x('binary', middleware.literal('printf '), error_source, name='+'))
    error_handler = middleware.define('error_body', ('error', 'incoming', 'outgoing', 'next'),
        (middleware.stmt('return', (error_call,)),))
    middleware.body.pop()
    middleware.functions[-1] = replace(error_handler, name='<anonymous>')
    middleware.write(middleware.member(middleware.name('exports'), 'onError'),
                     middleware.x('function', name=error_handler.id))

    register.assign('express', register.call(register.name('require'), register.literal('express')))
    register.assign('handlers', register.call(register.name('require'), register.literal('./router_chain_handlers')))
    register.assign('middleware', register.call(register.name('require'), register.literal('./router_chain_middleware')))
    at(register, 'express.Router()')
    router = register.stmt('declare', (register.call(register.member(register.name('express'), 'Router')),),
                           (register.name('routes'),), labels=('const',))
    at(register, "routes.get('/readme', middleware.observe, handlers.finish)")
    route = register.call(register.member(register.name('routes'), 'get'), register.literal('/readme'),
        register.member(register.name('middleware'), 'observe'), register.member(register.name('handlers'), 'finish'))
    at(register, "routes.post('/fault', middleware.onError)")
    errors = register.call(register.member(register.name('routes'), 'post'), register.literal('/fault'),
                           register.member(register.name('middleware'), 'onError'))
    wrapper = register.define('register_body', ('application',), (
        router, register.stmt('eval', (route,)), register.stmt('eval', (errors,)),
        register.stmt('return', (register.name('routes'),))))
    register.body.pop()
    register.functions[-1] = replace(wrapper, name='<anonymous>')
    register.write(register.member(register.name('module'), 'exports'), register.x('function', name=wrapper.id))
    return units, final, observe, error_handler, wrapper, command


def projected_chain():
    units, final, observe, error_handler, wrapper, command = chain_case()
    program = Program(tuple(unit.finish() for unit in units))
    cat, budget = catalogue(), Budget()
    bound = ModelBindings(program, cat, budget)
    permit = SourcePermit(tuple(sorted(units[0].source.prepared.binding.items())),
        frozenset((unit.path, unit.source.sha256, 'javascript') for unit in units), 'e0014-router-chain-author-ir/1')
    engine = RuleEngine(bound.transform(), permit, budget, cat, bound)
    engine.run()
    entries = {unit.path: {'path': unit.path, 'bytes': len(unit.source.raw), 'sha256': unit.source.sha256}
               for unit in units}
    rows, _, _ = candidates(engine, cat, ('native.command',), entries,
        {unit.path: unit.source.raw for unit in units},
        SimpleNamespace(workspace='e0014-router-chain-author', snapshot_id='e0014-router-chain-author'))
    return rows, bound, engine, (final, observe, error_handler, wrapper, command)


class RouterRelationPipelineTests(unittest.TestCase):
    def test_registered_router_get_produces_command_candidate_with_actual_spans(self):
        case = router_case()
        rows, bound, engine, _ = projected(case, 'native.command')
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['sink_model']['target'], 'child_process.exec')
        self.assertEqual(rows[0]['source_model']['target'], 'express.request.query.document')
        self.assertTrue(rows[0]['evidence']['paths'])
        self.assertEqual(rows[0]['classification'], 'candidate_only')
        self.assertFalse(rows[0]['evidence']['runtime_trace'])
        self.assertIn(bound.resolver.cell(case[1].id, 'incoming'), bound.parameter_roles)
        self.assertTrue(any(request.site == case[2].id for _, request in engine.sinks.values()))

    def test_registered_router_post_produces_raw_sql_candidate(self):
        rows, _, _, _ = projected(router_case(rule='native.sql', method='post'), 'native.sql')
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['sink_model']['target'], 'sequelize.instance.query')
        self.assertTrue(rows[0]['evidence']['paths'])
        self.assertFalse(rows[0]['evidence']['security_confirmation'])

    def test_exec_command_text_keeps_first_slot_when_callback_is_second(self):
        case = router_case(callback=True)
        rows, _, engine, _ = projected(case, 'native.command')
        self.assertEqual(len(rows), 1)
        requests = [request for _, request in engine.sinks.values() if request.site == case[2].id]
        self.assertTrue(requests)
        for request in requests:
            self.assertEqual(request.labels, ('', ''))
            self.assertEqual(len(request.arguments), 2)
            self.assertTrue(request.arguments[1].functions)
            self.assertFalse(request.arguments[1].sources)
        self.assertEqual(rows[0]['sink_model']['target'], 'child_process.exec')

    def test_router_alias_keeps_actual_constructor_identity(self):
        self.assertEqual(len(projected(router_case(alias=True), 'native.command')[0]), 1)

    def test_inline_function_expression_uses_registered_role_not_parameter_spelling(self):
        rows, bound, _, _ = projected(router_case(anonymous=True), 'native.command')
        self.assertEqual(len(rows), 1)
        self.assertTrue(bound.sources)

    def test_constant_command_is_normal_negative_but_model_stays_bound(self):
        case = router_case(constant=True)
        rows, bound, _, _ = projected(case, 'native.command')
        self.assertEqual(rows, [])
        self.assertEqual(bound.calls[case[2].id]['target'], 'child_process.exec')

    def test_constant_sql_is_normal_negative(self):
        self.assertEqual(projected(router_case(rule='native.sql', constant=True), 'native.sql')[0], [])

    def test_sql_options_replacements_are_not_query_text_sources(self):
        case = router_case(rule='native.sql', method='post', sql_parameters=True)
        rows, bound, engine, _ = projected(case, 'native.sql')
        self.assertEqual(rows, [])
        self.assertTrue(bound.sources)
        self.assertEqual(bound.calls[case[2].id]['target'], 'sequelize.instance.query')
        self.assertTrue(any(request.site == case[2].id and len(request.arguments) == 2
                            for _, request in engine.sinks.values()))

    def test_unregistered_handler_is_not_http_input(self):
        rows, bound, _, _ = projected(router_case(register=False), 'native.command')
        self.assertEqual(rows, [])
        self.assertFalse(bound.sources)

    def test_ordinary_same_named_router_object_does_not_grant_roles(self):
        rows, bound, _, _ = projected(router_case(fake=True), 'native.command')
        self.assertEqual(rows, [])
        self.assertFalse(bound.sources)

    def test_shadowed_express_import_does_not_grant_roles(self):
        rows, bound, _, _ = projected(router_case(shadow=True), 'native.command')
        self.assertEqual(rows, [])
        self.assertFalse(bound.sources)

    def test_reassigned_router_does_not_restore_constructor_role(self):
        rows, bound, _, _ = projected(router_case(rebound=True), 'native.command')
        self.assertEqual(rows, [])
        self.assertFalse(bound.sources)

    def test_replaced_route_member_does_not_grant_roles(self):
        rows, bound, _, _ = projected(router_case(member_write=True), 'native.command')
        self.assertEqual(rows, [])
        self.assertFalse(bound.sources)

    def test_computed_route_write_does_not_grant_roles(self):
        rows, bound, _, _ = projected(router_case(dynamic_write=True), 'native.command')
        self.assertEqual(rows, [])
        self.assertFalse(bound.sources)

    def test_modified_router_constructor_prototype_does_not_grant_roles(self):
        rows, bound, _, _ = projected(router_case(prototype_write=True), 'native.command')
        self.assertEqual(rows, [])
        self.assertFalse(bound.sources)

    def test_reassigned_handler_parameter_is_not_repaired_by_route_registration(self):
        rows, bound, _, _ = projected(router_case(parameter_write=True), 'native.command')
        self.assertEqual(rows, [])
        self.assertFalse(bound.sources)

    def test_unapproved_route_method_is_not_broadened_implicitly(self):
        rows, bound, _, _ = projected(router_case(method='all'), 'native.command')
        self.assertEqual(rows, [])
        self.assertFalse(bound.sources)

    def test_imported_final_handler_after_middleware_is_an_actual_candidate(self):
        rows, bound, engine, case = projected_chain()
        final, observe, error_handler, wrapper, command = case
        actual = [row for row in rows if row['source']['path'] == final.path]
        self.assertEqual(len(actual), 1)
        self.assertEqual(actual[0]['sink_model']['target'], 'child_process.exec')
        self.assertTrue(actual[0]['evidence']['paths'])
        self.assertEqual(actual[0]['start']['line'], 6)
        self.assertEqual(bound.parameter_roles[bound.resolver.cell(final.id, 'incoming')][0], 'express.request')
        self.assertEqual(bound.parameter_roles[bound.resolver.cell(final.id, 'outgoing')][0], 'express.response')
        self.assertTrue(any(request.site == command.id and len(request.arguments) == 2
                            for _, request in engine.sinks.values()))

    def test_middle_middleware_receives_two_roles_but_next_and_export_wrapper_do_not(self):
        _, bound, _, case = projected_chain()
        final, observe, error_handler, wrapper, command = case
        self.assertEqual(bound.parameter_roles[bound.resolver.cell(observe.id, 'context')][0], 'express.request')
        self.assertEqual(bound.parameter_roles[bound.resolver.cell(observe.id, 'response')][0], 'express.response')
        self.assertNotIn(bound.resolver.cell(observe.id, 'next'), bound.parameter_roles)
        self.assertNotIn(bound.resolver.cell(wrapper.id, 'application'), bound.parameter_roles)

    def test_four_argument_error_middleware_is_not_shifted_into_normal_request_slots(self):
        rows, bound, _, case = projected_chain()
        error_handler = case[2]
        for name in ('error', 'incoming', 'outgoing', 'next'):
            self.assertNotIn(bound.resolver.cell(error_handler.id, name), bound.parameter_roles)
        self.assertFalse(any(source['function_id'] == error_handler.id for source in bound.sources.values()))
        self.assertFalse(any(row['source']['path'] == error_handler.path for row in rows))
