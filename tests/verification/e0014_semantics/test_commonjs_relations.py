"""闭合CommonJS装配→实际Router输入→原始SQL候选；私有IR不执行源码或数据库。"""
from dataclasses import replace
from types import SimpleNamespace
import unittest

from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.engine import RuleEngine
from security_engine.rules.evidence import candidates
from security_engine.semantics.ir import Program, SourcePermit
from security_engine.semantics.limits import Budget

from .test_router_relations import owned_unit, at


def assembled_case(mode='closed', *, normal=False, promise=False):
    """每个模式均有独立原创原文字节；缺赋路径不按配置命名推测互斥。"""
    assignment = 'connection = new Library("first-development");'
    other = 'connection = new Library("second-development");'
    if mode == 'unknown_branch':
        other = 'connection = {};'
    configuration = ('let connection;\nif (process.env.CONFIG === "first") {\n  ' + assignment
                     + '\n} else {\n  ' + other + '\n}\n')
    if mode == 'missing_branch':
        configuration = 'let connection;\nif (process.env.CONFIG === "first") {\n  ' + assignment + '\n}\n'
    if mode == 'independent_if':
        configuration = ('let connection;\nif (process.env.CONFIG === "first") {\n  ' + assignment
                         + '\n}\nif (process.env.CONFIG !== "first") {\n  ' + other + '\n}\n')
    assembly = 'const db = {};\ndb.connection = connection;\n'
    if mode == 'prefix_dynamic_write':
        assembly = 'const db = {};\ndb[process.env.FIELD] = {};\ndb.connection = connection;\n'
    if mode == 'prefix_escape':
        assembly = 'const db = {};\nunknownConsumer(db);\ndb.connection = connection;\n'
    if mode == 'forward_closure_escape':
        assembly = ('function captureLater() { return db; }\nunknownConsumer(captureLater);\n'
                    'const db = {};\ndb.connection = connection;\n')
    if mode == 'prefix_proto':
        assembly = 'const db = {};\ndb.__proto__ = {};\ndb.connection = connection;\n'
    if mode == 'prefix_setter':
        assembly = ('const db = {};\nObject.defineProperty(db, "connection", '
                    '{set: function (value) {}});\ndb.connection = connection;\n')
    if mode == 'early_read':
        assembly = 'const db = {};\nconst captured = db.connection;\ndb.connection = connection;\n'
    if mode == 'alias':
        assembly = 'const db = {};\nconst alias = db;\nalias.connection = connection;\n'
    mutation = {
        'dynamic_write': 'db[process.env.FIELD] = {};\n',
        'escape': 'unknownConsumer(db);\n',
        'closure_escape': 'unknownConsumer(function () { return db; });\n',
        'named_closure_escape': 'function mutate() { db.connection = {}; }\nunknownConsumer(mutate);\n',
        'called_closure': 'function mutate() { db.connection = {}; }\nmutate();\n',
        'nested_instance_write': 'function later() { connection.query = "replacement"; }\n',
        'nested_object_write': 'function later() { db.connection = {}; }\n',
        'nested_readonly': 'function later() { return db.connection; }\n',
        'member_replaced': 'connection.query = "replacement";\n',
        'object_replaced': 'db.connection = {};\n',
        'instance_alias_write': 'const alias = connection;\nalias.query = "replacement";\n',
        'prototype_write': 'Library.prototype.query = "replacement";\n',
        'delete_field': 'delete db.connection;\n',
    }.get(mode, '')
    exported = 'module.exports = {connection: captured};\n' if mode == 'early_read' else 'module.exports = db;\n'
    if mode == 'after_export_write':
        exported += 'db.another = "late";\n'
    raw = 'const Library = require("sequelize");\n' + configuration + assembly + mutation + exported
    model = owned_unit('orm/config.js', raw)
    model.assign('Library', model.call(model.name('require'), model.literal('sequelize')))
    model.body.append(model.stmt('declare', (model.x('literal', atom=('undefined', None)),),
                                 (model.name('connection'),), labels=('let',)))

    def construct(text):
        return model.x('construct', model.name('Library'), model.literal(text))

    def choose(value):
        return model.stmt('eval', (model.x('assign_expr', model.name('connection'), value),))

    test = model.x('binary', model.member(model.member(model.name('process'), 'env'), 'CONFIG'),
                   model.literal('first'), name='===')
    left = choose(construct('first-development'))
    right = choose(model.obj() if mode == 'unknown_branch' else construct('second-development'))
    model.body.append(model.stmt('if', (test,), body=(left,),
                                  alternate=() if mode in ('missing_branch', 'independent_if') else (right,)))
    if mode == 'independent_if':
        separate = model.x('binary', model.member(model.member(model.name('process'), 'env'), 'CONFIG'),
                           model.literal('first'), name='!==')
        model.body.append(model.stmt('if', (separate,), body=(right,)))
    if mode == 'forward_closure_escape':
        model.define('captureLater', (), (model.stmt('return', (model.name('db'),)),))
        model.body.append(model.stmt('eval', (model.call(model.name('unknownConsumer'), model.name('captureLater')),)))
    model.assign('db', model.obj())
    if mode == 'prefix_dynamic_write':
        model.write(model.x('field', model.name('db'), model.member(model.member(model.name('process'), 'env'), 'FIELD')),
                    model.obj())
    if mode == 'prefix_escape':
        model.body.append(model.stmt('eval', (model.call(model.name('unknownConsumer'), model.name('db')),)))
    if mode == 'prefix_proto':
        model.write(model.member(model.name('db'), '__proto__'), model.obj())
    if mode == 'prefix_setter':
        setter = model.define('set_value', ('value',), ())
        model.body.pop()
        call = model.call(model.member(model.name('Object'), 'defineProperty'), model.name('db'),
                          model.literal('connection'), model.obj(set=model.x('function', name=setter.id)))
        model.body.append(model.stmt('eval', (call,)))
    if mode == 'early_read':
        model.assign('captured', model.member(model.name('db'), 'connection'))
    if mode == 'alias':
        model.assign('alias', model.name('db'))
    model.write(model.member(model.name('alias' if mode == 'alias' else 'db'), 'connection'), model.name('connection'))
    if mode == 'dynamic_write':
        model.write(model.x('field', model.name('db'), model.member(model.member(model.name('process'), 'env'), 'FIELD')),
                    model.obj())
    elif mode == 'escape':
        model.body.append(model.stmt('eval', (model.call(model.name('unknownConsumer'), model.name('db')),)))
    elif mode == 'closure_escape':
        callback = model.define('captured_callback', (), (model.stmt('return', (model.name('db'),)),))
        model.body.pop()
        model.body.append(model.stmt('eval', (model.call(model.name('unknownConsumer'),
                                                       model.x('function', name=callback.id)),)))
    elif mode in ('named_closure_escape', 'called_closure'):
        write = model.stmt('eval', (model.x('assign_expr', model.member(model.name('db'), 'connection'), model.obj()),))
        model.define('mutate', (), (write,))
        use = (model.call(model.name('unknownConsumer'), model.name('mutate')) if mode == 'named_closure_escape'
               else model.call(model.name('mutate')))
        model.body.append(model.stmt('eval', (use,)))
    elif mode in ('nested_instance_write', 'nested_object_write', 'nested_readonly'):
        if mode == 'nested_readonly':
            body = model.stmt('return', (model.member(model.name('db'), 'connection'),))
        else:
            target = (model.member(model.name('connection'), 'query') if mode == 'nested_instance_write'
                      else model.member(model.name('db'), 'connection'))
            body = model.stmt('eval', (model.x('assign_expr', target,
                model.literal('replacement') if mode == 'nested_instance_write' else model.obj()),))
        model.define('later', (), (body,))
    elif mode == 'member_replaced':
        model.write(model.member(model.name('connection'), 'query'), model.literal('replacement'))
    elif mode == 'object_replaced':
        model.write(model.member(model.name('db'), 'connection'), model.obj())
    elif mode == 'instance_alias_write':
        model.assign('alias', model.name('connection'))
        model.write(model.member(model.name('alias'), 'query'), model.literal('replacement'))
    elif mode == 'prototype_write':
        model.write(model.member(model.member(model.name('Library'), 'prototype'), 'query'), model.literal('replacement'))
    elif mode == 'delete_field':
        model.body.append(model.stmt('eval', (model.x('unary', model.member(model.name('db'), 'connection'), name='delete'),)))
    model.write(model.member(model.name('module'), 'exports'),
                model.obj(connection=model.name('captured')) if mode == 'early_read' else model.name('db'))
    if mode == 'after_export_write':
        model.write(model.member(model.name('db'), 'another'), model.literal('late'))

    call_text = 'models.connection.query(text, options)'
    query = '"SELECT ? AS label"' if normal else '"SELECT 1 AS " + value'
    suffix = '.then(function (rows) { return rows; })' if promise else ''
    app_raw = ('const express = require("express");\nconst models = require("./config");\n'
               'const routes = express.Router();\nfunction report(incoming, outgoing) {\n'
               '  const value = incoming.query.label;\n  const text = ' + query + ';\n'
               '  const options = {replacements: [value]};\n  return ' + call_text + suffix + ';\n}\n'
               'routes.post("/report", report);\n')
    app = owned_unit('orm/app.js', app_raw)
    app.assign('express', app.call(app.name('require'), app.literal('express')))
    app.assign('models', app.call(app.name('require'), app.literal('./config')))
    app.assign('routes', app.call(app.member(app.name('express'), 'Router')))
    at(app, 'incoming.query.label')
    source = app.member(app.member(app.name('incoming'), 'query'), 'label')
    value_stmt = app.stmt('declare', (source,), (app.name('value'),), labels=('const',))
    at(app, query)
    text = app.literal('SELECT ? AS label') if normal else app.x('binary', app.literal('SELECT 1 AS '), app.name('value'), name='+')
    text_stmt = app.stmt('declare', (text,), (app.name('text'),), labels=('const',))
    options_stmt = app.stmt('declare', (app.obj(replacements=app.x('array', app.name('value'))),),
                            (app.name('options'),), labels=('const',))
    at(app, call_text)
    receiver = app.member(app.name('models'), 'connection')
    sink = app.call(app.member(receiver, 'query'), app.name('text'), app.name('options'))
    result = sink
    if promise:
        callback = app.define('done', ('rows',), (app.stmt('return', (app.name('rows'),)),))
        app.body.pop()
        result = app.call(app.member(sink, 'then'), app.x('function', name=callback.id))
    handler = app.define('report', ('incoming', 'outgoing'),
                          (value_stmt, text_stmt, options_stmt, app.stmt('return', (result,))))
    app.body.append(app.stmt('eval', (app.call(app.member(app.name('routes'), 'post'),
                                            app.literal('/report'), app.name('report')),)))
    return model, app, handler, sink, receiver


def project(case):
    """最终断言沿生产绑定/求值/候选入口，sink实参token不靠测试补写。"""
    model, app = case[:2]
    program = Program((model.finish(), app.finish()))
    cat, budget = catalogue(), Budget()
    bound = ModelBindings(program, cat, budget)
    transformed = bound.transform()
    permit = SourcePermit(tuple(sorted(app.source.prepared.binding.items())),
        frozenset((u.source.path, u.source.sha256, 'javascript') for u in program.units), 'e0014-commonjs-author-ir/1')
    engine = RuleEngine(transformed, permit, budget, cat, bound)
    private = engine.run()
    entries = {u.path: {'path': u.path, 'bytes': len(u.source.raw), 'sha256': u.source.sha256} for u in (model, app)}
    rows = candidates(engine, cat, ('native.sql',), entries, {u.path: u.source.raw for u in (model, app)},
        SimpleNamespace(workspace='e0014-commonjs-author', snapshot_id='e0014-commonjs-author'))[0]
    return rows, bound, engine, private


class CommonJsObjectRelationTests(unittest.TestCase):
    def test_all_known_constructor_branches_and_field_assembly_produce_actual_sql_candidate(self):
        case = assembled_case()
        rows, bound, engine, _ = project(case)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['sink_model']['target'], 'sequelize.instance.query')
        self.assertEqual(rows[0]['source_model']['target'], 'express.request.query.label')
        self.assertTrue(rows[0]['evidence']['paths'])
        self.assertFalse(rows[0]['evidence']['security_confirmation'])
        requests = [request for _, request in engine.sinks.values() if request.site == case[3].id]
        self.assertTrue(requests)
        self.assertTrue(any(set(request.arguments[0].sources) & bound.sources.keys() for request in requests))

    def test_actual_text_variable_and_ordinary_options_before_promise_still_publish_sink(self):
        rows, _, engine, _ = project(assembled_case(promise=True))
        self.assertEqual(len(rows), 1)
        self.assertTrue(engine.sinks)

    def test_closed_object_alias_field_assignment_retains_identity(self):
        self.assertEqual(len(project(assembled_case('alias'))[0]), 1)

    def test_fixed_sql_and_replacement_values_are_normal_negative(self):
        case = assembled_case(normal=True)
        rows, bound, engine, _ = project(case)
        self.assertEqual(rows, [])
        self.assertEqual(bound.calls[case[3].id]['target'], 'sequelize.instance.query')
        requests = [request for _, request in engine.sinks.values() if request.site == case[3].id]
        self.assertTrue(requests)
        self.assertTrue(all(not request.arguments[0].sources for request in requests))

    def test_readonly_nested_capture_does_not_poison_normal_field_assembly(self):
        self.assertEqual(len(project(assembled_case('nested_readonly'))[0]), 1)

    def assert_unknown_receiver(self, mode):
        case = assembled_case(mode)
        rows, bound, engine, _ = project(case)
        self.assertEqual(rows, [])
        self.assertNotIn(case[3].id, bound.calls)
        self.assertFalse(any(request.site == case[3].id for _, request in engine.sinks.values()))

    def test_unknown_configuration_branch_is_not_an_instance(self): self.assert_unknown_receiver('unknown_branch')
    def test_missing_else_path_stays_uninitialized(self): self.assert_unknown_receiver('missing_branch')
    def test_two_independent_if_conditions_are_not_assumed_mutually_exclusive(self): self.assert_unknown_receiver('independent_if')
    def test_dynamic_key_write_cannot_restore_closed_field(self): self.assert_unknown_receiver('dynamic_write')
    def test_prefix_dynamic_key_cannot_be_assumed_nonprototype_write(self): self.assert_unknown_receiver('prefix_dynamic_write')
    def test_prefix_escape_cannot_recover_plain_data_field_from_later_assignment(self): self.assert_unknown_receiver('prefix_escape')
    def test_callback_escaping_before_object_initialization_can_capture_future_value(self):
        self.assert_unknown_receiver('forward_closure_escape')
    def test_explicit_prototype_write_cannot_be_repaired_by_later_static_field(self): self.assert_unknown_receiver('prefix_proto')
    def test_descriptor_setter_then_assignment_does_not_prove_own_data_value(self): self.assert_unknown_receiver('prefix_setter')
    def test_unknown_call_escapes_exported_object(self): self.assert_unknown_receiver('escape')
    def test_unknown_callback_capture_escapes_object(self): self.assert_unknown_receiver('closure_escape')
    def test_unknown_named_callback_capture_escapes_object(self): self.assert_unknown_receiver('named_closure_escape')
    def test_called_local_function_capture_is_not_ignored(self): self.assert_unknown_receiver('called_closure')
    def test_uninvoked_nested_instance_write_keeps_old_conservative_guard(self): self.assert_unknown_receiver('nested_instance_write')
    def test_uninvoked_nested_object_write_keeps_old_conservative_guard(self): self.assert_unknown_receiver('nested_object_write')
    def test_query_member_replacement_blocks_original_api(self): self.assert_unknown_receiver('member_replaced')
    def test_instance_alias_member_replacement_also_blocks_api(self): self.assert_unknown_receiver('instance_alias_write')
    def test_duplicate_assembled_field_is_not_initialization(self): self.assert_unknown_receiver('object_replaced')
    def test_preinitialization_field_read_not_backfilled_from_later_write(self): self.assert_unknown_receiver('early_read')
    def test_constructor_prototype_replacement_stays_unknown(self): self.assert_unknown_receiver('prototype_write')
    def test_delete_field_stays_unknown(self): self.assert_unknown_receiver('delete_field')
    def test_write_after_export_does_not_masquerade_as_preinitialization(self): self.assert_unknown_receiver('after_export_write')
