"""真实复杂机制的原创may关系资料；来源/实参仍由生产引擎求值，绝不把假设改成证明。"""
from dataclasses import replace
from types import SimpleNamespace
import unittest

from security_engine.development.catalogue_i3 import catalogue, documents
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.catalog import Catalogue
from security_engine.rules.engine import RuleEngine
from security_engine.rules.evidence import candidates
from security_engine.rules.possible_receivers import PossibleReceivers, TARGET, MODEL_ID
from security_engine.project.build import index
from security_engine.rules.runner import publication_rules
from security_engine.semantics.ir import ImportSpec, Origin, Program, SourcePermit
from security_engine.semantics.limits import Budget
from .test_router_shapes import material, point, declaration


def texts(mode='complex', *, normal=False):
    right = '{}' if mode == 'mixed_branch' else 'new TextDb("catalogue", "guest", "disabled", {dialect: "mysql"})'
    branch = ('if (process.env.CONNECTION_HINT) {\n'
              '  var connectionCapsule = new TextDb(process.env.CONNECTION_HINT);\n'
              '} else {\n  var connectionCapsule = ' + right + ';\n}\n')
    if mode == 'missing_branch':
        branch = ('if (process.env.CONNECTION_HINT) {\n'
                  '  var connectionCapsule = new TextDb(process.env.CONNECTION_HINT);\n}\n')
    change = {
        'ordinary_rhs': 'connectionCapsule = {};\n',
        'query_replaced': 'connectionCapsule.query = "changed";\n',
        'prototype_replaced': 'TextDb.prototype.query = "changed";\n',
    }.get(mode, '')
    descriptor = ('Object.defineProperty(catalogBundle, "channel", {set: function(value) { return value; }});\n'
                  if mode == 'descriptor' else '')
    prefix = '''var TextDb = require("sequelize");
var diskListing = require("node:fs");
var pathTools = require("node:path");
'''
    effects = '''connectionCapsule.authenticate().then(function() { return "observed"; });
connectionCapsule.sync().then(function() { return "prepared"; });
var catalogBundle = {};
diskListing.readdirSync(__dirname).filter(function(entryLabel) {
  return entryLabel.length > 2;
}).forEach(function(entryLabel) {
  var loadedShape = connectionCapsule.import(pathTools.join(__dirname, entryLabel));
  catalogBundle[loadedShape.name] = loadedShape;
});
Object.keys(catalogBundle).forEach(function(entryLabel) {
  if ("relateWith" in catalogBundle[entryLabel]) {
    catalogBundle[entryLabel].relateWith(catalogBundle);
  }
});
'''
    fields = 'catalogBundle.channel = connectionCapsule;\ncatalogBundle.Kit = TextDb;\n'
    replacement = 'catalogBundle.channel = {};\n' if mode == 'field_replaced' else ''
    exported = 'module.exports = catalogBundle;\n'
    producer = (prefix + branch + change + effects + descriptor +
                (exported + fields if mode == 'export_early' else fields + replacement + exported))
    query = '"SELECT ? AS heading"' if normal else '"SELECT 1 AS " + piece'
    consumer_change = 'repositoryBucket.channel.query = "changed";\n' if mode == 'consumer_replaced' else ''
    consumer = ('''var repositoryBucket = require("./capsule_bundle");
''' + consumer_change + '''module.exports.present = function(viewInput, viewOutput) {
  var piece = viewInput.body.caption;
  var statementText = ''' + query + ''';
  var queryOptions = {replacements: [piece]};
  return repositoryBucket.channel.query(statementText, queryOptions).then(function(resultSet) { return resultSet; });
};
''')
    mount = '''var ledgerMount = require("express").Router();
var viewerActions = require("./capsule_handler");
module.exports = function publishMount() {
  ledgerMount.post("/captions", viewerActions.present);
  return ledgerMount;
};
'''
    return {'capsule_bundle.js': producer, 'capsule_handler.js': consumer, 'capsule_mount.js': mount}


def focus(unit, whole, piece):
    raw, needle = whole.encode('utf-8'), piece.encode('utf-8')
    start = unit.source.data.index(raw) + raw.index(needle)
    unit.origin = Origin('span', unit.path, unit.source.sha256, tuple(unit.source.span(start, start + len(needle)).items()))


def imported_declaration(unit, name, module):
    point(unit, 'require("' + module + '")')
    value = unit.call(unit.name('require'), unit.literal(module))
    declaration(unit, name, value)
    # 与真实JS降级一致：声明仍是一条declare，ImportSpec只记录模块关系，不加第二条import语句。
    unit.imports.append(ImportSpec(name, module, None, True, 0, value.origin))


def embedded_function(unit, identity, parameters, body):
    fn = unit.define(identity, parameters, body)
    unit.body.pop()
    unit.functions[-1] = replace(fn, name='<anonymous>')
    return unit.x('function', name=fn.id), fn


def bundle_case(mode='complex', *, normal=False, imprecise=False):
    source = texts(mode, normal=normal)
    producer = material('capsule_bundle.js', source['capsule_bundle.js'])
    consumer = material('capsule_handler.js', source['capsule_handler.js'])
    mount = material('capsule_mount.js', source['capsule_mount.js'])
    for local, module in (('TextDb', 'sequelize'), ('diskListing', 'node:fs'), ('pathTools', 'node:path')):
        imported_declaration(producer, local, module)
    point(producer, 'new TextDb(process.env.CONNECTION_HINT)')
    first = producer.x('construct', producer.name('TextDb'),
        producer.member(producer.member(producer.name('process'), 'env'), 'CONNECTION_HINT'))
    left = producer.stmt('declare', (first,), (producer.name('connectionCapsule'),), labels=('var',))
    if mode == 'mixed_branch':
        point(producer, 'var connectionCapsule = {}')
        second = producer.obj()
    else:
        spelling = 'new TextDb("catalogue", "guest", "disabled", {dialect: "mysql"})'
        if mode == 'missing_branch':
            second = None
        else:
            point(producer, spelling)
            second = producer.x('construct', producer.name('TextDb'), producer.literal('catalogue'),
                                 producer.literal('guest'), producer.literal('disabled'), producer.obj(dialect=producer.literal('mysql')))
    right = producer.stmt('declare', (second,), (producer.name('connectionCapsule'),), labels=('var',)) if second else None
    point(producer, 'process.env.CONNECTION_HINT')
    condition = producer.member(producer.member(producer.name('process'), 'env'), 'CONNECTION_HINT')
    producer.body.append(producer.stmt('if', (condition,), body=(left,), alternate=(right,) if right else ()))
    if mode == 'ordinary_rhs':
        point(producer, 'connectionCapsule = {}')
        producer.write(producer.name('connectionCapsule'), producer.obj())
    if mode == 'query_replaced':
        point(producer, 'connectionCapsule.query')
        producer.write(producer.member(producer.name('connectionCapsule'), 'query'), producer.literal('changed'))
    if mode == 'prototype_replaced':
        point(producer, 'TextDb.prototype.query')
        producer.write(producer.member(producer.member(producer.name('TextDb'), 'prototype'), 'query'), producer.literal('changed'))
    for method, literal in (('authenticate', 'observed'), ('sync', 'prepared')):
        point(producer, 'connectionCapsule.' + method + '()')
        io = producer.call(producer.member(producer.name('connectionCapsule'), method))
        callback, _ = embedded_function(producer, method + '_done', (), (producer.stmt('return', (producer.literal(literal),)),))
        producer.body.append(producer.stmt('eval', (producer.call(producer.member(io, 'then'), callback),)))
    point(producer, 'catalogBundle = {}')
    declaration(producer, 'catalogBundle', producer.obj())
    point(producer, 'entryLabel.length > 2')
    filter_body = producer.stmt('return', (producer.x('binary', producer.member(producer.name('entryLabel'), 'length'),
                                          producer.x('literal', atom=('int', 2)), name='>'),))
    filter_callback, _ = embedded_function(producer, 'select_entry', ('entryLabel',), (filter_body,))
    point(producer, 'connectionCapsule.import(pathTools.join(__dirname, entryLabel))')
    loaded = producer.call(producer.member(producer.name('connectionCapsule'), 'import'),
        producer.call(producer.member(producer.name('pathTools'), 'join'), producer.name('__dirname'), producer.name('entryLabel')))
    loaded_stmt = producer.stmt('declare', (loaded,), (producer.name('loadedShape'),), labels=('var',))
    point(producer, 'catalogBundle[loadedShape.name]')
    dynamic_target = producer.x('field', producer.name('catalogBundle'), producer.member(producer.name('loadedShape'), 'name'))
    dynamic_write = producer.stmt('eval', (producer.x('assign_expr', dynamic_target, producer.name('loadedShape')),))
    loader_callback, _ = embedded_function(producer, 'load_entry', ('entryLabel',), (loaded_stmt, dynamic_write))
    point(producer, 'diskListing.readdirSync(__dirname)')
    listing = producer.call(producer.member(producer.name('diskListing'), 'readdirSync'), producer.name('__dirname'))
    selected = producer.call(producer.member(listing, 'filter'), filter_callback)
    producer.body.append(producer.stmt('eval', (producer.call(producer.member(selected, 'forEach'), loader_callback),)))
    point(producer, 'catalogBundle[entryLabel].relateWith(catalogBundle)')
    record = producer.x('field', producer.name('catalogBundle'), producer.name('entryLabel'))
    association = producer.call(producer.member(record, 'relateWith'), producer.name('catalogBundle'))
    association_if = producer.stmt('if', (producer.x('binary', producer.literal('relateWith'), record, name='in'),),
                                     body=(producer.stmt('eval', (association,)),))
    association_callback, _ = embedded_function(producer, 'relate_entry', ('entryLabel',), (association_if,))
    point(producer, 'Object.keys(catalogBundle)')
    keys = producer.call(producer.member(producer.name('Object'), 'keys'), producer.name('catalogBundle'))
    producer.body.append(producer.stmt('eval', (producer.call(producer.member(keys, 'forEach'), association_callback),)))
    if mode == 'descriptor':
        point(producer, 'Object.defineProperty(catalogBundle, "channel", {set: function(value) { return value; }})')
        setter, _ = embedded_function(producer, 'known_setter', ('value',), (producer.stmt('return', (producer.name('value'),)),))
        descriptor = producer.call(producer.member(producer.name('Object'), 'defineProperty'),
                                  producer.name('catalogBundle'), producer.literal('channel'), producer.obj(set=setter))
        producer.body.append(producer.stmt('eval', (descriptor,)))

    def export():
        whole = 'module.exports = catalogBundle'
        focus(producer, whole, 'module.exports')
        target = producer.member(producer.name('module'), 'exports')
        focus(producer, whole, 'catalogBundle')
        producer.write(target, producer.name('catalogBundle'))

    if mode == 'export_early':
        export()
    whole = 'catalogBundle.channel = connectionCapsule'
    focus(producer, whole, 'catalogBundle.channel')
    target = producer.member(producer.name('catalogBundle'), 'channel')
    focus(producer, whole, 'connectionCapsule')
    producer.write(target, producer.name('connectionCapsule'))
    point(producer, 'catalogBundle.Kit = TextDb')
    producer.write(producer.member(producer.name('catalogBundle'), 'Kit'), producer.name('TextDb'))
    if mode == 'field_replaced':
        point(producer, 'catalogBundle.channel = {}')
        producer.write(producer.member(producer.name('catalogBundle'), 'channel'), producer.obj())
    if mode != 'export_early':
        export()
    if imprecise:
        producer.functions[:] = [replace(fn, origin=Origin('file', fn.path, producer.source.sha256)) for fn in producer.functions]
        # 精确链中的赋值点故意降为file级，不能靠其他精确原点补齐它。
        assignment = next(s for s in producer.body if any(x.kind == 'assign_expr' and x.args[0].kind == 'field'
            and x.args[0].name == 'channel' for x in s.expressions))
        expr = assignment.expressions[0]
        producer.body[producer.body.index(assignment)] = replace(assignment, expressions=(replace(expr,
            args=(replace(expr.args[0], origin=Origin('file', producer.path, producer.source.sha256)), expr.args[1])),))
    imported_declaration(consumer, 'repositoryBucket', './capsule_bundle')
    if mode == 'consumer_replaced':
        point(consumer, 'repositoryBucket.channel.query')
        consumer.write(consumer.member(consumer.member(consumer.name('repositoryBucket'), 'channel'), 'query'), consumer.literal('changed'))
    point(consumer, 'viewInput.body.caption')
    source_expr = consumer.member(consumer.member(consumer.name('viewInput'), 'body'), 'caption')
    input_stmt = consumer.stmt('declare', (source_expr,), (consumer.name('piece'),), labels=('var',))
    point(consumer, '"SELECT ? AS heading"' if normal else '"SELECT 1 AS " + piece')
    text = consumer.literal('SELECT ? AS heading') if normal else consumer.x('binary', consumer.literal('SELECT 1 AS '), consumer.name('piece'), name='+')
    text_stmt = consumer.stmt('declare', (text,), (consumer.name('statementText'),), labels=('var',))
    point(consumer, '{replacements: [piece]}')
    options_stmt = consumer.stmt('declare', (consumer.obj(replacements=consumer.x('array', consumer.name('piece'))),),
                                 (consumer.name('queryOptions'),), labels=('var',))
    call_text = 'repositoryBucket.channel.query(statementText, queryOptions)'
    focus(consumer, call_text, 'repositoryBucket.channel.query')
    callee = consumer.member(consumer.member(consumer.name('repositoryBucket'), 'channel'), 'query')
    focus(consumer, call_text, 'statementText')
    first_arg = consumer.name('statementText')
    focus(consumer, call_text, 'queryOptions')
    second_arg = consumer.name('queryOptions')
    point(consumer, call_text)
    call = consumer.call(callee, first_arg, second_arg)
    done, _ = embedded_function(consumer, 'show_done', ('resultSet',), (consumer.stmt('return', (consumer.name('resultSet'),)),))
    handler = consumer.define('present_body', ('viewInput', 'viewOutput'),
        (input_stmt, text_stmt, options_stmt, consumer.stmt('return', (consumer.call(consumer.member(call, 'then'), done),))))
    consumer.body.pop()
    consumer.functions[-1] = replace(handler, name='<anonymous>')
    consumer.write(consumer.member(consumer.member(consumer.name('module'), 'exports'), 'present'), consumer.x('function', name=handler.id))
    point(mount, 'require("express").Router()')
    declaration(mount, 'ledgerMount', mount.call(mount.member(mount.call(mount.name('require'), mount.literal('express')), 'Router')))
    imported_declaration(mount, 'viewerActions', './capsule_handler')
    point(mount, 'ledgerMount.post("/captions", viewerActions.present)')
    registration = mount.call(mount.member(mount.name('ledgerMount'), 'post'), mount.literal('/captions'),
                               mount.member(mount.name('viewerActions'), 'present'))
    wrapper = mount.define('publish_body', (), (mount.stmt('eval', (registration,)), mount.stmt('return', (mount.name('ledgerMount'),))))
    mount.body.pop()
    mount.functions[-1] = replace(wrapper, name='<anonymous>')
    mount.write(mount.member(mount.name('module'), 'exports'), mount.x('function', name=wrapper.id))
    return [producer, consumer, mount], handler, callee, call


def project(case, *, old_descriptor=False):
    units, handler, callee, call = case
    cat = catalogue()
    if old_descriptor:
        rules, models = documents()
        models['models'] = [m for m in models['models'] if m['id'] != MODEL_ID]
        rules['version'] = models['version'] = '0.2.2-rc1'
        cat = Catalogue.parse(rules, models)
    program, budget = Program(tuple(u.finish() for u in units)), Budget()
    bound = ModelBindings(program, cat, budget)
    transformed = bound.transform()
    rows = [{'path': u.path, 'bytes': len(u.source.raw), 'sha256': u.source.sha256, 'language': 'javascript'} for u in units]
    binding = dict(units[0].source.prepared.binding)
    job = SimpleNamespace(workspace=binding['workspace_id'], project_id=binding['project_id'], snapshot_id=binding['snapshot_id'],
        task_id='e0015-may-author', composition_sha256='e'*64, rule_pack_sha256=cat.rule_sha, model_pack_sha256=cat.model_sha,
        selected_rules=('native.sql',), files=tuple(rows))
    facts = index(bound, [{**r, 'state': 'complete', 'reasons': []} for r in rows], job, rows)
    permit = SourcePermit(tuple(sorted(binding.items())), frozenset((u.path, u.source.sha256, 'javascript') for u in units),
                          'e0015-original-possible-receiver/1')
    engine = RuleEngine(transformed, permit, budget, cat, bound)
    private = engine.run()
    output, _, _ = candidates(engine, cat, publication_rules(facts, job.selected_rules), {r['path']: r for r in rows},
                              {u.path: u.source.raw for u in units}, job)
    return output, bound, engine, private, facts


class PossibleReceiverShapeTests(unittest.TestCase):
    def test_complex_loader_escape_and_explicit_field_is_possible_not_proved(self):
        case = bundle_case()
        output, bound, engine, private, facts = project(case)
        call = case[-1]
        self.assertNotIn(call.id, bound.calls)
        self.assertIn(call.id, bound.possible_calls)
        public = [r for r in facts['calls'] if r['id'] == call.id]
        self.assertEqual(len(public), 1)
        self.assertEqual((public[0]['resolution'], public[0]['model_id']), ('unknown', None))
        self.assertIsNone(public[0]['target_api'])
        self.assertTrue(any(g['kind'] == 'unresolved_call' and g['call_id'] == call.id for g in facts['gaps']))
        self.assertEqual(len(output), 1)
        candidate = output[0]
        self.assertEqual(candidate['sink_model'], {'id': MODEL_ID, 'target': TARGET})
        self.assertTrue(candidate['summary'].startswith('可能接收者身份未证明；'))
        self.assertTrue(candidate['reason'].startswith('可能接收者身份未证明；'))
        self.assertEqual(candidate['evidence']['state'], 'partial_static')
        self.assertIn('possible_receiver_identity', candidate['evidence']['gaps'])
        self.assertGreater(len(candidate['evidence']['gaps']), 1)
        self.assertTrue(candidate['evidence']['paths'])
        self.assertFalse(candidate['evidence']['security_confirmation'])
        self.assertEqual(candidate['classification'], 'candidate_only')
        self.assertTrue(any(request.site == call.id and set(request.arguments[0].sources) & bound.sources.keys()
                            for _, request in engine.sinks.values()))
        self.assertTrue(all(o.kind == 'span' for o in bound.possible_calls[call.id]['provenance']))
        self.assertEqual(private.processing_state, 'partial')

    def test_old_descriptor_does_not_turn_old_guard_into_candidate(self):
        case = bundle_case()
        output, bound, _, _, _ = project(case, old_descriptor=True)
        self.assertEqual(bound.possible_calls, {})
        self.assertEqual(output, [])

    def test_fixed_query_with_bound_replacements_is_not_promoted_from_receiver_hypothesis(self):
        case = bundle_case(normal=True)
        output, bound, engine, _, _ = project(case)
        self.assertIn(case[-1].id, bound.possible_calls)
        self.assertTrue(any(request.site == case[-1].id for _, request in engine.sinks.values()))
        self.assertEqual(output, [])

    def guarded(self, mode='complex', **options):
        case = bundle_case(mode, **options)
        output, bound, _, _, _ = project(case)
        self.assertNotIn(case[-1].id, bound.possible_calls)
        self.assertEqual(output, [])

    def test_unknown_configuration_branch_is_not_generic_unknown_query(self): self.guarded('mixed_branch')
    def test_no_assignment_configuration_path_cannot_be_dropped(self): self.guarded('missing_branch')
    def test_known_plain_object_latest_rhs_rejects_old_constructor_fact(self): self.guarded('ordinary_rhs')
    def test_known_static_field_replacement_never_reads_stale_observation(self): self.guarded('field_replaced')
    def test_known_query_member_replacement_rejects_hypothesis(self): self.guarded('query_replaced')
    def test_known_constructor_prototype_replacement_rejects_hypothesis(self): self.guarded('prototype_replaced')
    def test_known_descriptor_setter_cannot_be_renamed_to_unknown_effect(self): self.guarded('descriptor')
    def test_export_read_before_static_field_write_is_not_backfilled(self): self.guarded('export_early')
    def test_consumer_member_replacement_rejects_hypothesis(self): self.guarded('consumer_replaced')
    def test_file_level_origin_cannot_fill_missing_precise_field_provenance(self): self.guarded(imprecise=True)
