"""内联模块构造→导出登记函数→中间件及末处理器的原创完整链；不执行资料。"""
from dataclasses import replace
from hashlib import sha256
from types import SimpleNamespace
import unittest

from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.engine import RuleEngine
from security_engine.rules.evidence import candidates
from security_engine.semantics.ir import ImportSpec, Origin, Program, SourcePermit
from security_engine.semantics.limits import Budget
from security_engine.source import prepare_owned
from verification.security_engine_v2.e0007.support import Unit


def material(path, text):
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


def declaration(unit, name, value):
    row = unit.assign(name, value)
    unit.body[-1] = replace(row, labels=('var',))
    return unit.body[-1]


def literals(mode='inline', *, constant=False):
    value = '"reference-title"' if constant else 'incomingRecord.body.caption'
    action = ('var launchText = require("node:child_process").exec;\n'
              'function finishedView(problem, renderedPage, extraPage) { return renderedPage; }\n'
              'module.exports.readRecords = function(incomingRecord, outgoingPage) {\n'
              '  var rawPiece = ' + value + ';\n'
              '  var assembledText = "printf %s " + rawPiece;\n'
              '  return launchText(assembledText, finishedView);\n};\n')
    middleware = ('module.exports.allowView = function(envelope, documentPanel, continueStep) {\n'
                  '  return continueStep();\n};\n')
    setup, constructor = '', 'require("express").Router()'
    if mode == 'module_alias':
        setup, constructor = 'var mountingPackage = require("express");\n', 'mountingPackage.Router()'
    elif mode == 'require_alias':
        setup, constructor = 'var packageLoad = require;\n', 'packageLoad("express").Router()'
    elif mode in ('constructor_alias', 'constructor_alias_write'):
        setup, constructor = 'var constructMount = require("express").Router;\n', 'constructMount()'
    elif mode == 'static_computed':
        constructor = 'require("express")["Router"]()'
    elif mode == 'dynamic_package':
        constructor = 'require(chosenPackage).Router()'
    elif mode == 'dynamic_member':
        constructor = 'require("express")[chosenMember]()'
    elif mode == 'shadow_require':
        setup = 'var require = {};\n'
    elif mode == 'fake_package':
        constructor = 'require("express.Router")()'
    elif mode == 'same_named_object':
        setup, constructor = 'var mountingPackage = {};\n', 'mountingPackage.Router()'
    elif mode == 'local_package':
        # Node裸包名不会被同目录同名文件遮蔽；本例必须用实际相对路径才能表达本地替代。
        constructor = 'require("./express").Router()'
    mutation = {
        'inline_prototype_write': 'require("express").Router.prototype.post = "changed";\n',
        'module_alias_write': 'var secondPackage = require("express");\nsecondPackage.Router = "changed";\n',
        'constructor_alias_write': 'constructMount.prototype.post = "changed";\n',
        'computed_package_write': 'var secondPackage = require("express");\nsecondPackage[chosenMember] = "changed";\n',
        'instance_write': 'dispatchLedger.post = "changed";\n',
    }.get(mode, '')
    mount = (setup + 'var dispatchLedger = ' + constructor + ';\n'
             'var sectionActions = require("./action_port");\n'
             'var gatekeeper = require("./guard_port");\n' + mutation
             + 'module.exports = function attachMount() {\n'
             '  dispatchLedger.post("/catalogue-view", gatekeeper.allowView, sectionActions.readRecords);\n'
             '  return dispatchLedger;\n};\n')
    boot = ('var viewApplication = require("express")();\n'
            'var attachCatalogue = require("./mount_port");\n'
            'viewApplication.use("/documents", attachCatalogue());\n')
    return {'action_port.js': action, 'guard_port.js': middleware, 'mount_port.js': mount, 'boot_port.js': boot}


def shape(mode='inline', *, constant=False):
    texts = literals(mode, constant=constant)
    actions, gate, mount = (material(name, texts[name]) for name in ('action_port.js', 'guard_port.js', 'mount_port.js'))
    declaration(actions, 'launchText', actions.member(
        actions.call(actions.name('require'), actions.literal('node:child_process')), 'exec'))
    completed = actions.define('finishedView', ('problem', 'renderedPage', 'extraPage'),
                               (actions.stmt('return', (actions.name('renderedPage'),)),))
    point(actions, '"reference-title"' if constant else 'incomingRecord.body.caption')
    source = actions.literal('reference-title') if constant else actions.member(
        actions.member(actions.name('incomingRecord'), 'body'), 'caption')
    raw_value = actions.stmt('declare', (source,), (actions.name('rawPiece'),), labels=('var',))
    point(actions, '"printf %s " + rawPiece')
    assembled = actions.stmt('declare', (actions.x('binary', actions.literal('printf %s '),
        actions.name('rawPiece'), name='+'),), (actions.name('assembledText'),), labels=('var',))
    point(actions, 'launchText(assembledText, finishedView)')
    sink = actions.call(actions.name('launchText'), actions.name('assembledText'), actions.name('finishedView'))
    final = actions.define('readBody', ('incomingRecord', 'outgoingPage'),
                           (raw_value, assembled, actions.stmt('return', (sink,))))
    actions.body.pop()
    actions.functions[-1] = replace(final, name='<anonymous>')
    actions.write(actions.member(actions.member(actions.name('module'), 'exports'), 'readRecords'),
                  actions.x('function', name=final.id))

    point(gate, 'continueStep()')
    middleware = gate.define('allowBody', ('envelope', 'documentPanel', 'continueStep'),
                             (gate.stmt('return', (gate.call(gate.name('continueStep')),)),))
    gate.body.pop()
    gate.functions[-1] = replace(middleware, name='<anonymous>')
    gate.write(gate.member(gate.member(gate.name('module'), 'exports'), 'allowView'),
               gate.x('function', name=middleware.id))

    def load(text):
        return mount.call(mount.name('packageLoad' if mode == 'require_alias' else 'require'), mount.literal(text))

    if mode == 'module_alias':
        declaration(mount, 'mountingPackage', load('express'))
    elif mode == 'require_alias':
        declaration(mount, 'packageLoad', mount.name('require'))
    elif mode in ('constructor_alias', 'constructor_alias_write'):
        declaration(mount, 'constructMount', mount.member(load('express'), 'Router'))
    elif mode == 'shadow_require':
        declaration(mount, 'require', mount.obj())
    elif mode == 'same_named_object':
        declaration(mount, 'mountingPackage', mount.obj())
    if mode in ('module_alias', 'same_named_object'):
        constructor = mount.call(mount.member(mount.name('mountingPackage'), 'Router'))
    elif mode in ('constructor_alias', 'constructor_alias_write'):
        constructor = mount.call(mount.name('constructMount'))
    elif mode == 'fake_package':
        constructor = mount.call(load('express.Router'))
    elif mode == 'dynamic_package':
        constructor = mount.call(mount.member(mount.call(mount.name('require'), mount.name('chosenPackage')), 'Router'))
    elif mode == 'dynamic_member':
        constructor = mount.call(mount.x('field', load('express'), mount.name('chosenMember')))
    elif mode == 'local_package':
        constructor = mount.call(mount.member(load('./express'), 'Router'))
    elif mode == 'static_computed':
        constructor = mount.call(mount.x('field', load('express'), mount.literal('Router')))
    else:
        constructor = mount.call(mount.member(load('express'), 'Router'))
    declaration(mount, 'dispatchLedger', constructor)
    declaration(mount, 'sectionActions', load('./action_port'))
    declaration(mount, 'gatekeeper', load('./guard_port'))
    if mode != 'require_alias':
        # 真实JS降级只给直接字面require声明登记ImportSpec；别名调用不伪造此元数据。
        for name, relative in (('sectionActions', './action_port'), ('gatekeeper', './guard_port')):
            value = next(row.expressions[0] for row in mount.body if row.targets and row.targets[0].name == name)
            mount.imports.append(ImportSpec(name, relative, None, True, 0, value.origin))
    if mode == 'inline_prototype_write':
        mount.write(mount.member(mount.member(mount.member(load('express'), 'Router'), 'prototype'), 'post'), mount.literal('changed'))
    elif mode == 'constructor_alias_write':
        mount.write(mount.member(mount.member(mount.name('constructMount'), 'prototype'), 'post'), mount.literal('changed'))
    elif mode in ('module_alias_write', 'computed_package_write'):
        declaration(mount, 'secondPackage', load('express'))
        target = (mount.member(mount.name('secondPackage'), 'Router') if mode == 'module_alias_write'
                  else mount.x('field', mount.name('secondPackage'), mount.name('chosenMember')))
        mount.write(target, mount.literal('changed'))
    elif mode == 'instance_write':
        mount.write(mount.member(mount.name('dispatchLedger'), 'post'), mount.literal('changed'))
    point(mount, 'dispatchLedger.post("/catalogue-view", gatekeeper.allowView, sectionActions.readRecords)')
    route = mount.call(mount.member(mount.name('dispatchLedger'), 'post'), mount.literal('/catalogue-view'),
                       mount.member(mount.name('gatekeeper'), 'allowView'), mount.member(mount.name('sectionActions'), 'readRecords'))
    wrapper = mount.define('mountBody', (), (mount.stmt('eval', (route,)),
                          mount.stmt('return', (mount.name('dispatchLedger'),))))
    mount.body.pop()
    mount.functions[-1] = replace(wrapper, name='<anonymous>')
    mount.write(mount.member(mount.name('module'), 'exports'), mount.x('function', name=wrapper.id))
    boot = material('boot_port.js', texts['boot_port.js'])
    point(boot, 'require("express")()')
    declaration(boot, 'viewApplication', boot.call(boot.call(boot.name('require'), boot.literal('express'))))
    point(boot, 'require("./mount_port")')
    factory = boot.call(boot.name('require'), boot.literal('./mount_port'))
    declaration(boot, 'attachCatalogue', factory)
    boot.imports.append(ImportSpec('attachCatalogue', './mount_port', None, True, 0, factory.origin))
    point(boot, 'viewApplication.use("/documents", attachCatalogue())')
    mounted = boot.call(boot.member(boot.name('viewApplication'), 'use'), boot.literal('/documents'),
                        boot.call(boot.name('attachCatalogue')))
    boot.body.append(boot.stmt('eval', (mounted,)))
    units = [actions, gate, mount, boot]
    if mode == 'cross_file_prototype_write':
        other = material('other_port.js', 'var sharedMount = require("express").Router;\nsharedMount.prototype.post = "changed";\n')
        declaration(other, 'sharedMount', other.member(other.call(other.name('require'), other.literal('express')), 'Router'))
        other.write(other.member(other.member(other.name('sharedMount'), 'prototype'), 'post'), other.literal('changed'))
        units.append(other)
    elif mode in ('local_package', 'bare_sibling'):
        other = material('express.js', 'module.exports = {};\n')
        other.write(other.member(other.name('module'), 'exports'), other.obj())
        units.append(other)
    return units, final, middleware, wrapper, sink, constructor


def analyze(case):
    units, final, middleware, wrapper, sink, constructor = case
    p = Program(tuple(unit.finish() for unit in units))
    cat, budget = catalogue(), Budget()
    bound = ModelBindings(p, cat, budget)
    transformed = bound.transform()
    permit = SourcePermit(tuple(sorted(units[0].source.prepared.binding.items())),
        frozenset((u.path, u.source.sha256, 'javascript') for u in units), 'e0015-original-router-shape/1')
    engine = RuleEngine(transformed, permit, budget, cat, bound)
    private = engine.run()
    entries = {u.path: {'path': u.path, 'bytes': len(u.source.raw), 'sha256': u.source.sha256} for u in units}
    rows, _, _ = candidates(engine, cat, ('native.command',), entries, {u.path: u.source.raw for u in units},
                            SimpleNamespace(workspace='author-e0015-router', snapshot_id='author-e0015-router'))
    return rows, bound, engine, private


class RouterShapeTests(unittest.TestCase):
    def positive(self, mode='inline'):
        case = shape(mode)
        rows, bound, engine, private = analyze(case)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['source_model']['target'], 'express.request.body.caption')
        self.assertEqual(rows[0]['sink_model']['target'], 'child_process.exec')
        self.assertEqual(bound.calls[case[-1].id]['target'], 'express.Router')
        self.assertTrue(rows[0]['evidence']['paths'])
        self.assertEqual(rows[0]['classification'], 'candidate_only')
        self.assertFalse(rows[0]['evidence']['security_confirmation'])
        actual = [request for _, request in engine.sinks.values() if request.site == case[-2].id]
        self.assertTrue(actual)
        self.assertTrue(any(set(request.arguments[0].sources) & bound.sources.keys() for request in actual))
        self.assertTrue(all(len(request.arguments) == 2 for request in actual))
        self.assertTrue(any(u.path == 'boot_port.js' and any(spec.module == './mount_port' for spec in u.imports)
                            for u in case[0]))
        return case, rows, bound

    def guarded(self, mode):
        case = shape(mode)
        rows, bound, _, _ = analyze(case)
        self.assertEqual(rows, [])
        self.assertNotIn(bound.resolver.cell(case[1].id, 'incomingRecord'), bound.parameter_roles)

    def test_inline_literal_module_router_and_last_exported_handler_reach_actual_candidate(self): self.positive()
    def test_module_alias_shares_exact_constructor_identity(self): self.positive('module_alias')
    def test_lexical_require_alias_keeps_literal_module_identity(self): self.positive('require_alias')
    def test_unique_constructor_alias_keeps_module_member_provenance(self): self.positive('constructor_alias')
    def test_static_computed_member_is_still_exact(self): self.positive('static_computed')

    def test_middle_middleware_and_last_handler_roles_are_not_granted_to_wrapper(self):
        case, _, bound = self.positive()
        middleware, wrapper = case[2:4]
        self.assertEqual(bound.parameter_roles[bound.resolver.cell(middleware.id, 'envelope')][0], 'express.request')
        self.assertNotIn(bound.resolver.cell(middleware.id, 'continueStep'), bound.parameter_roles)
        self.assertFalse(any(cell.startswith(wrapper.id + '#') for cell in bound.parameter_roles))

    def test_constant_command_normal_case_has_bound_sink_but_no_input_token(self):
        case = shape(constant=True)
        rows, bound, engine, _ = analyze(case)
        self.assertEqual(rows, [])
        self.assertIn(case[-2].id, bound.calls)
        self.assertTrue(any(request.site == case[-2].id for _, request in engine.sinks.values()))

    def test_dynamic_module_is_not_stable_router_identity(self): self.guarded('dynamic_package')
    def test_dynamic_member_is_not_stable_router_identity(self): self.guarded('dynamic_member')
    def test_shadowed_require_cannot_obtain_router(self): self.guarded('shadow_require')
    def test_fake_package_named_after_api_cannot_self_report_constructor(self): self.guarded('fake_package')
    def test_same_named_ordinary_module_is_not_express(self): self.guarded('same_named_object')
    def test_project_local_package_is_not_assumed_external_express(self): self.guarded('local_package')
    def test_sibling_named_file_does_not_shadow_bare_package_import(self): self.positive('bare_sibling')
    def test_inline_constructor_prototype_write_is_not_ignored(self): self.guarded('inline_prototype_write')
    def test_second_module_alias_replacement_blocks_inline_constructor(self): self.guarded('module_alias_write')
    def test_constructor_alias_prototype_write_blocks_inline_identity(self): self.guarded('constructor_alias_write')
    def test_computed_module_member_write_blocks_all_exact_members(self): self.guarded('computed_package_write')
    def test_instance_route_member_replacement_blocks_role(self): self.guarded('instance_write')
    def test_other_file_alias_prototype_write_cannot_evade_module_identity(self): self.guarded('cross_file_prototype_write')
