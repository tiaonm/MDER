"""D157 rc2所有者词法帧纯检查：人工IR执行真实prepare，不等于源码解析验证。

旧纯例直接预填self.envs，绕过了本轮真实失败的模块初始化路径。这里从require
声明起执行prepare，并覆盖遮蔽/覆写/逃逸及跨文件所有者；不导入或执行目标JS。
"""
import json
from pathlib import Path
import unittest

from security_engine.experience_js.origins import Origins
from security_engine.experience_js.linker import Linker
from security_engine.experience_js.values import Value
from security_engine.experience_js_v3.flow import key
from security_engine.experience_js_v3_r2.flow import Project

ROOT = Path(__file__).resolve().parents[3]


class IR:
    """有界手工节点及原位，不声称空白占位原件被任何parser解析过。"""
    def __init__(self):
        self.offset = 8

    def node(self, node_type, **fields):
        self.offset += 2
        spans = [(self.offset, self.offset + 1)]
        def collect(value):
            if type(value) is dict and 'type' in value:
                spans.append((value['start_byte'], value['end_byte']))
            elif type(value) is list:
                for part in value:
                    collect(part)
        for value in fields.values():
            collect(value)
        return {'type': node_type, 'start_byte': min(a for a, _ in spans),
                'end_byte': max(b for _, b in spans), **fields}

    def ident(self, name):
        return self.node('Identifier', name=name)

    def literal(self, value):
        return self.node('Literal', value=value)

    def call(self, name, args=()):
        return self.node('CallExpression', callee=self.ident(name), arguments=list(args))

    def member(self, owner, name):
        return self.node('MemberExpression', object=owner, property=self.ident(name), computed=False)

    def variable(self, name, value, kind='const'):
        return self.node('VariableDeclaration', kind=kind,
            declarations=[self.node('VariableDeclarator', id=self.ident(name), init=value)])

    def expression(self, value):
        return self.node('ExpressionStatement', expression=value)

    def assign(self, name, value):
        target = self.ident(name) if type(name) is str else name
        return self.expression(self.node('AssignmentExpression', operator='=', left=target, right=value))

    def block(self, body):
        return self.node('BlockStatement', body=list(body))

    def function(self, name, params, body):
        return self.node('FunctionDeclaration', id=self.ident(name), params=[self.ident(x) for x in params],
                         body=self.block(body), generator=False, **{'async': False})

    def returned(self, value):
        return self.node('ReturnStatement', argument=value)

    def require(self, package):
        return self.call('require', [self.literal(package)])

    def factory(self, name='makeApp', params=(), prefix=()):
        return self.function(name, params, [*prefix, self.returned(self.call('express'))])


def make_project(bodies):
    files = {path: b'/* manually declared abstract IR: not parser evidence */\n' + b' ' * 16384 for path in bodies}
    trees = {path: {'type': 'Program', 'start_byte': 0, 'end_byte': len(files[path]),
                    'body': list(body), 'sourceType': 'script'} for path, body in bodies.items()}
    models = json.loads((ROOT / 'rules/javascript-request-flow/0.3.0-rc1/function-models.json').read_bytes())
    return Project(files, trees, Linker(files, trees), Origins(files), models)


def module(ir, tail=(), factory=None, binding_kind='const'):
    return [ir.variable('express', ir.require('express'), binding_kind), factory or ir.factory(), *tail]


class JSOwnerModuleLexicalPure(unittest.TestCase):
    def test_01_same_module_initializer_sees_prior_require_without_prefilled_environment(self):
        ir = IR(); p = make_project({'app.js': module(ir, [ir.variable('app', ir.call('makeApp'))])})
        self.assertTrue(p.prepare('app.js'))
        self.assertEqual(p.envs['app.js']['app'].kind, 'app')
        self.assertEqual(p.bridge.receipts[-1]['processing_state'], 'complete')
        self.assertEqual(p._module_frames, {})

    def test_02_initializer_cannot_read_future_require_or_restore_predeclaration(self):
        ir = IR(); p = make_project({'app.js': [ir.factory(), ir.variable('app', ir.call('makeApp')),
            ir.variable('express', ir.require('express'))]})
        p.prepare('app.js')
        self.assertEqual(p.envs['app.js']['app'].kind, 'unknown')
        self.assertEqual(p.envs['app.js']['express'].kind, 'api')

    def test_03_current_module_overwrite_is_not_repaired_from_previous_api(self):
        ir = IR(); p = make_project({'app.js': module(ir, [ir.assign('express', ir.literal('not_callable')),
            ir.variable('app', ir.call('makeApp'))], binding_kind='let')})
        p.prepare('app.js')
        self.assertEqual(p.envs['app.js']['express'].data, 'not_callable')
        self.assertEqual(p.envs['app.js']['app'].kind, 'unknown')

    def test_04_escaped_api_binding_remains_invalid_inside_factory(self):
        ir = IR(); p = make_project({'app.js': module(ir, [ir.expression(ir.call('opaque', [ir.ident('express')])),
            ir.variable('app', ir.call('makeApp'))])})
        p.prepare('app.js')
        self.assertIn(('api', 'express'), p.invalid)
        self.assertEqual(p.envs['app.js']['app'].kind, 'unknown')

    def test_05_factory_parameter_shadow_does_not_fall_back_to_module_api(self):
        ir = IR(); factory = ir.factory(params=['express'])
        p = make_project({'app.js': module(ir, [ir.variable('app', ir.call('makeApp', [ir.literal('not_callable')]))], factory)})
        p.prepare('app.js')
        self.assertEqual(p.envs['app.js']['app'].kind, 'unknown')

    def test_06_factory_local_shadow_does_not_fall_back_to_module_api(self):
        ir = IR(); factory = ir.factory(prefix=[ir.variable('express', ir.literal('local_not_callable'))])
        p = make_project({'app.js': module(ir, [ir.variable('app', ir.call('makeApp'))], factory)})
        p.prepare('app.js')
        self.assertEqual(p.envs['app.js']['app'].kind, 'unknown')

    def test_07_caller_parameter_is_not_the_callee_free_binding(self):
        ir = IR(); caller = ir.function('caller', ['express'], [ir.returned(ir.call('makeApp'))])
        p = make_project({'app.js': module(ir, [caller,
            ir.variable('app', ir.call('caller', [ir.literal('caller_not_callable')]))])})
        p.prepare('app.js')
        self.assertEqual(p.envs['app.js']['app'].kind, 'app')
        self.assertTrue(all(row['processing_state'] == 'complete' for row in p.bridge.receipts))

    def test_08_caller_local_is_not_the_callee_free_binding(self):
        ir = IR(); caller = ir.function('caller', [], [ir.variable('express', ir.literal('local_not_callable')),
            ir.returned(ir.call('makeApp'))])
        p = make_project({'app.js': module(ir, [caller, ir.variable('app', ir.call('caller'))])})
        p.prepare('app.js')
        self.assertEqual(p.envs['app.js']['app'].kind, 'app')

    def test_09_module_block_lexical_shadow_does_not_change_module_function_capture(self):
        ir = IR(); block = ir.block([ir.variable('express', ir.literal('block_not_callable')),
            ir.assign('result', ir.call('makeApp'))])
        p = make_project({'app.js': module(ir, [ir.variable('result', None, 'let'), block])})
        p.prepare('app.js')
        self.assertEqual(p.envs['app.js']['result'].kind, 'app')

    def test_10_module_block_var_reassignment_is_visible_to_module_function(self):
        ir = IR(); block = ir.block([ir.variable('express', ir.literal('var_not_callable'), 'var'),
            ir.assign('result', ir.call('makeApp'))])
        p = make_project({'app.js': module(ir, [ir.variable('result', None, 'var'), block], binding_kind='var')})
        p.prepare('app.js')
        self.assertEqual(p.envs['app.js']['result'].kind, 'unknown')
        self.assertEqual(p.envs['app.js']['express'].data, 'var_not_callable')

    def test_11_uncertain_overwrite_after_control_join_is_not_repaired(self):
        ir = IR(); branch = ir.node('IfStatement', test=ir.ident('unknown_condition'),
            consequent=ir.assign('express', ir.literal('not_callable')), alternate=None)
        p = make_project({'app.js': module(ir, [branch, ir.variable('app', ir.call('makeApp'))], binding_kind='let')})
        p.prepare('app.js')
        self.assertEqual(p.envs['app.js']['express'].kind, 'unknown')
        self.assertEqual(p.envs['app.js']['app'].kind, 'unknown')

    def test_12_nested_crossfile_owner_initialization_uses_its_own_live_require(self):
        ir = IR(); owner = module(ir, [ir.variable('ownApp', ir.call('makeApp')),
            ir.assign(ir.member(ir.ident('module'), 'exports'), ir.ident('ownApp'))])
        importer = [ir.variable('express', ir.literal('importer_not_callable')),
            ir.variable('app', ir.require('./owner'))]
        p = make_project({'entry.js': importer, 'owner.js': owner})
        self.assertTrue(p.prepare('entry.js'))
        self.assertEqual(p.envs['entry.js']['app'].kind, 'app')
        self.assertEqual(p.envs['owner.js']['ownApp'].kind, 'app')
        self.assertEqual(p._module_frames, {})

    def test_13_imported_factory_reads_owner_not_importer_local_name(self):
        ir = IR(); owner = module(ir, [ir.assign(ir.member(ir.ident('module'), 'exports'), ir.ident('makeApp'))])
        importer = [ir.variable('express', ir.literal('importer_not_callable')),
            ir.variable('factory', ir.require('./owner')), ir.variable('app', ir.call('factory'))]
        p = make_project({'entry.js': importer, 'owner.js': owner})
        p.prepare('entry.js')
        self.assertEqual(p.envs['entry.js']['app'].kind, 'app')
        self.assertEqual(p.envs['entry.js']['express'].data, 'importer_not_callable')

    def test_14_two_initializer_factory_calls_allocate_distinct_apps_and_bags(self):
        ir = IR(); p = make_project({'app.js': module(ir, [ir.variable('left', ir.call('makeApp')),
            ir.variable('right', ir.call('makeApp'))])})
        p.prepare('app.js'); left, right = (p.envs['app.js'][name] for name in ('left', 'right'))
        self.assertEqual((left.kind, right.kind), ('app', 'app'))
        self.assertNotEqual(left.data, right.data)
        self.assertNotEqual(p.heap.for_app(left).data, p.heap.for_app(right).data)

    def test_15_returned_app_member_is_real_independent_bag_not_parent_method(self):
        ir = IR(); p = make_project({'app.js': module(ir, [
            ir.variable('bag', ir.member(ir.call('makeApp'), 'locals')),
            ir.assign(ir.member(ir.ident('bag'), 'note'), ir.literal('Printed'))])})
        p.prepare('app.js'); bag = p.envs['app.js']['bag']
        self.assertEqual(bag.kind, 'framework_bag')
        self.assertEqual(p.heap.read(bag, 'note').data, 'Printed')
        self.assertFalse(any(kind == 'app' for kind, _ in p.invalid))

    def test_16_actual_left_app_escape_does_not_revoke_right_factory_instance(self):
        ir = IR(); left_bag = ir.member(ir.ident('left'), 'locals')
        p = make_project({'app.js': module(ir, [ir.variable('left', ir.call('makeApp')),
            ir.variable('right', ir.call('makeApp')), ir.assign(ir.member(left_bag, 'owner'), ir.ident('left')),
            ir.expression(ir.call('opaque', [ir.member(ir.ident('left'), 'locals')]))])})
        p.prepare('app.js'); left, right = (p.envs['app.js'][name] for name in ('left', 'right'))
        self.assertEqual(left.kind, 'unknown')
        self.assertEqual(right.kind, 'app')
        self.assertNotIn(('app', right.data), p.invalid)

    def test_17_returned_unsupported_closure_is_not_promoted_to_module_function(self):
        ir = IR(); nested = ir.node('ArrowFunctionExpression', params=[], body=ir.call('express'),
                                  generator=False, **{'async': False})
        maker = ir.function('makeClosure', [], [ir.returned(nested)])
        p = make_project({'app.js': module(ir, [maker, ir.variable('factory', ir.call('makeClosure')),
            ir.variable('app', ir.call('factory'))])})
        p.prepare('app.js')
        self.assertEqual(p.envs['app.js']['factory'].kind, 'unknown')
        self.assertEqual(p.envs['app.js']['app'].kind, 'unknown')
        self.assertTrue(any(row['reason'] == 'js_lexical_closure_context_unknown' for row in p.rows['app.js']['gaps']))

    def test_18_ambient_context_changes_with_owner_binding_and_invalid_identity(self):
        ir = IR(); p = make_project({'app.js': module(ir)})
        p.prepare('app.js'); p._lexical_call_owners.append('app.js')
        first = p._ambient_state_key()
        p.envs['app.js']['express'] = Value('constant', 'not_callable')
        second = p._ambient_state_key()
        p.invalid.add(('api', 'express'))
        third = p._ambient_state_key()
        self.assertNotEqual(first, second)
        self.assertNotEqual(second, third)
        p._lexical_call_owners.pop()

    def test_19_known_helper_free_write_does_not_restore_old_module_callable(self):
        ir = IR(); poison = ir.function('poison', [], [ir.assign('express', ir.literal('not_callable'))])
        p = make_project({'app.js': module(ir, [poison, ir.expression(ir.call('poison')),
            ir.variable('app', ir.call('makeApp'))], binding_kind='let')})
        p.prepare('app.js')
        self.assertEqual(p.envs['app.js']['express'].kind, 'unknown')
        self.assertEqual(p.envs['app.js']['app'].kind, 'unknown')
        self.assertTrue(any(row['reason'] == 'js_owner_module_free_write_unknown' for row in p.rows['app.js']['gaps']))

    def test_20_free_write_blocks_factory_later_in_the_same_helper_call(self):
        ir = IR(); poison = ir.function('poison', [], [ir.assign('express', ir.literal('not_callable')),
            ir.returned(ir.call('makeApp'))])
        p = make_project({'app.js': module(ir, [poison, ir.variable('app', ir.call('poison'))], binding_kind='let')})
        p.prepare('app.js')
        self.assertEqual(p.envs['app.js']['app'].kind, 'unknown')
        self.assertEqual(p.envs['app.js']['express'].kind, 'unknown')

    def test_21_helper_parameter_assignment_does_not_weaken_owner_module_binding(self):
        ir = IR(); caller = ir.function('caller', ['express'], [ir.assign('express', ir.literal('parameter_only')),
            ir.returned(ir.call('makeApp'))])
        p = make_project({'app.js': module(ir, [caller,
            ir.variable('app', ir.call('caller', [ir.literal('initial_parameter')]))])})
        p.prepare('app.js')
        self.assertEqual(p.envs['app.js']['app'].kind, 'app')
        self.assertEqual(p.envs['app.js']['express'].kind, 'api')

    def test_22_helper_block_local_assignment_does_not_weaken_owner_binding(self):
        ir = IR(); local = ir.block([ir.variable('express', ir.literal('block_value'), 'let'),
            ir.assign('express', ir.literal('local_only'))])
        caller = ir.function('caller', [], [local, ir.returned(ir.call('makeApp'))])
        p = make_project({'app.js': module(ir, [caller, ir.variable('app', ir.call('caller'))])})
        p.prepare('app.js')
        self.assertEqual(p.envs['app.js']['app'].kind, 'app')
        self.assertEqual(p.envs['app.js']['express'].kind, 'api')


if __name__ == '__main__':
    unittest.main()
