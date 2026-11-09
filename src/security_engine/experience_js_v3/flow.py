"""D157框架数据bag与路径堆隔离ESTree流分析：真实Express入口身份、三机制、跨文件E参数/返回。

仅消费内存原件及固定解析器AST；不require/import/执行目标JS。未支持语法、
循环、动态导入、对象逃逸与不透明调用均保原位缺口，不借变量名或项目名猜身份。
"""
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
import math
from pathlib import Path

from ..semantics.limits import Budget, Bounds
from ..semantics.ir import stable_id
from .bridge import JSBridge, BodyResult, FUNCTIONS, walk
from ..experience_js.values import Value, UNKNOWN, UNDEFINED, points, unknown as value_unknown, join as value_join, decorate, token
from ..experience_js_v2.effects import capture_effects, receiver_values
from .string_models import literal_regex, match_value, capture_value
from ..experience_js_v2.coverage import pending_instance_methods
from .heap import BagHeap, BAG_KIND, safe_key

RECIPE_ID = 'javascript-request-flow/0.3.0-rc1'


def _field_refs(value):
    """未知字段仍带may引用来源；只供逃逸追踪，不授予已知值或公共wire身份。"""
    data = value.data
    if value.kind == 'unknown' and type(data) is tuple:
        if len(data) == 3 and data[0] == 'framework_bag_field':
            return ((data[1], data[2], None),)
        if len(data) == 4 and data[0] == 'framework_bag_field':
            return ((data[1], data[2], data[3]),)
        if len(data) == 2 and data[0] == 'framework_bag_fields':
            return tuple((ref[0], ref[1], ref[2] if len(ref) == 3 else None) for ref in data[1])
    return ()


def _preserve_refs(result, values):
    if result.kind != 'unknown':
        return result
    # 根内Value可能带dict证据，不能用Python set/hash排序；私有token闭合编码有界。
    unique = {token(Value('framework_field_reference', ref)): ref
              for value in values for ref in _field_refs(value)}
    if len(unique) > 256:
        raise ValueError('js_field_reference_budget')
    refs = tuple(unique[key] for key in sorted(unique))
    return replace(result, data=('framework_bag_fields', refs)) if refs else result


def unknown(*values):
    return _preserve_refs(value_unknown(*values), values)


def join(left, right):
    return _preserve_refs(value_join(left, right), (left, right))


class FlowAbrupt(Exception):
    """只传递已闭合E边界的确定非正常完成；不是目标JavaScript异常对象。"""
    def __init__(self, value=UNKNOWN):
        self.value = value


def key(node):
    return str(node['start_byte']) + ':' + str(node['end_byte'])


def literal(node):
    return node.get('value') if type(node) is dict and node.get('type') == 'Literal' else None


def safe_text(value):
    return type(value) is str and not any(0xD800 <= ord(char) <= 0xDFFF for char in value)


def property_name(node):
    value = node.get('property', {})
    if not node.get('computed') and value.get('type') == 'Identifier':
        return value['name']
    if value.get('type') == 'Literal' and type(value.get('value')) in {str, int}:
        return str(value['value'])
    return None


def bindings(pattern):
    if not pattern:
        return set()
    typ = pattern.get('type')
    if typ == 'Identifier':
        return {pattern['name']}
    if typ == 'AssignmentPattern':
        return bindings(pattern['left'])
    if typ == 'RestElement':
        return bindings(pattern['argument'])
    if typ == 'ObjectPattern':
        return set().union(*(bindings(p.get('value', p.get('argument'))) for p in pattern.get('properties', ())))
    if typ == 'ArrayPattern':
        return set().union(*(bindings(p) for p in pattern.get('elements', ()) if p))
    return set()


class Project:
    """一次项目共享预算和真实E引擎；上层facade负责冻结recipe及解析器回执。"""
    def __init__(self, files, trees, linker, origins, models, budget=None, *, model_sha=None):
        self.files, self.trees, self.linker, self.origins, self.models = files, trees, linker, origins, models
        inventory = tuple((path, sha256(raw).hexdigest(), len(raw)) for path, raw in sorted(files.items()))
        self.budget = budget or Budget(Bounds(wall_ms=5000, files=128, file_bytes=262144,
            inventory_bytes=4 * 1024 * 1024, parse_work_bytes=4 * 1024 * 1024),
            initial_inventory=inventory, initial_parse_bytes=sum(len(files[p]) for p in trees))
        raw_model = (Path(__file__).resolve().parents[3] /
            'rules/javascript-request-flow/0.3.0-rc1/function-models.json').read_bytes()
        actual_sha = sha256(raw_model).hexdigest()
        if json.loads(raw_model) != models or model_sha is not None and model_sha != actual_sha:
            raise ValueError('js_function_model_binding_changed')
        self.model_sha = actual_sha
        self.rows = {path: {'schema': 'experience-source-review/1', 'recipe_id': RECIPE_ID,
            'path': path, 'source_sha256': sha256(files[path]).hexdigest(), 'candidates': [], 'gaps': [],
            'coverage_limitations': [], 'e_summary_evidence': [], 'source_execution': False,
            'security_confirmation': False} for path in trees}
        self.envs, self.exported, self.prepared, self.preparing = {}, {}, set(), set()
        self.blocked_modules = set()
        self.functions, self.parents, self.callbacks = {}, {}, []
        self.evidence, self.evidence_keys, self.gap_keys, self.candidate_keys = [], set(), set(), set()
        self.gap_events = 0
        self.semantic_gap_events, self.effect_events = 0, 0
        self.current, self.current_function, self.trace = None, None, ()
        self.called, self.call_count, self.steps, self.invalid = set(), 0, 0, set()
        self.visited_functions = set()
        count = 0
        def collect(path, node, parent=None):
            nonlocal count
            if type(node) is not dict:
                return
            if 'type' in node:
                count += 1
                if count > 200000:
                    raise ValueError('js_project_AST_limit')
            if node.get('type') in FUNCTIONS:
                identity = (path, key(node))
                self.functions[identity], self.parents[identity] = node, parent
                parent = identity
            for name, child in node.items():
                if name in {'loc', 'range'}:
                    continue
                if type(child) is dict:
                    collect(path, child, parent)
                elif type(child) is list:
                    for part in child:
                        if type(part) is dict:
                            collect(path, part, parent)
        for path, tree in trees.items():
            collect(path, tree)
        self.budget.graph(nodes=count)
        self.heap = BagHeap()
        self.bridge = JSBridge(origins, self.functions, self.budget,
                               ambient_state_key=self.heap.context_token)

    def point(self, node, role, path=None):
        return self.origins.point(path or self.current, node, role)

    def gap(self, reason, node, *, path=None, limitation=False):
        self.gap_events += 1
        # 不透明调用这一诊断本身不证明返回值受影响；真正可达写/未知值另有语义门。
        if reason not in {'js_unresolved_callable_or_effect', 'js_registered_middleware_request_effect_unknown',
                          'js_renderer_registered_execution_unknown', 'js_server_listener_registration_not_execution',
                          'js_server_listen_registration_not_execution'}:
            self.semantic_gap_events += 1
        path = path or self.current
        row = {**self.point(node, 'gap', path), 'reason': reason, 'review_required': True,
               'source_execution': False, 'security_confirmation': False}
        identity = json.dumps(row, sort_keys=True)
        if identity not in self.gap_keys:
            self.gap_keys.add(identity)
            self.rows[path]['coverage_limitations' if limitation else 'gaps'].append(row)

    def record(self, row):
        identity = json.dumps(row, sort_keys=True)
        if identity not in self.evidence_keys:
            if len(self.evidence) >= 4096:
                raise ValueError('js_cross_file_evidence_limit')
            self.evidence_keys.add(identity)
            self.evidence.append(row)

    def _function_value(self, node):
        identity = (self.current, key(node))
        if self.parents.get(identity) is not None:
            self.gap('js_lexical_closure_context_unknown', node)
            # 不能执行的闭包仍保静态节点身份，未知调用才有依据撤捕获写，不丢成裸unknown。
            return Value('closure', identity)
        return Value('function', identity)

    def _predeclare(self, body, env, parameters=(), *, block_scope=False):
        """函数级有限词法遮蔽；未知/TDZ不回退成require或模型API。"""
        declarations, names = [], set()
        for part in body:
            statement = part.get('declaration') if part.get('type') == 'ExportNamedDeclaration' else part
            if not statement:
                continue
            if statement.get('type') == 'FunctionDeclaration':
                name = (statement.get('id') or {}).get('name')
                if name:
                    declarations.append((name, statement))
            elif statement.get('type') == 'VariableDeclaration':
                for entry in statement.get('declarations', ()):
                    declared = bindings(entry.get('id'))
                    names.update(declared - env.keys() if block_scope and statement.get('kind') == 'var' else declared)
            elif statement.get('type') == 'ImportDeclaration':
                names.update(s['local']['name'] for s in statement.get('specifiers', ()))
        if not block_scope:
            # var在函数/模块内提升，但不越过内层函数；嵌套块不可借同名外层API。
            for statement in body:
                for part in walk(statement, descend_functions=False):
                    if part.get('type') == 'VariableDeclaration' and part.get('kind') == 'var':
                        names.update(set().union(*(bindings(entry.get('id')) for entry in part.get('declarations', ()))))
        for name in names - set(parameters):
            env[name] = UNKNOWN
        for name, node in declarations:
            env[name] = self._function_value(node) if sum(n == name for n, _ in declarations) == 1 else UNKNOWN

    def prepare(self, path):
        self.budget.poll(force=True)
        if path in self.blocked_modules:
            return False
        if path in self.prepared:
            return True
        if path in self.preparing or path not in self.trees:
            return False
        self.preparing.add(path)
        previous = self.current, self.current_function, self.trace
        self.current, self.current_function, self.trace = path, None, ()
        esm = path.endswith('.mjs') or any(part.get('type', '').startswith(('Import', 'Export'))
            for part in self.trees[path].get('body', ()))
        # ESM没有隐式CJS require/module/exports；AST可解析不等于目标运行时授这些能力。
        env = {} if esm else {'require': Value('cjs_require', path), 'module': Value('cjs_module', path),
                              'exports': Value('cjs_exports', path)}
        self.exported[path] = {}
        try:
            self._predeclare(self.trees[path].get('body', ()), env)
            self.envs[path] = env
            states = self._paths(self.trees[path].get('body', ()), env)
            active = [state for state, control, _, _, _ in states if control == 'normal']
            if not active:
                self.blocked_modules.add(path)
                self.invalid.add(('module', path))
                self.envs[path] = self._merge([state for state, _, _, _, _ in states])
                self.heap.restore(self.heap.join([heap for _, _, _, _, heap in states]))
                self.gap('js_module_has_no_normal_completion', self.trees[path])
                return False
            self.envs[path] = self._merge(active)
            self.heap.restore(self.heap.join([heap for _, control, _, _, heap in states if control == 'normal']))
            self.prepared.add(path)
            return True
        finally:
            self.preparing.remove(path)
            self.current, self.current_function, self.trace = previous

    def _import(self, specifier, imported, node):
        if not safe_text(specifier) or not safe_text(imported):
            self.gap('js_module_string_surrogate_or_shape_unknown', node)
            return UNKNOWN
        result = self.linker.resolve(self.current, specifier)
        point = self.point(node, 'static_import')
        target = result.get('path')
        status = result.get('status')
        reason = result.get('reason')
        row = {'kind': 'static_import', 'source_path': self.current,
            'source_sha256': sha256(self.files[self.current]).hexdigest(), 'module': specifier,
            'imported_symbol': imported, 'import_line': point['start_line'], 'target_path': target,
            'target_sha256': sha256(self.files[target]).hexdigest() if target in self.files else None,
            'status': 'resolved' if status in {'local_static', 'external_model'} else 'unknown',
            'reason': reason, 'evidence': [point], 'runtime_binding_proven': False}
        self.record(row)
        if status == 'external_model':
            root = specifier[5:] if specifier.startswith('node:') else specifier
            qualified = root if imported in {'*', 'default'} else root + '.' + imported
            return Value('api', qualified, trace=(point,))
        if status != 'local_static' or target not in self.trees:
            self.gap('js_import_' + str(reason or status or 'unknown'), node)
            return UNKNOWN
        if target in self.preparing:
            self.gap('js_import_cycle', node)
            return UNKNOWN
        if not self.prepare(target):
            if target in self.blocked_modules:
                # 已交依赖确无正常终态，require/import自身也不能正常返回；不只是UNKNOWN值。
                self.gap('js_dependency_initialization_abrupt', node)
                raise FlowAbrupt()
            self.gap('js_module_initialization_unclosed', node)
            return UNKNOWN
        if imported == '*':
            return Value('module', target, trace=(point,))
        return self.export_value(target, imported, node, (point,))

    def export_value(self, path, name, node, trace=()):
        if path in self.blocked_modules:
            self.gap('js_dependency_initialization_abrupt', node)
            raise FlowAbrupt()
        if ('module', path) in self.invalid:
            self.gap('js_export_after_escape_unknown', node)
            return UNKNOWN
        descriptor = self.linker.export(path, name)
        if descriptor.get('status') != 'static':
            self.gap('js_export_' + str(descriptor.get('reason') or 'identity_unknown'), node)
            return UNKNOWN
        if not self.prepare(path):
            if path in self.blocked_modules:
                self.gap('js_dependency_initialization_abrupt', node)
                raise FlowAbrupt()
            self.gap('js_module_initialization_unclosed', node)
            return UNKNOWN
        value = self.exported[path].get(name, UNKNOWN)
        if value.kind == 'unknown' and descriptor.get('local'):
            value = self.envs[path].get(descriptor['local'], UNKNOWN)
        if value.kind == 'unknown' and descriptor.get('kind') == 'reexport' and descriptor.get('target'):
            return self.export_value(descriptor['target'], descriptor.get('imported') or name, node, trace)
        if value.kind == 'unknown':
            self.gap('js_export_identity_unknown', node)
        return replace(value, trace=points(trace, value.trace))

    def _member(self, base, name, node):
        if base.kind == 'undefined' or base.kind == 'constant' and base.data is None:
            # JS的确定null/undefined索引没有正常值；尤其固定match无结果不能造method。
            self.gap('js_null_or_undefined_member_abrupt', node)
            raise FlowAbrupt()
        if name is None:
            self.gap('js_computed_member_unknown', node)
            return self.heap.read(base, name) if base.kind == BAG_KIND else unknown(base)
        identity = self._identity(base)
        backing = base.kind == 'container' and type(base.data) is tuple and len(base.data) == 3 and base.data[0] == 'request_field' and (
            'request', base.data[1]) in self.invalid
        if identity in self.invalid or backing:
            self.gap('js_receiver_after_escape_unknown', node)
            return unknown(base)
        if base.kind == BAG_KIND:
            if not safe_key(name):
                self.gap('js_framework_data_special_member_unknown', node)
                return self.heap.read(base, name)
            value = self.heap.read(base, name)
            if value.kind == 'unknown':
                self.gap('js_framework_data_field_unknown', node)
            return replace(value, trace=points(value.trace, base.trace,
                (self.point(node, 'framework_data_read'),)))
        if base.kind == 'app' and name == 'locals':
            value = self.heap.for_app(base)
            if value.kind == 'unknown':
                self.gap('js_framework_data_replaced_unknown', node)
            return value
        if base.kind == 'match_result':
            result = capture_value(base, int(name) if name.isdigit() else name,
                                   self.point(node, 'string_match_capture'))
            for reason in result.reasons:
                self.gap(reason, node)
            return result.value
        if base.kind == 'api':
            return Value('api', base.data + '.' + name, trace=base.trace)
        if base.kind == 'module':
            return self.export_value(base.data, name, node, base.trace)
        if base.kind == 'cjs_module' and name == 'exports':
            return Value('cjs_exports', base.data)
        if base.kind == 'cjs_exports':
            return self.exported.get(base.data, {}).get(name, UNKNOWN)
        if base.kind == 'request':
            if name in self.models['source']['fields']:
                return Value('container', ('request_field', base.data, name),
                    (self.point(node, 'rule_source'),), base.trace)
            self.gap('js_request_field_not_supported', node)
            return unknown(base)
        if base.kind == 'container':
            return Value('input', sources=points(base.sources, (self.point(node, 'rule_source'),)), trace=base.trace)
        if base.kind == 'object':
            return dict(base.data).get(name, UNDEFINED)
        if base.kind == 'array' and name.isdigit():
            return base.data[int(name)] if int(name) < len(base.data) else UNDEFINED
        if base.kind in {'app', 'connection', 'response'}:
            return Value('method', (base, name), trace=base.trace)
        return Value('method', (base, name), sources=base.sources, trace=base.trace)

    def expr(self, node, env, depth=0):
        self.steps += 1
        self.budget.poll()
        if depth > 64 or self.steps > 200000:
            raise ValueError('js_expression_budget')
        if not node:
            return UNDEFINED
        typ = node.get('type')
        sub = lambda child: self.expr(child, env, depth + 1)
        if typ == 'Literal':
            data = node.get('value')
            if node.get('regex'):
                result = literal_regex(node)
                for reason in result.reasons:
                    self.gap(reason, node)
                return result.value
            if node.get('unsupported_string_surrogate') or type(data) is str and not safe_text(data):
                self.gap('js_literal_surrogate_unknown', node)
                return UNKNOWN
            if node.get('regex') or type(data) not in {str, bool, int, float, type(None)} or type(data) is float and not math.isfinite(data):
                self.gap('js_literal_shape_unknown', node)
                return UNKNOWN
            return Value('constant', data)
        if typ == 'Identifier':
            return env.get(node['name'], UNDEFINED if node['name'] == 'undefined' else UNKNOWN)
        if typ in FUNCTIONS:
            return self._function_value(node)
        if typ == 'MemberExpression':
            base = sub(node['object'])
            if node.get('computed'):
                selected = sub(node['property'])
                name = str(selected.data) if selected.kind == 'constant' and type(selected.data) in {str, int} else None
            else:
                name = property_name(node)
            return self._member(base, name, node)
        if typ == 'ObjectExpression':
            entries = []
            for prop in node.get('properties', ()):
                if prop.get('type') != 'Property' or prop.get('kind', 'init') != 'init' or prop.get('method'):
                    self.gap('js_object_descriptor_or_spread_unknown', prop)
                    return UNKNOWN
                name = (prop.get('key') or {}).get('name') if not prop.get('computed') and prop.get('key', {}).get('type') == 'Identifier' else literal(prop.get('key', {}))
                if type(name) not in {str, int} or type(name) is str and not safe_text(name):
                    self.gap('js_object_key_unknown', prop)
                    return UNKNOWN
                entries.append((str(name), sub(prop.get('value'))))
            return Value('object', tuple(entries), points(*(v.sources for _, v in entries)))
        if typ == 'ArrayExpression':
            values = tuple(sub(child) for child in node.get('elements', ()))
            return Value('array', values, points(*(value.sources for value in values)))
        if typ in {'BinaryExpression', 'LogicalExpression'}:
            left = sub(node['left'])
            if typ == 'LogicalExpression':
                operator = node['operator']
                if operator == '??':
                    if left.kind == 'constant' and left.data is not None:
                        return left
                    if left.kind == 'undefined' or left.kind == 'constant' and left.data is None:
                        return sub(node['right'])
                elif left.kind == 'constant':
                    if operator == '&&' and not left.data or operator == '||' and bool(left.data):
                        return left
                    return sub(node['right'])
                # 右侧未必求值，赋值不能无条件覆盖左侧路径；未知副作用仍按may撤能力。
                untouched, changed = dict(env), dict(env)
                baseline = self.heap.snapshot()
                try:
                    right = self.expr(node['right'], changed, depth + 1)
                except FlowAbrupt:
                    # 右支确定throw时仍有未取右支的正常左支；不可中断整个未知短路。
                    self.heap.restore(baseline)
                    return left
                self.heap.restore(self.heap.join((baseline, self.heap.snapshot())))
                env.update(self._merge([untouched, changed]))
                return join(left, right)
            right = sub(node['right'])
            if node['operator'] == '+':
                if left.kind == right.kind == 'constant' and type(left.data) is type(right.data) and type(left.data) in {str, int, float}:
                    return Value('constant', left.data + right.data)
                source = points(left.sources, right.sources)
                if source and all(v.kind in {'constant', 'input'} for v in (left, right)):
                    return Value('input', sources=source, trace=points(left.trace, right.trace))
            if left.kind == right.kind == 'constant' and node['operator'] in {'===', '==', '!==', '!='}:
                def js_type(value):
                    return 'number' if type(value) in {int, float} else type(value).__name__
                same_type = js_type(left.data) == js_type(right.data)
                if node['operator'] in {'==', '!='} and not same_type:
                    # 不以Python严格相等冒充JS松等强制转换；分支继续保两种可能。
                    return UNKNOWN
                same = same_type and left.data == right.data
                return Value('constant', same if node['operator'] in {'===', '=='} else not same)
            return unknown(left, right)
        if typ == 'TemplateLiteral':
            values = [sub(item) for item in node.get('expressions', ())]
            quasis = [item.get('value', {}).get('cooked') for item in node.get('quasis', ())]
            if any(not safe_text(q) for q in quasis) or any(item.get('unsupported_string_surrogate') for item in node.get('quasis', ())):
                self.gap('js_template_surrogate_unknown', node)
                return unknown(*values)
            if all(v.kind == 'constant' and type(v.data) in {str, int, float, bool, type(None)} for v in values) and all(type(q) is str for q in quasis):
                def text(value):
                    return 'null' if value is None else 'true' if value is True else 'false' if value is False else str(value)
                return Value('constant', ''.join(q + (text(values[i].data) if i < len(values) else '') for i, q in enumerate(quasis)))
            if any(v.sources for v in values) and all(v.kind in {'constant', 'input'} for v in values):
                return Value('input', sources=points(*(v.sources for v in values)), trace=points(*(v.trace for v in values)))
            return unknown(*values)
        if typ == 'ConditionalExpression':
            test = sub(node['test'])
            if test.kind == 'constant':
                return sub(node['consequent'] if test.data else node['alternate'])
            first, second = dict(env), dict(env)
            normal, baseline = [], self.heap.snapshot()
            for expression, local in ((node['consequent'], first), (node['alternate'], second)):
                self.heap.restore(baseline)
                try:
                    value = self.expr(expression, local, depth + 1)
                    normal.append((value, local, self.heap.snapshot()))
                except FlowAbrupt:
                    pass
            if not normal:
                raise FlowAbrupt()
            self.heap.restore(self.heap.join([heap for _, _, heap in normal]))
            env.update(self._merge([local for _, local, _ in normal]))
            return normal[0][0] if len(normal) == 1 else join(normal[0][0], normal[1][0])
        if typ == 'UnaryExpression':
            if node['operator'] == 'delete' and node.get('argument', {}).get('type') == 'MemberExpression':
                target = node['argument']
                owner = sub(target['object'])
                if target.get('computed'):
                    selected = sub(target['property'])
                    name = str(selected.data) if selected.kind == 'constant' and type(selected.data) in {str, int} else None
                else:
                    name = property_name(target)
                self.gap('js_member_delete_effect_unknown', node)
                if owner.kind == 'app' and name == 'locals':
                    self._havoc(self.heap.poison_for_app(owner), env, node)
                else:
                    self._havoc([owner], env, node)
                return UNKNOWN
            value = sub(node['argument'])
            if node['operator'] == '!' and value.kind == 'constant':
                return Value('constant', not value.data)
            return unknown(value)
        if typ == 'AssignmentExpression':
            value = sub(node['right'])
            if node['operator'] != '=':
                value = unknown(sub(node['left']), value)
                self.gap('js_compound_assignment_unknown', node)
            self.assign(node['left'], value, env)
            return value
        if typ == 'CallExpression':
            # Member callee必须只求值一次；bag未知函数的this也是可达实参，不能丢掉。
            target = node['callee']
            receiver = None
            if target.get('type') == 'MemberExpression':
                receiver = sub(target['object'])
                if target.get('computed'):
                    selected = sub(target['property'])
                    name = str(selected.data) if selected.kind == 'constant' and type(selected.data) in {str, int} else None
                else:
                    name = property_name(target)
                callee = self._member(receiver, name, target)
            else:
                callee = sub(target)
            args = [sub(arg.get('argument') if arg.get('type') == 'SpreadElement' else arg) for arg in node.get('arguments', ())]
            spread = any(arg.get('type') == 'SpreadElement' for arg in node.get('arguments', ()))
            if receiver is not None and receiver.kind == BAG_KIND:
                self.gap('js_framework_data_callable_effect_unknown', node)
                self._havoc([receiver, callee, *args], env, node)
                return unknown(callee, *args)
            return self.call(node, callee, args, env, spread)
        if typ == 'SequenceExpression':
            value = UNDEFINED
            for child in node.get('expressions', ()):
                value = sub(child)
            return value
        self.gap('js_expression_' + str(typ or 'missing') + '_unknown', node)
        # 未支持表达式不把内部任意call运行一遍伪装成真实执行路径。
        values = [env.get(part['name'], UNKNOWN) for part in walk(node) if part.get('type') == 'Identifier']
        self._havoc([*values, *(value for value in env.values() if value.kind in {
            'api', 'cjs_require', 'module', 'cjs_module', 'cjs_exports', 'app', 'connection', 'request', 'container', 'object', 'array', BAG_KIND})], env, node)
        return unknown(*values)

    def _identity(self, value):
        if value.kind == 'cjs_require':
            # require是各模块局部包装参数，不能用全局('api','require')污染别的模块。
            return 'cjs_require', value.data
        if value.kind in {'cjs_module', 'cjs_exports'}:
            return 'module', value.data
        if value.kind in {'api', 'module', 'app', 'connection', 'request', 'container'}:
            return value.kind, value.data
        if value.kind in {'object', 'array', 'server'}:
            return value.kind, token(value)
        return None

    def _capture_references(self, function, captures):
        """有限自由引用/使用形状；return app也可逃逸，但app.locals不等于app引用。

        参数、局部声明和块遮蔽排除外层同名；静态单字面配置读取不授予this逃逸。
        不执行闭包，只给未知调用可触及的真实根。复杂关系宁保app根而不猜纯读。
        """
        references, population = {}, [0]
        def children(node):
            for field, child in node.items():
                if field in {'loc', 'range'}:
                    continue
                if type(child) is dict and 'type' in child:
                    yield field, child
                elif type(child) is list:
                    for part in child:
                        if type(part) is dict and 'type' in part:
                            yield field, part
        def declared(body):
            result = set()
            for part in body:
                if part.get('type') == 'VariableDeclaration':
                    for entry in part.get('declarations', ()):
                        result.update(bindings(entry.get('id')))
                elif part.get('type') == 'FunctionDeclaration' and part.get('id'):
                    result.add(part['id']['name'])
            return result
        def visit(node, bound, parents=()):
            population[0] += 1
            if population[0] > 200000:
                raise ValueError('js_callback_reference_budget')
            typ = node.get('type')
            if typ in FUNCTIONS:
                local = set().union(*(bindings(p) for p in node.get('params', ())))
                if node.get('id'):
                    local.add(node['id']['name'])
                body = node.get('body', {})
                local.update(declared(body.get('body', ())))
                for part in walk(body, descend_functions=False):
                    if part.get('type') == 'VariableDeclaration' and part.get('kind') == 'var':
                        for entry in part.get('declarations', ()):
                            local.update(bindings(entry.get('id')))
                visit(body, bound | local, (node, *parents))
                # 默认参数也可能交出自由对象；只读扫描，不当已运行初始化。
                for parameter in node.get('params', ()):
                    if parameter.get('type') == 'AssignmentPattern':
                        visit(parameter['right'], bound | local, (parameter, node, *parents))
                return
            if typ == 'BlockStatement':
                bound = bound | declared(node.get('body', ()))
            if typ == 'CallExpression':
                target, args = node.get('callee', {}), node.get('arguments', ())
                owner = target.get('object', {})
                name = owner.get('name')
                if (target.get('type') == 'MemberExpression' and not target.get('computed') and
                    not target.get('optional') and owner.get('type') == 'Identifier' and name not in bound and
                    captures.get(name, UNKNOWN).kind == 'app' and property_name(target) in {'get', 'set'} and
                    len(args) == 1 and args[0].get('type') == 'Literal' and type(args[0].get('value')) is str):
                    return
            if typ == 'Identifier' and node['name'] not in bound:
                parent = parents[0] if parents else {}
                # 静态属性名不是变量引用。
                if (parent.get('type') == 'MemberExpression' and parent.get('property') is node and not parent.get('computed') or
                    parent.get('type') == 'Property' and parent.get('key') is node and not parent.get('computed') and parent.get('value') is not node):
                    return
                mode = 'value'
                if (parent.get('type') == 'MemberExpression' and parent.get('object') is node and
                    property_name(parent) == 'locals'):
                    outer = parents[1] if len(parents) > 1 else {}
                    replacing = (outer.get('type') == 'AssignmentExpression' and outer.get('left') is parent or
                        outer.get('type') == 'UpdateExpression' and outer.get('argument') is parent or
                        outer.get('type') == 'UnaryExpression' and outer.get('operator') == 'delete' and outer.get('argument') is parent)
                    if not replacing:
                        mode = 'bag'
                references.setdefault(node['name'], set()).add(mode)
                return
            for field, child in children(node):
                # 声明/参数模式已纳bound；不把名字自身当自由读取。
                if (typ == 'VariableDeclarator' and field == 'id' or
                    typ in FUNCTIONS and field in {'id', 'params'}):
                    continue
                visit(child, bound, (node, *parents))
        visit(function, set())
        return references

    def _havoc(self, values, env, node):
        """只撤可达的receiver/实参/容器及回调捕获写；不凭外部调用推断全env可写。

        invalid持久保护早已保存的别名；环境绑定也变unknown，后续不能凭名字恢复。
        对未执行的闭包只做有限静态写集合，不能把声明当已经运行的结果。
        """
        pending, seen = list(values), set()
        while pending:
            self.budget.poll()
            value = pending.pop()
            if not isinstance(value, Value):
                continue
            marker = token(value)
            if marker in seen:
                continue
            seen.add(marker)
            if len(seen) > 4096:
                raise ValueError('js_reachable_effect_budget')
            pending.extend(receiver_values(value))
            for bag_id, field, roots in _field_refs(value):
                # 已读取别名自持当时may根，后续强写原槽不能抹掉先前已逃出的引用。
                pending.extend(self.heap.field_reachable(Value(BAG_KIND, bag_id), field)
                               if roots is None else roots)
            if value.kind == BAG_KIND:
                # 来源owner不是目标JS字段，不能从纯bag逃逸反向撤销app。
                pending.extend(self.heap.invalidate(value))
                self.effect_events += 1
                continue
            if value.kind == 'app':
                pending.extend(self.heap.poison_for_app(value))
            if value.kind in {'function', 'closure'}:
                target = value.data
                function = self.functions.get(target)
                if function is not None:
                    captures = env if target[0] == self.current else self.envs.get(target[0], {})
                    app_names = {name for name, bound in captures.items() if bound.kind == 'app'
                                 and self._identity(bound) not in self.invalid}
                    written, exposed = capture_effects(function, readonly_app_names=app_names)
                    references = self._capture_references(function, captures)
                    for name in sorted(written | exposed | references.keys()):
                        captured = captures.get(name, UNKNOWN)
                        if captured.kind == 'app' and name not in written and references.get(name) == {'bag'}:
                            pending.append(self.heap.for_app(captured))
                        elif captured.kind == 'app' and name not in written and name not in references:
                            # 只出现受限配置读取的app无可达写；旧effects也应忽略它。
                            continue
                        else:
                            pending.append(captured)
                        if name in written:
                            captures[name] = unknown(captured)
                            if target[0] in self.envs:
                                self.envs[target[0]][name] = unknown(captured)
                    if written or exposed or references:
                        self.gap('js_callback_capture_effect_unknown', node)
            identity = self._identity(value)
            if identity is not None:
                if identity not in self.invalid:
                    self.effect_events += 1
                self.invalid.add(identity)
            if value.kind in {'api', 'cjs_require', 'module', 'cjs_module', 'cjs_exports', 'app', 'connection', 'request'}:
                self.invalid.add((value.kind, value.data))
                for name, alias in list(env.items()):
                    if alias.kind == value.kind and alias.data == value.data:
                        env[name] = unknown(alias)
            elif value.kind in {'object', 'array', 'container', 'server'}:
                for name, alias in list(env.items()):
                    if alias == value:
                        env[name] = unknown(alias)

    def _express_configuration(self, node, base, method, args, env):
        """受限Express登记模型：保静态app身份，不声称middleware/renderer无副作用。

        注册库方法本身不会把调用者词法require/exports重赋值；实参对象或闭包若
        可达app/exports/request则仍沿_havoc撤销，不把配置方法变成任意免副作用门。
        """
        methods = self.models.get('effects', {}).get('express_app_methods', ())
        if method not in methods:
            return None
        if method == 'set' and len(args) == 1 and args[0].kind == 'constant' and type(args[0].data) is str:
            return UNKNOWN
        if method in {'set', 'engine'}:
            if len(args) != 2 or args[0].kind != 'constant' or type(args[0].data) is not str:
                self.gap('js_express_configuration_shape_unknown', node)
                self._havoc([base, *args], env, node)
                return UNKNOWN
            self._havoc(args[1:], env, node)
            if method == 'engine':
                self.gap('js_renderer_registered_execution_unknown', node, limitation=True)
        elif method in {'enable', 'disable'}:
            if len(args) != 1 or args[0].kind != 'constant' or type(args[0].data) is not str:
                self.gap('js_express_configuration_shape_unknown', node)
                self._havoc([base, *args], env, node)
                return UNKNOWN
        elif method == 'use':
            if not args:
                self.gap('js_express_middleware_shape_unknown', node)
                return UNKNOWN
            # use仅登记，不执行handler；未知middleware改变request的可能性明示保留。
            self._havoc(args, env, node)
            self.gap('js_registered_middleware_request_effect_unknown', node, limitation=True)
        return unknown(base) if self._identity(base) in self.invalid else base

    def _server_listen(self, node, base, args, env):
        """有限Node监听登记；不产生HTTP出站或request来源，不执行回调/网络。

        仅port[,host][,callback]形状；可未知port只保配置限制，其他overload保unknown。
        已知回调的真实捕获写继续撤销；已证app单字面配置get是读取，不传出app对象。
        """
        setting = self.models.get('effects', {}).get('http_server_registration', {})
        if 'listen' not in setting.get('server_methods', ()):
            return None
        valid = 1 <= len(args) <= 3
        if valid:
            port = args[0]
            valid = (port.kind == 'unknown' or port.kind == 'constant' and
                     (type(port.data) is int and 0 <= port.data <= 65535 or
                      type(port.data) is str and port.data.isdigit() and len(port.data) <= 5 and int(port.data) <= 65535))
        callback = None
        if len(args) == 2:
            if args[1].kind in {'function', 'closure'}:
                callback = args[1]
            else:
                valid = valid and args[1].kind == 'constant' and type(args[1].data) is str
        elif len(args) == 3:
            valid = valid and args[1].kind == 'constant' and type(args[1].data) is str and args[2].kind in {'function', 'closure'}
            callback = args[2]
        if not valid:
            self.gap('js_server_listen_overload_unknown', node)
            self._havoc([base, *args], env, node)
            return UNKNOWN
        if callback is not None:
            self._havoc([callback], env, node)
        self.gap('js_server_listen_registration_not_execution', node, limitation=True)
        return unknown(base) if self._identity(base) in self.invalid else base

    def call(self, node, callee, args, env, spread):
        # JS直接eval可能写调用者词法单元；不是普通无关库调用，继续整作用域保守拒。
        if node.get('callee', {}).get('type') == 'Identifier' and node['callee'].get('name') == 'eval':
            self.gap('js_dynamic_evaluation_effect_unknown', node)
            self._havoc(list(env.values()), env, node)
            return unknown(*args)
        if callee.kind == 'api' and (self._identity(callee) in self.invalid or
                ('api', str(callee.data).split('.')[0]) in self.invalid):
            self.gap('js_api_after_escape_unknown', node)
            return unknown(callee, *args)
        if callee.kind == 'cjs_require':
            if callee.data != self.current or self._identity(callee) in self.invalid:
                self.gap('js_require_binding_after_escape_unknown', node)
                return unknown(callee, *args)
            if spread or len(args) != 1 or args[0].kind != 'constant' or type(args[0].data) is not str:
                self.gap('js_dynamic_require_unknown', node)
                return unknown(*args)
            value = self._import(args[0].data, '*', node)
            if value.kind == 'module':
                descriptor = self.linker.export(value.data, 'default')
                if descriptor.get('status') == 'static':
                    default = self.export_value(value.data, 'default', node, value.trace)
                    if default.kind != 'unknown':
                        return default
            return value
        if spread:
            self.gap('js_spread_call_arguments_unknown', node)
            self._havoc(args, env, node)
            return unknown(*args)
        if callee.kind == 'api':
            name = callee.data
            if ('api', name.split('.')[0]) in self.invalid:
                self.gap('js_api_after_escape_unknown', node)
                return unknown(*args)
            if name in {'express', 'express.Router'} and not args:
                # 同工厂的两个真实静态调用点不能共享must-instance；不按变量名分配。
                return Value('app', stable_id('express-instance', self.current, key(node),
                    tuple(site for _, site in self.bridge.frames)), trace=callee.trace)
            server_model = self.models.get('effects', {}).get('http_server_registration', {})
            if name in {module + '.' + server_model.get('factory', '') for module in server_model.get('modules', ())}:
                if len(args) == 1 and args[0].kind == 'app' and self._identity(args[0]) not in self.invalid:
                    self.gap('js_server_listener_registration_not_execution', node, limitation=True)
                    return Value('server', (args[0], stable_id('node-server', self.current, key(node))),
                                 trace=points(callee.trace, args[0].trace))
                self.gap('js_server_listener_shape_unknown', node)
                self._havoc(args, env, node)
                return unknown(*args)
            if name in {'mysql.createConnection', 'mysql2.createConnection'}:
                return Value('connection', (name.split('.')[0], stable_id('mysql-instance', self.current, key(node))), trace=callee.trace)
            # SQL模型名字不能凭模块成员链铸接收者；必须走下方已证connection.query。
            if name in self.models['sinks'] and self.models['sinks'][name]['mechanism'] in {'command', 'outbound'}:
                self.sink(node, name, args, callee.trace)
                return UNKNOWN
            if name == 'child_process.execFile':
                return UNKNOWN
        if callee.kind == 'method':
            base, method = callee.data
            if self._identity(base) in self.invalid:
                self.gap('js_receiver_after_argument_effect_unknown', node)
                return unknown(base, *args)
            if node.get('callee', {}).get('type') != 'MemberExpression':
                self.gap('js_method_receiver_lost', node)
                return unknown(*args, base)
            if base.kind == 'server' and method == 'listen':
                listened = self._server_listen(node, base, args, env)
                if listened is not None:
                    return listened
            if method == 'match' and 'String.match' in self.models.get('propagators', {}):
                result = match_value(base, args[0] if len(args) == 1 else UNKNOWN,
                                     self.point(node, 'string_match_success_branch'))
                for reason in result.reasons:
                    self.gap(reason, node)
                return result.value
            if base.kind == 'app':
                configured = self._express_configuration(node, base, method, args, env)
                if configured is not None:
                    return configured
                if method == 'get' and len(args) == 1:
                    # Express配置读取不是路由登记，也不把app对象误当配置标量返回。
                    return UNKNOWN
            if base.kind == 'app' and method in self.models['source']['route_methods']:
                for value in args[1:]:
                    if value.kind == 'function':
                        entry = (value.data, self.point(node, 'express_route'), points(base.trace, value.trace), base.data, node)
                        if entry not in self.callbacks:
                            self.callbacks.append(entry)
                    else:
                        self.gap('js_route_callback_unknown', node)
                return base
            if base.kind == 'connection' and method == 'query':
                self.sink(node, base.data[0] + '.connection.query', args, base.trace)
                return UNKNOWN
            if base.kind == 'response' and method in {'send', 'json', 'end', 'status', 'redirect', 'render'}:
                return base if method == 'status' else UNKNOWN
        if callee.kind == 'function':
            return self.invoke(callee, node, args)
        self.gap('js_unresolved_callable_or_effect', node)
        # 不相关不透明库调用不能凭空写调用者词法绑定；实际receiver和可达实参仍撤。
        self._havoc([callee, *args], env, node)
        return unknown(callee, *args)

    def sink(self, node, model_id, args, trace):
        specification = self.models['sinks'][model_id]
        index = specification['argument']
        if index >= len(args):
            self.gap('js_sink_argument_missing', node)
            return
        value = args[index]
        if value.kind == 'constant' and type(value.data) is str:
            return
        if value.kind != 'input' or not value.sources:
            self.gap('js_sink_input_origin_or_shape_unknown', node)
            return
        point = self.point(node, 'rule_sink')
        argument = node.get('arguments', ())[index]
        evidence = points(value.sources, value.trace, self.trace, trace, (self.point(argument, 'sink_argument'),))
        # 平台反馈最多8源引用；真实链超界不能裁掉关键文件制造假闭合。
        if len({item['path'] for item in evidence}) > 8:
            self.gap('js_evidence_source_population', node)
            return
        identity = (self.current, point['start_byte'], model_id)
        if identity in self.candidate_keys:
            return
        self.candidate_keys.add(identity)
        self.rows[self.current]['candidates'].append({**point, 'recipe_id': RECIPE_ID,
            'model_id': model_id, 'model_sha256': self.model_sha, 'destination': model_id,
            'mechanism': specification['mechanism'], 'classification': 'candidate_only',
            'review_required': True, 'source_execution': False, 'security_confirmation': False,
            'evidence': list(evidence), 'conditions': [
                '仅获准原件中的静态模块/Express注册及正常完成分支；实际部署、路由可达和库版本未运行验证。',
                '精确模块/接收者条件下请求数据影响结构性参数；候选不是已确认漏洞，需独立审查。',
                'SQL绑定参数只与固定query结构对照，execFile仅不属shell文本模型，不宣称其他问题安全。']})
        if any(item['role'] == 'string_match_success_branch' for item in evidence):
            self.rows[self.current]['candidates'][-1]['conditions'].append(
                'String.match捕获仅传播可能成功分支；无匹配返回null/后续异常分支未被证明不存在。')

    def assign(self, target, value, env):
        typ = target.get('type')
        if typ == 'Identifier':
            env[target['name']] = value
            return
        if typ == 'AssignmentPattern':
            selected = self.expr(target['right'], env) if value.kind == 'undefined' else value
            self.assign(target['left'], selected, env)
            return
        if typ == 'ObjectPattern':
            for prop in target.get('properties', ()):
                if prop.get('type') != 'Property' or prop.get('computed'):
                    self.gap('js_destructuring_pattern_unknown', prop)
                    for name in bindings(prop):
                        env[name] = UNKNOWN
                    continue
                name = (prop.get('key') or {}).get('name') or literal(prop.get('key', {}))
                self.assign(prop['value'], self._member(value, str(name), prop), env)
            return
        if typ == 'ArrayPattern':
            for index, entry in enumerate(target.get('elements', ())):
                if entry:
                    selected = value.data[index] if value.kind == 'array' and index < len(value.data) else UNKNOWN
                    self.assign(entry, selected, env)
            return
        if typ == 'MemberExpression':
            owner = self.expr(target['object'], env)
            if target.get('computed'):
                selected = self.expr(target['property'], env)
                name = str(selected.data) if selected.kind == 'constant' and type(selected.data) in {str, int} else None
            else:
                name = property_name(target)
            if owner.kind == BAG_KIND:
                if not self.heap.write(owner, name, value):
                    self.gap('js_framework_data_write_unknown', target)
                    self._havoc([owner, value], env, target)
                return
            if owner.kind == 'app' and name == 'locals':
                # 替换/访问器可能性不等于一次正常字段写；旧alias也不可恢复旧known bag。
                roots = self.heap.poison_for_app(owner)
                self.gap('js_framework_data_replacement_unknown', target)
                self._havoc([*roots, value], env, target)
                return
            if owner.kind == 'cjs_module' and name == 'exports':
                self.exported[owner.data]['default'] = value
                if value.kind == 'object':
                    self.exported[owner.data].update(dict(value.data))
                return
            if owner.kind == 'cjs_exports' and name is not None:
                self.exported[owner.data][name] = value
                return
            self.gap('js_member_write_effect_unknown', target)
            self._havoc([owner], env, target)
            return
        self.gap('js_assignment_pattern_unknown', target)
        for name in bindings(target):
            env[name] = unknown(value)

    def _merge(self, states):
        if not states:
            return {}
        env = dict(states[0])
        for other in states[1:]:
            env = {name: join(env.get(name, UNKNOWN), other.get(name, UNKNOWN)) for name in env.keys() | other.keys()}
        return env

    def _heap_join(self, snapshots):
        """路径已超32时仍覆盖所有may根，不可裁成前32条伪造闭合。"""
        snapshots = list(snapshots)
        while len(snapshots) > 32:
            snapshots = [self.heap.join(snapshots[index:index + 32])
                         for index in range(0, len(snapshots), 32)]
        return self.heap.join(snapshots)

    def _paths(self, body, env):
        # 每条控制路径持自己的堆；第二条路径绝不能继承第一条的最后字段值。
        paths = [(dict(env), 'normal', UNDEFINED, (), self.heap.snapshot())]
        for node in body:
            next_paths = []
            for local, control, value, returns, heap in paths:
                if control != 'normal':
                    next_paths.append((local, control, value, returns, heap))
                else:
                    self.heap.restore(heap)
                    next_paths.extend(self.statement(node, local))
            paths = next_paths
            normals = [part for part in paths if part[1] == 'normal']
            if len(normals) > 1:
                # 后续语句消费控制合流；未赋值/未知分支不能被另一支input补成确定来源。
                normal_heap = self._heap_join([part[4] for part in normals])
                paths = [part for part in paths if part[1] != 'normal'] + [(
                    self._merge([part[0] for part in normals]), 'normal', UNDEFINED, (), normal_heap)]
            if len(paths) > 32:
                self.gap('js_control_path_budget', node)
                merged = self._heap_join([heap for _, _, _, _, heap in paths])
                self.heap.restore(merged)
                return [(self._merge([state for state, _, _, _, _ in paths]), 'normal', UNKNOWN, (), merged)]
        self.heap.restore(self.heap.join([heap for _, _, _, _, heap in paths]))
        return paths

    def statement(self, node, env):
        try:
            return self._statement(node, env)
        except FlowAbrupt as abrupt:
            return [(env, 'throw', abrupt.value, (), self.heap.snapshot())]

    def _statement(self, node, env):
        self.budget.poll()
        typ = node.get('type')
        if typ == 'BlockStatement':
            body = node.get('body', ())
            local = dict(env)
            lexical = set()
            for statement in body:
                if statement.get('type') == 'VariableDeclaration' and statement.get('kind') in {'let', 'const'}:
                    lexical.update(set().union(*(bindings(entry.get('id')) for entry in statement.get('declarations', ()))))
                elif statement.get('type') == 'FunctionDeclaration' and statement.get('id'):
                    lexical.add(statement['id']['name'])
            self._predeclare(body, local, block_scope=True)
            result = []
            for state, control, value, returns, heap in self._paths(body, local):
                outside = dict(env)
                outside.update({name: bound for name, bound in state.items() if name not in lexical})
                result.append((outside, control, value, returns, heap))
            return result
        if typ == 'ExpressionStatement':
            self.expr(node.get('expression'), env)
        elif typ == 'VariableDeclaration':
            for entry in node.get('declarations', ()):
                if node.get('kind') == 'var' and entry.get('init') is None:
                    continue
                value = self.expr(entry.get('init'), env)
                self.assign(entry['id'], value, env)
        elif typ == 'FunctionDeclaration':
            if node.get('id'):
                env[node['id']['name']] = self._function_value(node)
        elif typ == 'ReturnStatement':
            value = self.expr(node.get('argument'), env)
            return [(env, 'return', value, (self.point(node, 'local_function_return'),), self.heap.snapshot())]
        elif typ == 'ThrowStatement':
            value = self.expr(node.get('argument'), env)
            return [(env, 'throw', value, (), self.heap.snapshot())]
        elif typ == 'IfStatement':
            test = self.expr(node['test'], env)
            if test.kind == 'constant':
                branch = node.get('consequent') if test.data else node.get('alternate')
                return self.statement(branch, env) if branch else [(env, 'normal', UNDEFINED, (), self.heap.snapshot())]
            baseline = self.heap.snapshot()
            first = self.statement(node['consequent'], dict(env))
            self.heap.restore(baseline)
            second = self.statement(node['alternate'], dict(env)) if node.get('alternate') else [(dict(env), 'normal', UNDEFINED, (), baseline)]
            self.heap.restore(self.heap.join([heap for _, _, _, _, heap in first + second]))
            return first + second
        elif typ == 'ImportDeclaration':
            specifier = literal(node.get('source', {}))
            if type(specifier) is not str:
                self.gap('js_dynamic_import_unknown', node)
            else:
                for spec in node.get('specifiers', ()):
                    imported = '*' if spec['type'] == 'ImportNamespaceSpecifier' else 'default' if spec['type'] == 'ImportDefaultSpecifier' else spec['imported'].get('name', spec['imported'].get('value'))
                    env[spec['local']['name']] = self._import(specifier, imported, node)
                if not node.get('specifiers'):
                    self._import(specifier, '*', node)
        elif typ == 'ExportNamedDeclaration':
            if node.get('declaration'):
                self.statement(node['declaration'], env)
                declaration = node['declaration']
                names = bindings(declaration.get('id')) if declaration.get('type') == 'FunctionDeclaration' else set().union(*(bindings(d['id']) for d in declaration.get('declarations', ())))
                for name in names:
                    self.exported[self.current][name] = env.get(name, UNKNOWN)
            for spec in node.get('specifiers', ()):
                local = spec['local'].get('name', spec['local'].get('value'))
                name = spec['exported'].get('name', spec['exported'].get('value'))
                self.exported[self.current][name] = self._import(literal(node['source']), local, node) if node.get('source') else env.get(local, UNKNOWN)
        elif typ == 'ExportDefaultDeclaration':
            declaration = node['declaration']
            self.exported[self.current]['default'] = self.expr(declaration, env)
        elif typ in {'EmptyStatement'}:
            pass
        else:
            self.gap('js_statement_' + str(typ or 'missing') + '_unknown', node)
            # 未解释控制块可能写成员或逃逸对象；不能只杀Identifier后沿旧API继续。
            self._havoc([value for value in env.values() if value.kind in {
                'api', 'cjs_require', 'module', 'cjs_module', 'cjs_exports', 'app', 'connection', 'request', 'container', 'object', 'array', BAG_KIND}], env, node)
            for part in walk(node, descend_functions=False):
                if part.get('type') in {'VariableDeclarator', 'AssignmentExpression'}:
                    for name in bindings(part.get('id') or part.get('left')):
                        env[name] = UNKNOWN
        return [(env, 'normal', UNDEFINED, (), self.heap.snapshot())]

    def invoke(self, callee, call, args):
        self.call_count += 1
        if self.call_count > 256:
            self.gap('js_function_call_population', call)
            return unknown(*args)
        target = callee.data
        node = self.functions.get(target)
        if node is None:
            self.gap('js_function_not_admitted', call)
            return unknown(*args)
        self.called.add(target)
        caller_path, caller_fn, previous_trace = self.current, self.current_function, self.trace
        call_point = self.point(call, 'local_function_call')
        labels = ['*' if a.get('type') == 'SpreadElement' else '' for a in call.get('arguments', ())]
        argument_points = [self.point(a, 'local_function_argument') for a in call.get('arguments', ())]
        caller_id = self.bridge.functions[caller_fn].id if caller_fn in self.bridge.functions else self.bridge.modules[caller_path]
        staged = {p: len(row['candidates']) for p, row in self.rows.items()}
        saved_candidates = set(self.candidate_keys)
        def body(bound):
            self.current, self.current_function = target[0], target
            self.visited_functions.add(target)
            self.trace = points(previous_trace, callee.trace, (call_point,))
            env = dict(self.envs.get(target[0], {}))
            before = self.semantic_gap_events, self.effect_events
            block = node.get('body', {})
            statements = block.get('body', ()) if block.get('type') == 'BlockStatement' else ()
            self._predeclare(statements, env, bound)
            env.update(bound)
            if block.get('type') == 'BlockStatement':
                states = self._paths(statements, env)
            else:
                value = self.expr(block, env)
                states = [(env, 'return', value, (self.point(block, 'local_function_return'),), self.heap.snapshot())]
            normal = [(value, returns) for _, control, value, returns, _ in states if control in {'normal', 'return'}]
            accepted = [heap for _, control, _, _, heap in states if control in {'normal', 'return'}]
            # 确定正常返回的同步helper堆effects交回调用者；不恢复调用前旧堆。
            self.heap.restore(self.heap.join(accepted or [heap for _, _, _, _, heap in states]))
            value = normal[0][0] if normal else UNKNOWN
            for other, _ in normal[1:]:
                value = join(value, other)
            return BodyResult(value, bool(normal), any(control == 'throw' for _, control, _, _, _ in states),
                self.semantic_gap_events > before[0] or self.effect_events > before[1] or value.kind == 'unknown',
                (), points(*(r for _, r in normal)))
        try:
            outcome = self.bridge.call(caller_id, target, args, labels, argument_points, call_point, body)
        finally:
            self.current, self.current_function, self.trace = caller_path, caller_fn, previous_trace
        if outcome.gaps:
            for reason in outcome.gaps:
                self.gap(reason, call)
            for path, size in staged.items():
                del self.rows[path]['candidates'][size:]
            self.candidate_keys = saved_candidates
        self.record({'kind': 'local_function_call', 'source_path': caller_path,
            'source_sha256': sha256(self.files[caller_path]).hexdigest(), 'target_path': target[0],
            'target_sha256': sha256(self.files[target[0]]).hexdigest(), 'call_line': call_point['start_line'],
            'status': 'closed' if outcome.summary_ref and not outcome.gaps else 'unknown',
            'summary_ref': outcome.summary_ref, 'reason': list(outcome.gaps) or None,
            'evidence': [call_point, *callee.trace, *outcome.evidence]})
        if not outcome.returns_normally and outcome.summary_ref:
            self.rows[self.current]['coverage_limitations'].append({
                **self.point(call, 'definite_abrupt_completion'),
                'reason': 'js_function_has_no_normal_completion', 'review_required': True,
                'source_execution': False, 'security_confirmation': False})
            raise FlowAbrupt(outcome.value)
        value = outcome.value
        if value.sources:
            value = replace(value, sources=points(value.sources,
                tuple(p for p in outcome.evidence if p['role'] == 'local_function_return')),
                trace=points(value.trace, previous_trace, callee.trace, (call_point,)))
        return value

    def run(self):
        for path, issues in self.linker.issues.items():
            if path in self.rows:
                for issue in issues:
                    self.gap('js_link_' + issue['reason'], issue['node'], path=path)
        for path in sorted(self.trees):
            self.prepare(path)
        # 请求不是按注册顺序执行一次的脚本。模块闭合原像是共同入口，所有可写字段
        # 先降unknown（以前任意请求可能写过），每个当前请求内强写才重建字段确定值。
        module_heap = self.heap.snapshot()
        request_heap = self.heap.request_snapshot()
        module_envs = {path: dict(env) for path, env in self.envs.items()}
        module_exports = {path: dict(env) for path, env in self.exported.items()}
        module_invalid = set(self.invalid)
        seen = set()
        actual_bodies = 0
        for target, route, trace, app_identity, route_node in tuple(self.callbacks):
            if (target, route['path'], route['start_byte']) in seen:
                continue
            seen.add((target, route['path'], route['start_byte']))
            self.budget.poll(force=True)
            self.heap.restore(request_heap)
            self.envs = {path: dict(env) for path, env in module_envs.items()}
            self.exported = {path: dict(env) for path, env in module_exports.items()}
            self.invalid = set(module_invalid)
            if route['path'] in self.blocked_modules or target[0] in self.blocked_modules:
                self.gap('js_route_module_has_no_normal_completion', route_node, path=route['path'])
                continue
            if ('app', app_identity) in self.invalid:
                self.gap('js_route_after_app_escape_unknown', route_node, path=route['path'])
                continue
            node = self.functions[target]
            self.current, self.current_function, self.trace = target[0], target, points(trace, (route,))
            if node.get('async') or node.get('generator'):
                self.gap('js_async_route_callback_unknown', node)
                continue
            parameters = node.get('params', ())
            if len(parameters) > 3 or any(parameter.get('type') != 'Identifier' for parameter in parameters):
                # 四参/error或rest/default/pattern尚无闭合分派协议，不冒充首参是请求。
                self.gap('js_route_callback_parameter_shape_unknown', node)
                continue
            env = dict(self.envs[target[0]])
            body = node.get('body', {})
            self._predeclare(body.get('body', ()) if body.get('type') == 'BlockStatement' else (), env)
            for index, parameter in enumerate(node.get('params', ())):
                value = Value('request', (target, route['path'], route['start_byte']), trace=self.trace) if index == 0 else Value('response') if index == 1 else UNKNOWN
                self.assign(parameter, value, env)
            if body.get('type') == 'BlockStatement':
                self.visited_functions.add(target)
                actual_bodies += 1
                self._paths(body.get('body', ()), env)
            else:
                self.visited_functions.add(target)
                actual_bodies += 1
                try:
                    self.expr(body, env)
                except FlowAbrupt:
                    pass
        self.heap.restore(module_heap)
        self.envs, self.exported, self.invalid = module_envs, module_exports, module_invalid
        for receipt in self.bridge.receipts:
            self.rows[receipt['path']]['e_summary_evidence'].append(receipt)
        # 只对真实静态export实例方法的未访问调用报精确缺口，不从参数名铸造request。
        for path, method_body, calls in pending_instance_methods(self.exported, self.functions, self.visited_functions):
            self.gap('js_exported_instance_method_unanalyzed', method_body, path=path)
            for call in calls:
                self.gap('js_exported_instance_method_call_unanalyzed', call, path=path)
        self.budget.poll(force=True)
        return {'files': [self.rows[p] for p in sorted(self.rows)], 'cross_file_evidence': self.evidence,
            'analysis_scope': {'module_count': len(self.trees), 'call_count': self.call_count,
                'expression_steps': self.steps, 'route_callback_count': len(seen),
                'route_callback_body_count': actual_bodies, 'shared_E_engine': True,
                'project_wall_ms': 5000, 'explanation_depth': self.budget.bounds.explanation_depth,
                'submitted': True, 'native_acceptance': False},
            'source_execution': False, 'security_confirmation': False}
