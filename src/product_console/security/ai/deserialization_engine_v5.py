"""D154跨文件配方：静态导入图、共享E函数边界和真实多源证据。

继承V4类型/版本/控制语义；新模块只协调获准内存快照，不导入/执行项目，
不创建第二套wire，不把宿主工程通过解释成原生或独立准确性验收。
"""
import ast
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path, PurePosixPath

from .. import contracts as c
from . import deserialization_engine_v4 as v4
from . import e_summary_bridge as eb
from security_engine.experience_crossfile import SourceScope, StaticModules

Value, UNKNOWN = v4.Value, v4.UNKNOWN
RECIPE_ID = 'python-request-deserialization/0.5.0-rc1'
_HOME = Path(__file__).resolve().parents[4] / 'rules/python-request-deserialization/0.5.0-rc1'


def dependency_paths():
    """实际私有组件白名单供平台摘要绑定；V4/V3/E依赖仍各自独立绑定。"""
    return ('src/security_engine/experience_crossfile/__init__.py',
            'src/security_engine/experience_crossfile/static.py')


def _models(value):
    raw = (_HOME / 'function-models.json').read_bytes()
    if value.get('function_models_ref') != {'path': 'rules/python-request-deserialization/0.5.0-rc1/function-models.json', 'sha256': c.digest(raw)}:
        c.fail('RULE_MODEL_CHANGED', '跨文件模型与冻结摘要不符。', 409)
    return json.loads(raw)


def recipe():
    """只读新包，旧包/旧模块全局不变。"""
    value = json.loads((_HOME / 'recipe.json').read_bytes())
    _models(value)
    return value


def validate_recipe(value):
    if type(value) is not dict or c.encoded(value) != c.encoded(recipe()):
        c.fail('RULE_RECIPE', '不是完整冻结跨文件配方。', 409)
    return deepcopy(value)


class ProjectBridge(eb.SummaryBridge):
    """薄扩展旧真实call/close/apply：仅多源定位、共享状态与真实caller身份。"""
    def __init__(self, analyzer):
        self.project_scope = None
        super().__init__(analyzer.raw, analyzer.path, analyzer.top_functions,
            constant_factory=lambda data: Value('constant', data), unknown_factory=lambda reason: UNKNOWN)

    def _origin(self, point):
        return self.project_scope.origin(point) if self.project_scope is not None else super()._origin(point)

    def rebind(self, scope):
        """同一个多源snapshot重建函数原位；旧单文件scope绝不混入新Program。"""
        self.project_scope, self.source, self.permit = scope, scope.sources[self.path], scope.permit
        nodes = list(self.nodes.values())
        self.nodes, self.functions, self.returns = {}, {}, {}
        for node in nodes:
            function = self._function(node)
            self.nodes[function.id], self.functions[id(node)] = node, function
        module = eb.Function(self.module_id, self.path, '<module>', 'python', None,
            eb.Origin('file', self.path, self.sha), (), (), kind='module')
        return eb.SemanticUnit(self.source, self.module_id, (module, *self.functions.values()), (), (), (),
            'partial', 'provided-static-crossfile-boundaries/not-formal-lowering')

    def invoke(self, caller_id, *args):
        # 无嵌套frame的根调用也须指向真实caller函数；只改本实例临时字段，不改旧全局。
        module_id = self.module_id
        try:
            self.module_id = caller_id
            return super().call(*args)
        finally:
            self.module_id = module_id


class Analyzer(v4.Analyzer):
    """文件自己的候选/缺口容器；跨call由callee实例求值，结果不塞错caller路径。"""
    def __init__(self, raw, path, value, session, shadows):
        super().__init__(raw, path, v4.recipe(), shadows, v4.v3._dependency(path, session.files), session.files, {})
        self.rule, self.models, self.session = value, _models(value), session
        self.top_functions = [n for n in self.tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        self.functions_for_roots = list(self.top_functions)
        self.local_functions = {(n.name, n.lineno, n.col_offset): n for n in self.top_functions}
        self.class_ids = {id(n) for n in self.tree.body if isinstance(n, ast.ClassDef)}
        for cls in (n for n in self.tree.body if isinstance(n, ast.ClassDef)):
            self.functions_for_roots.extend(n for n in cls.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))
        self.function_ids = {id(n) for n in self.functions_for_roots}
        self.bridge = None
        self.method_context = False
        self.import_unknowns, self.star_imports = {}, []
        self.unresolved_call_events = {}
        self.dynamic_method_imports = set()
        for call in (part for part in ast.walk(self.tree) if isinstance(part, ast.Call)):
            owner, names = call.func, []
            while isinstance(owner, ast.Attribute):
                names.append(owner.attr)
                owner = owner.value
            if not isinstance(owner, ast.Call) or not names:
                continue
            dynamic = isinstance(owner.func, ast.Name) and owner.func.id == '__import__' or (
                isinstance(owner.func, ast.Attribute) and owner.func.attr == 'import_module')
            module = owner.args[0] if owner.args else next((kw.value for kw in owner.keywords if kw.arg == 'name'), None)
            if dynamic and isinstance(module, ast.Constant) and type(module.value) is str and (
                    module.value + '.' + '.'.join(reversed(names))) in self.models['sinks']:
                # 字面动态请求仍不获API身份；仅证明其未知影响准确登记的反序列化位置。
                self.dynamic_method_imports.add(id(owner))

    def method_site(self, node):
        """只按本配方sink依赖及实际关键返回上下文判断，不按项目/正常样例标签。"""
        on_slice = any(line in self.slice_lines for line in range(
            getattr(node, 'lineno', 0), getattr(node, 'end_lineno', getattr(node, 'lineno', 0)) + 1))
        return bool(self.relevant and on_slice or self.method_context and (
            self.expression_usage == 'return' or on_slice))

    def project_gap(self, reason, node, *, related=None):
        """原未知始终原位保存；无方法关系的泛语言限制不能冒充方法覆盖失败。"""
        row = {**self.point(node, 'gap'), 'reason': reason}
        key = c.digest(c.encoded(row))
        related = self.method_site(node) if related is None else related
        if related and not any(item == row for item in self.gaps):
            # import先出现、实际相关调用后出现时，可升级同一原位事实，不能被去重吞掉。
            self.limitations[:] = [item for item in self.limitations if
                {k: v for k, v in item.items() if k != 'scope'} != row]
            self.gap_seen.add(key)
            self.gaps.append(row)
            return
        if key not in self.gap_seen:
            self.gap_seen.add(key)
            self.limitations.append({**row, 'scope': 'general_language_outside_registered_deserializer_slice'})

    def gap(self, reason, node=None):
        # V3的无模型顶层star特例不适用于项目级方法相关性；其unknown仍完整保留。
        if node is not None and reason in {'unresolved_star_import', 'provided_star_module_no_registered_deserializer_site'}:
            return self.project_gap(reason, node, related=self.method_site(node) or self.star_bootstrap(node))
        if node is not None and isinstance(node, ast.Call) and reason in {
                'unresolved_callable_identity', 'cross_file_or_unmodeled_callable'}:
            # 唯有既有求值器实际走到未知调用分支才记事件；不能用纯探测UNKNOWN反推。
            count = self.unresolved_call_events.get(id(node), (0, None))[0]
            self.unresolved_call_events[id(node)] = (count + 1, reason)
        if node is not None and self.method_context and self.method_site(node):
            # 精确caller关键返回在callee中的原位未知也保方法缺口，不只在外层sink弃权。
            return self.project_gap(reason, node, related=True)
        return super().gap(reason, node)

    def star_bootstrap(self, node):
        """只含未知star的薄转交模块没有可分析主体；与另有普通函数的模块区分。

        不使用文件名或项目名；没有实际模块执行，缺件不能称作入口已闭合。
        """
        body = [part for part in self.tree.body if not isinstance(part, ast.Pass) and not (
            isinstance(part, ast.Expr) and isinstance(part.value, ast.Constant) and type(part.value.value) is str)]
        if len(body) != 1 or body[0] is not node or not isinstance(node, ast.ImportFrom):
            return False
        resolved = self.session.index.resolve(self.path, node.module or '', node.level)
        return resolved['status'] == 'module_not_provided'

    def unknown_import(self, reason, node, module, symbol=None):
        """只在私有Value携带原导入定位索引；不是wire、来源证明或可执行模块。"""
        token = ('cross_file_import', reason, node.lineno, node.col_offset, module, symbol)
        self.import_unknowns[token] = (reason, node, module, symbol)
        return Value('unknown', token)

    def import_method_relation(self, token, actual_callee):
        """失败导入只借获准字面目标审阅方法关联，绝不据此绑定namespace或生成候选。

        True为可见方法关系，False为已交准确目标未见该关系，None仍未知；这里只找
        导入原句的词法路径，不搜索邻居、模块名后缀或宿主sys.path补材料。
        """
        _, node, module, symbol = self.import_unknowns[token]
        parts = module.split('.') if module else []
        if any(not part.isidentifier() for part in parts):
            return None
        if isinstance(node, ast.ImportFrom) and node.level:
            parent = list(PurePosixPath(self.path).parent.parts)
            keep = len(parent) - node.level + 1
            if keep < 0:
                return None
            parts = parent[:keep] + parts
        stem = '/'.join(parts)
        possible = [path for path in (stem + '.py', stem + '/__init__.py') if path in self.session.analyzers]
        child_module = False
        if not possible and isinstance(node, ast.ImportFrom) and symbol is not None:
            # 与原resolve的from父import子模块候选一致；只审阅已交唯一词法child，
            # 缺父包仍是unknown，不能凭此替代runtime模块绑定或执行导入。
            child = stem + '/' + symbol if stem else symbol
            possible = [path for path in (child + '.py', child + '/__init__.py') if path in self.session.analyzers]
            child_module = bool(possible)
        if len(possible) != 1:
            return None
        owner = self.session.analyzers[possible[0]]
        lookup = symbol if not child_module else None
        if lookup is None:
            current, names = actual_callee, []
            while isinstance(current, ast.Attribute):
                names.append(current.attr)
                current = current.value
            names.reverse()
            if not isinstance(current, ast.Name) or not names:
                return None
            prefix = []
            if isinstance(node, ast.Import):
                imported = next((alias for alias in node.names if alias.name == module), None)
                if imported is None:
                    return None
                prefix = module.split('.')[1:] if imported.asname is None else []
            if names[:-1] != prefix:
                # class/对象方法或未证明的多段属性不能偷用同名顶层函数作负向证明。
                return None
            lookup = names[-1]
        elif not isinstance(actual_callee, ast.Name):
            return None
        functions = [target for target in owner.top_functions if target.name == lookup]
        if len(functions) != 1:
            return None
        return self.session.function_related(owner, functions[0])

    def _bound(self, node, env):
        """纯探测不执行属性getter/call；正式求值仍各一次。"""
        if isinstance(node, ast.Name):
            return env.get(node.id, UNKNOWN)
        if isinstance(node, ast.Attribute):
            owner = self._bound(node.value, env)
            if owner.kind == 'project_module':
                return self.session.export(owner.data[0], node.attr, owner.data[1])
            if owner.kind == 'unknown' and type(owner.data) is tuple and owner.data in self.import_unknowns:
                return owner
        return UNKNOWN

    def imports(self, node, env):
        """优先保持注册库阴影保护；仅确定本地静态关系替换旧unknown绑定。"""
        super().imports(node, env)
        for alias in node.names:
            if alias.name == '*':
                if node not in self.star_imports:
                    self.star_imports.append(node)
                # 星导入可能覆盖任何公共已有名；后续显式绑定才能恢复身份。
                for name in tuple(env):
                    if not name.startswith('_'):
                        env[name] = UNKNOWN
                resolved = self.session.index.resolve(self.path, node.module or '', node.level)
                target = resolved.get('path')
                self.session.record({'kind': 'static_import', 'status': 'unknown',
                    'source_path': self.path, 'source_sha256': self.sha, 'import_line': node.lineno,
                    'module': node.module or '', 'imported_symbol': '*', 'binding': None,
                    'target_path': target, 'target_sha256': c.digest(self.session.files[target]) if target else None,
                    'reason': 'cross_file_star_import_unknown', 'evidence': [self.point(node, 'static_import')],
                    'resolution_basis': 'provided_root_and_explicit_packages_not_runtime_sys_path'})
                self.project_gap('cross_file_star_import_unknown', node,
                    related=self.method_site(node) or self.star_bootstrap(node))
                continue
            module = alias.name if isinstance(node, ast.Import) else node.module or ''
            level = 0 if isinstance(node, ast.Import) else node.level
            resolved = self.session.index.resolve(self.path, module, level)
            if resolved['status'] == 'module_not_provided' and isinstance(node, ast.ImportFrom):
                # from . import child可以直接定位显式包中的子模块，但不能从缺失父包借邻居。
                resolved = self.session.index.resolve(self.path, (module + '.' if module else '') + alias.name, level)
                direct_child = resolved['status'] == 'local_static'
            else:
                direct_child = False
            if resolved['status'] == 'module_not_provided' and not level:
                continue
            local = alias.asname or (alias.name.split('.')[0] if isinstance(node, ast.Import) else alias.name)
            target = resolved.get('path')
            reason = None
            root = module.split('.')[0]
            if root in self.project_shadows and not level:
                reason = 'cross_file_registered_model_shadow'
            elif resolved['status'] != 'local_static':
                reason = 'cross_file_' + resolved['status']
            elif target in self.session.index.cycles:
                reason = 'cross_file_import_cycle'
            elif not self.session.index.module_safe(target):
                reason = 'cross_file_dynamic_exports_unknown'
            elif any(parent in self.session.index.unsafe or parent in self.session.index.cycles for parent in resolved.get('package_initializers', ())):
                reason = 'cross_file_package_initializer_unknown'
            point = self.point(node, 'static_import')
            row = {'kind': 'static_import', 'status': 'unknown' if reason else 'resolved', 'source_path': self.path,
                'source_sha256': self.sha, 'import_line': node.lineno, 'module': module,
                'imported_symbol': None if isinstance(node, ast.Import) else alias.name, 'binding': local,
                'target_path': target, 'target_sha256': c.digest(self.session.files[target]) if target else None,
                'reason': reason, 'evidence': [point], 'resolution_basis': 'provided_root_and_explicit_packages_not_runtime_sys_path'}
            if isinstance(node, ast.ImportFrom) and target is not None:
                declaration = self.session.index.declaration_evidence(target, alias.name)
                if declaration is not None:
                    owner = self.session.analyzers.get(declaration['path'])
                    if owner is not None:
                        # CR-E0023-01：只报唯一语法声明的准确原位；硬拒绑定和原status均不变。
                        row['declaration_evidence'] = {
                            **owner.point(declaration['node'], 'static_declaration'),
                            'meaning': 'unique_static_declaration_only', 'runtime_binding_proven': False,
                            'name': declaration['name'], 'kind': declaration['kind']}
            if reason:
                env[local] = self.unknown_import(reason, node, module,
                    alias.name if isinstance(node, ast.ImportFrom) else None)
                self.project_gap(reason, node)
            elif isinstance(node, ast.Import) or direct_child:
                if isinstance(node, ast.Import) and not alias.asname and '.' in alias.name:
                    root_result = self.session.index.resolve(self.path, root)
                    target = root_result.get('path')
                env[local] = Value('project_module', (target, (point,))) if target else UNKNOWN
            else:
                env[local] = self.session.export(target, alias.name, (point,))
                if env[local].kind == 'unknown':
                    row.update(status='unknown', reason='cross_file_export_identity_unknown')
                    env[local] = self.unknown_import(row['reason'], node, module, alias.name)
                    self.project_gap(row['reason'], node)
            self.session.record(row)

    def expr(self, node, env, depth=0):
        if isinstance(node, ast.Attribute):
            owner = self._bound(node.value, env)
            if owner.kind == 'project_module':
                # 此纯静态module属性没有真实getter；从获准绑定取值而非执行项目代码。
                self.steps += 1
                return self.session.export(owner.data[0], node.attr, owner.data[1])
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id == '__import__' or isinstance(node.func, ast.Attribute) and node.func.attr == 'import_module':
                self.project_gap('cross_file_dynamic_import_unknown', node,
                    related=self.method_site(node) or id(node) in self.dynamic_method_imports)
            probe = self._bound(node.func, env)
            if probe.kind == 'project_function':
                self.steps += 1
                self.session.poll()
                callee = self.expr(node.func, env, depth + 1)
                args = [self.expr(arg.value if isinstance(arg, ast.Starred) else arg, env, depth + 1) for arg in node.args]
                kws = {kw.arg: self.expr(kw.value, env, depth + 1) for kw in node.keywords}
                path, token, trace = callee.data
                target_analyzer = self.session.analyzers.get(path)
                target = target_analyzer.local_functions.get(token) if target_analyzer else None
                if target is None:
                    self.project_gap('cross_file_function_not_admitted', node)
                    return Value('unknown', sources=tuple(p for v in args + list(kws.values()) for p in v.sources))
                return self.session.invoke(self, target_analyzer, target, node, args, kws, env, trace)
            # 未知调用接到模块对象，不能假定它不会改模块属性；不再次求值实参。
            module_args = [self._bound(arg, env) for arg in [*node.args, *(k.value for k in node.keywords)]]
            before_unknown = self.unresolved_call_events.get(id(node), (0, None))[0]
            result = super().expr(node, env, depth)
            import_failure = type(probe.data) is tuple and probe.data in self.import_unknowns
            unresolved_return = import_failure and self.expression_usage == 'return' and bool(result.sources) and (
                self.import_method_relation(probe.data, node.func) is not False)
            unknown_count, unknown_reason = self.unresolved_call_events.get(id(node), (0, None))
            if unknown_count > before_unknown and (self.method_site(node) or unresolved_return):
                # 来源本身不等于反序列化关系：丢弃普通调用结果不升级；关键返回仍须弃权。
                # 失败导入的来源包装返回保留旧边界，不能拿包缺件冒充普通安全函数。
                # open/文件协议、受限codec以及确定异常沿用V4实际结果，不二次改写为未知。
                self.project_gap(unknown_reason, node, related=True)
                if import_failure:
                    reason, origin, _, _ = self.import_unknowns[probe.data]
                    self.project_gap(reason, origin, related=True)
                for origin in self.star_imports:
                    self.project_gap('cross_file_star_import_unknown', origin, related=True)
            for value in module_args:
                if value.kind == 'project_module':
                    self.session.invalid_modules.add(value.data[0])
            return result
        return super().expr(node, env, depth)

    def assign(self, target, value, env):
        if isinstance(target, ast.Attribute):
            owner = self._bound(target.value, env)
            if owner.kind == 'project_module':
                self.session.invalid_modules.add(owner.data[0])
                self.project_gap('cross_file_module_attribute_rebound', target)
                for name, bound in list(env.items()):
                    if bound.kind == 'project_module' and bound.data[0] == owner.data[0]:
                        env[name] = UNKNOWN
                return
        return super().assign(target, value, env)

    def local_call(self, target, call, args, kws, caller_env):
        return self.session.invoke(self, self, target, call, args, kws, caller_env, ())

    def sink(self, node, api, value):
        """同一sink仍去重；额外调用上下文保独立证据路径，不用条数虚增检出。"""
        before = len(self.candidates)
        super().sink(node, api, value)
        if len(self.candidates) == before and value.kind == 'input' and value.sources:
            point = self.point(node, 'deserialization_sink')
            candidate = next((row for row in self.candidates if row['start_byte'] == point['start_byte'] and row['destination'] == api), None)
            if candidate is not None:
                evidence = []
                for item in (*value.sources, point):
                    if item not in evidence:
                        evidence.append(item)
                if evidence != candidate['evidence']:
                    alternatives = candidate.setdefault('alternative_witnesses', [])
                    if evidence not in alternatives and len(alternatives) < 8:
                        alternatives.append(evidence)

    def prepare(self):
        self.relevant = self.scope_related(self.tree, {})
        self.slice_lines = self.scope_slice(self.tree)
        self.module_env, _ = self.block(self.tree.body, {})

    def roots(self):
        """只跳过已被静态调用的普通helper；未证明外部入口仍留entry覆盖说明。"""
        for node in self.functions_for_roots:
            token = (node.name, node.lineno, node.col_offset)
            routed = bool(node.decorator_list)
            django = self.django and any(a.arg == 'request' for a in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs])
            if (self.path, token) in self.session.called and not routed and not django:
                self.limitations.append({**self.point(node, 'entry_coverage'), 'reason': 'local_helper_only_known_call_contexts',
                    'scope': 'external_unproven_entry_not_claimed_closed'})
                continue
            self.current_scope, self.relevant = node, self.scope_related(node, self.module_env)
            self.slice_lines = self.scope_slice(node)
            env = deepcopy(self.module_env)
            for name in v4.v3._locals(node):
                env[name] = UNKNOWN
            route_names = self.route_parameters(node, self.module_env)
            for arg in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs, *([node.args.vararg] if node.args.vararg else []), *([node.args.kwarg] if node.args.kwarg else [])]:
                env[arg.arg] = Value('request', 'django.framework_shaped_parameter') if self.django and arg.arg == 'request' else (
                    Value('input', sources=({**self.point(arg, 'request_route_parameter'), 'source_precision': 'flask.literal_route_parameter_not_runtime_confirmed'},)) if arg.arg in route_names else UNKNOWN)
            self.block(node.body, env)

    def output(self):
        result = super().output()
        result.update(recipe_id=RECIPE_ID, recipe_sha256=c.digest(c.encoded(self.rule)))
        for candidate in result['candidates']:
            candidate['rule_id'] = RECIPE_ID
            candidate['conditions'] = list(dict.fromkeys(candidate['conditions'] + [
                '跨文件关系仅基于获准快照静态根/显式包布局；实际sys.path、导入顺序及外部修改未运行验证。']))
        return result


class Session:
    """同次静态项目协调器；共享E预算/池/frame，不能靠换文件绕递归或解释深度。"""
    def __init__(self, files, value):
        self.files, self.rule = files, value
        self.analyzers, self.failed, self.evidence, self.evidence_keys = {}, {}, [], set()
        self.preparing, self.prepared, self.called, self.invalid_modules = set(), set(), set(), set()
        self.calls = 0
        source_rows = tuple((p, c.digest(raw), len(raw)) for p, raw in sorted(files.items())
            if p.lower().endswith(('.py', '.pyw')) and len(raw) <= 262144)
        self.budget = eb.Budget(eb.Bounds(wall_ms=5000, file_bytes=262144, files=128,
            inventory_bytes=4*1024*1024, parse_work_bytes=4*1024*1024),
            initial_inventory=source_rows, initial_parse_bytes=sum(row[2] for row in source_rows))
        models = _models(value)
        roots = {name.split('.')[0] for name in [*models['sinks'], *models['preserving_apis'], *models['safe_apis'], *models['request_imports']]}
        roots.update(models['framework_modules'])
        shadows = {root: {'dependency_path': path, 'dependency_sha256': c.digest(files[path])}
            for root in roots - {'builtins'} for path in (root + '.py', root + '/__init__.py') if path in files}
        total_nodes = 0
        for path, raw in sorted(files.items()):
            if not path.lower().endswith(('.py', '.pyw')):
                continue
            self.poll()
            try:
                analyzer = Analyzer(raw, path, value, self, shadows)
                nodes = sum(1 for _ in ast.walk(analyzer.tree))
                total_nodes += nodes
                self.budget.graph(nodes=nodes)
                self.analyzers[path] = analyzer
            except (ValueError, RecursionError) as exc:
                self.failed[path] = self.failure(path, str(exc))
            if total_nodes > 200000:
                raise eb.BudgetStop('project_AST_nodes')
        self.index = StaticModules(files, {p: a.tree for p, a in self.analyzers.items()})
        self.budget.graph(edges=sum(len(row) for row in self.index.edges.values()))
        if not self.analyzers:
            return
        self.scope = SourceScope({p: a.raw for p, a in self.analyzers.items()})
        units, pool, frames = [], {}, []
        for analyzer in self.analyzers.values():
            self.poll()
            # 旧桥接构造会独立核同一原字节AST；第二次解析工作必须累计，不能免费重复。
            self.budget.begin_parse(self.scope.sources[analyzer.path])
            try:
                analyzer.bridge = ProjectBridge(analyzer)
            finally:
                self.budget.end_parse()
            units.append(analyzer.bridge.rebind(self.scope))
        engine = eb.Engine(eb.Program(tuple(units)), self.scope.permit, self.budget, eb.Registry())
        for function in engine.program.functions:
            self.budget.function(function.id)
        for analyzer in self.analyzers.values():
            bridge = analyzer.bridge
            bridge.engine, bridge.budget, bridge.pool, bridge.frames = engine, self.budget, pool, frames

    def poll(self):
        self.budget.poll(force=True)

    def record(self, row):
        key = c.digest(c.encoded(row))
        if key not in self.evidence_keys:
            if len(self.evidence) >= 4096:
                raise ValueError('cross_file_evidence_limit')
            self.evidence_keys.add(key)
            self.evidence.append(row)

    def prepare(self, path):
        self.poll()
        if path in self.prepared:
            return True
        if path in self.preparing or path not in self.analyzers:
            return False
        self.preparing.add(path)
        try:
            self.analyzers[path].prepare()
            self.prepared.add(path)
            return True
        finally:
            self.preparing.remove(path)

    def export(self, path, name, trace):
        if path in self.invalid_modules or not self.index.export_safe(path, name) or not self.prepare(path):
            return UNKNOWN
        owner = self.analyzers[path]
        if name in owner.module_env:
            value = owner.module_env[name]
            if value.kind == 'function' and value.data in owner.local_functions:
                return Value('project_function', (path, value.data, tuple(trace)))
            if value.kind == 'project_function':
                p, token, previous = value.data
                return Value('project_function', (p, token, tuple(trace) + tuple(previous)))
            if value.kind == 'project_module':
                p, previous = value.data
                return Value('project_module', (p, tuple(trace) + tuple(previous)))
            return value
        # from pkg import child / import pkg.child的明确子模块属性。
        if PurePosixPath(path).name == '__init__.py':
            dotted = '.'.join(PurePosixPath(path).parent.parts) + '.' + name
            result = self.index.resolve(path, dotted)
            if result['status'] == 'local_static':
                return Value('project_module', (result['path'], tuple(trace)))
        return UNKNOWN

    def function_related(self, analyzer, target, seen=None):
        """沿已证函数身份找注册sink；只判断覆盖关系，不执行函数或猜未知callee。"""
        seen = set() if seen is None else seen
        key = (analyzer.path, target.name, target.lineno, target.col_offset)
        if key in seen:
            return False
        seen.add(key)
        self.poll()
        env = analyzer.module_env or {}
        if analyzer.scope_related(target, env) or any(id(part) in analyzer.dynamic_method_imports for part in ast.walk(target)):
            return True
        local_names = v4.v3._locals(target) | {arg.arg for arg in [
            *target.args.posonlyargs, *target.args.args, *target.args.kwonlyargs,
            *([target.args.vararg] if target.args.vararg else []),
            *([target.args.kwarg] if target.args.kwarg else [])]}
        for call in (part for part in ast.walk(target) if isinstance(part, ast.Call)):
            # 参数/局部遮蔽不能借模块同名函数证明调用图。
            root = call.func
            while isinstance(root, ast.Attribute):
                root = root.value
            if isinstance(root, ast.Name) and root.id in local_names:
                continue
            bound = analyzer._bound(call.func, env)
            if bound.kind == 'project_function':
                path, token, _ = bound.data
                other = self.analyzers.get(path)
            elif bound.kind == 'function':
                other, token = analyzer, bound.data
            else:
                continue
            child = other.local_functions.get(token) if other is not None else None
            if child is not None and self.function_related(other, child, seen):
                return True
        return False

    def invoke(self, caller, callee, target, call, args, kws, env, trace):
        self.poll()
        self.calls += 1
        call_context = caller.method_site(call)
        related = call_context or self.function_related(callee, target)
        if self.calls > 256:
            caller.project_gap('cross_file_call_population', call, related=related)
            return Value('unknown', sources=tuple(p for v in args + list(kws.values()) for p in v.sources))
        token = (target.name, target.lineno, target.col_offset)
        self.called.add((callee.path, token))
        effects = any(isinstance(n, (ast.Global, ast.Nonlocal, ast.With, ast.AsyncWith, ast.Yield, ast.YieldFrom)) or
            isinstance(n, (ast.Attribute, ast.Subscript)) and isinstance(n.ctx, (ast.Store, ast.Del)) or
            isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in {'open', 'exec', 'eval'} for n in ast.walk(target))
        scope_values = args + list(kws.values()) + [(callee.module_env or {}).get(n.id, UNKNOWN) for n in ast.walk(target) if isinstance(n, ast.Name)]
        if effects or any(v.kind == 'local_file' for v in scope_values) or any(v.kind == 'project_module' for v in args + list(kws.values())):
            caller.project_gap('e_function_effect_outside_pure_boundary', call, related=related)
            return Value('unknown', sources=tuple(p for v in args + list(kws.values()) for p in v.sources))
        labels = ['*' if isinstance(arg, ast.Starred) else '' for arg in call.args]
        values = list(args)
        points = [caller.point(arg, 'local_function_argument') for arg in call.args]
        for kw in call.keywords:
            labels.append(kw.arg if kw.arg is not None else '**')
            values.append(kws[kw.arg])
            points.append(caller.point(kw.value, 'local_function_argument'))
        # import路径只装饰已请求相关的值；常量不能因import产生污点。
        values = [replace(v, sources=v.sources + tuple(p for p in trace if p not in v.sources))
            if v.kind == 'request' or v.sources else v for v in values]
        saved = (callee.current_scope, callee.relevant, callee.slice_lines, callee.expression_usage, callee.method_context)
        staged = {p: (len(a.candidates), set(a.seen)) for p, a in self.analyzers.items()}
        throws = set()
        def body(bound):
            nonlocal throws
            local = deepcopy(callee.module_env if callee.module_env is not None else env if callee is caller else {})
            for name in v4.v3._locals(target):
                local[name] = UNKNOWN
            local.update(bound)
            callee.current_scope, callee.relevant = target, callee.scope_related(target, local)
            callee.slice_lines = callee.scope_slice(target)
            callee.method_context = call_context
            before = len(callee.gaps)
            states = callee._paths(target.body, local)
            normal = [state for state, control in states if control in {'normal', 'return'}]
            throws = {control.split(':', 1)[1] for _, control in states if control.startswith('raise:')}
            returned = [state.get('\0return', Value('constant', None)) for state in normal]
            value = returned[0] if returned else UNKNOWN
            for other in returned[1:]:
                value = v4.v3._join(value, other)
            partial = len(callee.gaps) > before
            return eb.BodyResult(value, bool(normal), bool(throws), 'partial' if partial else 'complete',
                ('m_body_method_gap',) if partial else (),
                tuple(state['\0return_point'].data for state in normal if '\0return_point' in state))
        caller_function = caller.bridge.functions.get(id(caller.current_scope))
        caller_id = caller_function.id if caller_function else caller.bridge.module_id
        try:
            outcome = callee.bridge.invoke(caller_id, target, values, labels, points,
                caller.point(call, 'local_function_call'), body)
        finally:
            callee.current_scope, callee.relevant, callee.slice_lines, callee.expression_usage, callee.method_context = saved
        if outcome.summary is None or not outcome.binding_valid or not outcome.callback_ran:
            for path, (size, seen) in staged.items():
                del self.analyzers[path].candidates[size:]
                self.analyzers[path].seen = seen
            for reason in outcome.gaps:
                caller.project_gap(reason, call, related=related)
        else:
            for receipt in callee.bridge.receipts:
                if receipt.get('summary_ref') == outcome.summary_ref:
                    receipt['project_bridge_id'] = 'm-e-cross-file-function-boundary/0.1.0-rc1'
                    receipt['caller_source_path'], receipt['callee_source_path'] = caller.path, callee.path
            for path, (size, _) in staged.items():
                for row in self.analyzers[path].candidates[size:]:
                    row.setdefault('e_summary_refs', []).append(outcome.summary_ref)
            for reason in outcome.gaps:
                caller.limitations.append({**caller.point(call, 'summary_limit'), 'reason': reason,
                    'scope': 'closed_partial_summary_original_callee_gaps_preserved'})
        self.record({'kind': 'function_call', 'status': 'closed' if outcome.summary is not None else 'unknown',
            'source_path': caller.path, 'source_sha256': caller.sha, 'target_path': callee.path,
            'target_sha256': callee.sha, 'call_line': call.lineno, 'callee_name': target.name,
            'summary_ref': outcome.summary_ref, 'reason': list(outcome.gaps) or None,
            'evidence': [caller.point(call, 'local_function_call'), *trace, *outcome.evidence]})
        if not outcome.returns_normally and outcome.summary is not None:
            raise v4.v3.DefiniteRaise(next(iter(throws)) if len(throws) == 1 else '*', call)
        result = outcome.value
        if result.sources:
            # 只附真实抽象可达Return原位，不把所有形参一概连到返回值。
            returns = tuple(p for p in outcome.evidence if p.get('role') == 'local_function_return')
            result = replace(result, sources=result.sources + tuple(p for p in returns if p not in result.sources))
        return result

    def failure(self, path, reason):
        return {'schema': 'experience-source-review/1', 'recipe_id': RECIPE_ID,
            'recipe_sha256': c.digest(c.encoded(self.rule)), 'path': path, 'source_sha256': c.digest(self.files[path]),
            'candidates': [], 'gaps': [{'path': path, 'source_sha256': c.digest(self.files[path]), 'reason': reason}],
            'coverage_limitations': [], 'binding_evidence': [], 'runtime_resolution': v4._runtime(path, self.files),
            'runtime_condition': self.rule['runtime_condition'], 'type_evidence': [], 'binding_error_evidence': [],
            'e_summary_evidence': [], 'source_execution': False, 'security_confirmation': False}

    def run(self):
        for path in sorted(self.analyzers):
            self.prepare(path)
        # 在扫描root前预记确定本地调用，避免helper的泛unknown上下文污染真实调用上下文。
        for analyzer in self.analyzers.values():
            for call in (n for n in ast.walk(analyzer.tree) if isinstance(n, ast.Call)):
                bound = analyzer._bound(call.func, analyzer.module_env)
                if bound.kind == 'project_function':
                    self.called.add((bound.data[0], bound.data[1]))
                elif isinstance(call.func, ast.Name):
                    value = analyzer.module_env.get(call.func.id, UNKNOWN)
                    if value.kind == 'function' and value.data in analyzer.local_functions:
                        self.called.add((analyzer.path, value.data))
        for analyzer in self.analyzers.values():
            self.poll()
            analyzer.roots()
        return [self.analyzers[p].output() if p in self.analyzers else self.failed[p]
            for p in sorted({*self.analyzers, *self.failed})]


def analyze_project(files, recipe_value):
    """唯一获准快照输入；预算失败不提交迟到候选，旧输出与wire均不改。"""
    value = validate_recipe(recipe_value)
    if type(files) is not dict or len(files) > 128 or any(type(p) is not str or type(raw) is not bytes for p, raw in files.items()) or sum(map(len, files.values())) > 4*1024*1024:
        c.fail('RULE_PROJECT_LIMIT', '跨文件资料最多128文件、总4MiB。', 409)
    files = dict(files)
    for path in files:
        c.relative_path(path)
    session, submitted = None, True
    try:
        session = Session(files, value)
        rows = session.run()
        session.poll()
    except (ValueError, RecursionError, eb.BudgetStop) as exc:
        submitted = False
        reason = 'cross_file_' + (exc.reason if isinstance(exc, eb.BudgetStop) else str(exc))
        rows = [Session.failure(session, p, reason) if session is not None else {
            'schema': 'experience-source-review/1', 'recipe_id': RECIPE_ID, 'recipe_sha256': c.digest(c.encoded(value)),
            'path': p, 'source_sha256': c.digest(raw), 'candidates': [], 'gaps': [{'path': p, 'source_sha256': c.digest(raw), 'reason': reason}],
            'coverage_limitations': [], 'binding_evidence': [], 'type_evidence': [], 'binding_error_evidence': [], 'e_summary_evidence': [],
            'runtime_resolution': v4._runtime(p, files), 'runtime_condition': value['runtime_condition'], 'source_execution': False, 'security_confirmation': False}
            for p, raw in sorted(files.items()) if p.lower().endswith(('.py', '.pyw'))]
    result = {'schema': 'experience-project-review/1', 'recipe_id': RECIPE_ID, 'recipe_sha256': c.digest(c.encoded(value)),
        'files': rows, 'cross_file_evidence': [{**row, 'submitted': submitted,
            'result_role': 'analysis_evidence' if submitted else 'diagnostic_only_after_analysis_stop'} for row in session.evidence] if session else [],
        'analysis_scope': {**(session.index.inventory() if session and hasattr(session, 'index') else {}),
            'adapter_version': 'private-static-crossfile/0.1.0-rc1',
            'call_count': session.calls if session else 0, 'submitted': submitted, 'project_wall_ms': 5000, 'total_call_limit': 256,
            'total_AST_limit': 200000, 'shared_E_engine': True, 'native_acceptance': False,
            'limits': 'E explanation5/publication64/context8 unchanged; dynamic/ambiguous/cyclic/effects remain unknown'},
        'runtime_evidence': [{'role': 'runtime_declaration_material', 'path': p, 'source_sha256': c.digest(raw), 'bytes': len(raw), 'installed': False}
            for p, raw in sorted(files.items()) if PurePosixPath(p).name == '.python-version'],
        'dependency_evidence': [{'role': 'dependency_material', 'path': p, 'source_sha256': c.digest(raw), 'installed': False}
            for p, raw in sorted(files.items()) if p.endswith('requirements.txt')],
        'engine_reuse': {'mode': 'V4_inheritance_shared_E_cross_file_function_boundaries', 'native': False,
            'formal_frontend_called': False, 'dependency_manifest': eb.dependency_manifest()},
        'limits': {'files': 128, 'bytes': 4*1024*1024, 'file_bytes': 262144, 'project_AST_nodes': 200000,
            'project_wall_ms': 5000, 'calls': 256, 'runtime_declaration_bytes': 4096},
        'coverage_notice': '静态根/显式包与E函数边界组合；未执行模块加载、目标、模型或完整原生引擎，仍保未知与未评入口。',
        'source_execution': False, 'security_confirmation': False}
    if session is not None:
        try:
            # output投影/依赖身份封口也计入本次5秒；迟到数据不得提交候选或成功摘要。
            session.poll()
        except eb.BudgetStop as exc:
            result['files'] = [session.failure(p, 'cross_file_' + exc.reason) for p in sorted({*session.analyzers, *session.failed})]
            result['analysis_scope']['submitted'] = False
            result['cross_file_evidence'] = [{**row, 'submitted': False,
                'result_role': 'diagnostic_only_after_analysis_stop'} for row in session.evidence]
    return result


def analyze(source, path, recipe_value):
    """单文件没有其它模块材料；保导入缺口，不临时读取磁盘邻居。"""
    c.relative_path(path)
    return analyze_project({path: source}, recipe_value)['files'][0]
