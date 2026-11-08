"""有界配置实例族与实际实参身份；不把未知类或字段拼写补成来源。"""
import ast
import posixpath
from security_engine import diagnostics as _diagnostics
from security_engine.semantics.ir import Origin, stable_id

FAMILY = 'python.family.'
REGISTRY = 'python.registry.'
BINDING_GATE_REASONS = {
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


class FiniteDispatch:
    def __init__(self, http, xml_selections):
        self.h, self.b = http, http.b
        self.configs = {row.logical_path: row for row in xml_selections}
        self.families, self.registries, self.registry_fields = {}, {}, {}
        self.parameter_classes, self.parameter_requests, self.parameter_proofs = {}, {}, {}
        self.derived_fields, self.field_roles, self.loop_roles = {}, {}, {}
        self.active, self.binding, self.converged = set(), False, False
        self.namespace_conditions = set()
        self.calls, self.nodes = [], {}
        for fn in self.b.program.functions:
            if fn.language != 'python':
                continue
            index = {}
            for statement in self.b.statements(fn.body):
                for value in self.h._expressions(statement):
                    index.setdefault((value.origin.point('start_byte'), value.origin.point('end_byte')), []).append(value)
                    if value.kind == 'call' and value.args:
                        self.calls.append((fn, value))
            self.nodes[fn.id] = index
        self._registries()

    def _binding_anchor(self, fn, loop):
        """只在capture开启且确有XML登记循环时记录真实锚点，不借任意入口的Origin。"""
        if _diagnostics._ACTIVE.get() is None:
            return False
        call = loop.iter
        if (not isinstance(call, ast.Call) or not isinstance(call.func, ast.Attribute)
                or call.func.attr != 'findall' or len(call.args) != 1
                or not self._literal(call.args[0], 'attack')):
            return False
        parsed = call.func.value
        if (not isinstance(parsed, ast.Call) or len(parsed.args) != 1 or not self._literal(parsed.args[0])
                or not any(isinstance(child, ast.Expr) and isinstance(child.value, ast.Call)
                           and isinstance(child.value.func, ast.Attribute) and child.value.func.attr == 'append'
                           for child in loop.body)):
            return False
        if not hasattr(self, '_binding_gate_anchor'):
            self._binding_gate_anchor = (fn, call)
        path = posixpath.normpath(parsed.args[0].value.replace('\\', '/'))
        self._binding_gate('python_aux_selection', 'auxiliary_selection_available' if path in self.configs
                           else 'auxiliary_selection_unavailable', fn, node=call)
        return True

    def _binding_gate(self, operation, reason, fn=None, *, node=None, origin=None, node_id=None):
        """默认关闭的静态门诊断；复用既有binding配额，至多24条且不消费分析预算。"""
        try:
            if _diagnostics._ACTIVE.get() is None or reason not in BINDING_GATE_REASONS.get(operation, ()):
                return
            count = getattr(self, '_binding_gate_count', 0)
            # 给最终收敛事实留一槽；不增加capture的事件/字节/阶段配额。
            if count >= 24 or count >= 23 and operation != 'python_dispatch_convergence':
                return
            if fn is None:
                anchor = getattr(self, '_binding_gate_anchor', None)
                if anchor is None:
                    return
                fn, anchored_node = anchor
                node = node if node is not None else anchored_node
            key = (operation, reason) if operation == 'python_receiver_role' else (operation, reason, fn.id, id(node))
            seen = getattr(self, '_binding_gate_seen', set())
            if key in seen:
                return
            if origin is None and node is not None:
                value = self._ir(fn, node)
                if value is not None:
                    origin, node_id = value.origin, value.id
                elif hasattr(node, 'lineno') and getattr(node, 'end_lineno', None) is not None:
                    source = self.b.units[fn.path].source
                    lines = source.data.splitlines(keepends=True)
                    begin = sum(map(len, lines[:node.lineno - 1])) + node.col_offset
                    end = sum(map(len, lines[:node.end_lineno - 1])) + node.end_col_offset
                    origin = Origin('span', fn.path, source.sha256, tuple(source.span(begin, end).items()))
            seen.add(key)
            self._binding_gate_seen, self._binding_gate_count = seen, count + 1
            _diagnostics.emit('binding', origin=origin or fn.origin, function_id=fn.id,
                              node_id=node_id, operation=operation, reason=reason,
                              registered=operation == 'python_registry_published', observed=False)
        except BaseException:
            # 诊断序列化/observer失效均不得改变静态分析控制流或为其追加重试。
            return

    def _ir(self, fn, node):
        lines = self.b.units[fn.path].source.data.splitlines(keepends=True)
        if not hasattr(node, 'end_lineno') or node.end_lineno is None:
            return None
        begin = sum(map(len, lines[:node.lineno - 1])) + node.col_offset
        end = sum(map(len, lines[:node.end_lineno - 1])) + node.end_col_offset
        rows = self.nodes.get(fn.id, {}).get((begin, end), ())
        return rows[0] if len(rows) == 1 else None

    def _target(self, fn, node):
        value = self._ir(fn, node)
        return self.b.qualify(value, fn) if value is not None else None

    def _module(self, fn, node):
        original = node
        names = []
        while isinstance(node, ast.Attribute):
            names.append(node.attr); node = node.value
        if not isinstance(node, ast.Name):
            return None
        dotted = '.'.join((node.id, *reversed(names)))
        cell = self.b.resolver.cell(fn.id, node.id)
        defs, spec = self.b.definitions.get(cell, ()), self.b.imports.get(cell)
        history = self.b.import_history.get(cell, ())
        # Python的bare import pkg与import pkg.child都绑定根名pkg，并非两次
        # 不同对象赋值。仅在全部直接声明和精确子模块路径均可核对时恢复此协议；
        # 不取最后一次import，也不把普通赋值/显式as别名混入这个特例。
        if history and all(s.namespace and not s.imported and not s.level and s.module
                           and s.local == node.id == s.module.split('.')[0] for s in history):
            return self._bare_module(fn, node.id, dotted, cell, defs, history)
        if len(defs) != 1 or defs[0][0] != 'import' or spec is None:
            return None
        if isinstance(original, ast.Name):
            value = self._ir(fn, original)
            paths = self.b.python_namespace(value, fn) if value is not None else ()
            if len(paths) == 1:
                return paths[0]
        module = spec.module or ''
        if spec.level:
            package = fn.path.split('/')[:-1]
            if spec.level > len(package):
                return None
            module = '.'.join((*package[:len(package) - spec.level + 1],
                               *(module.split('.') if module else ())))
        if spec.namespace and not spec.imported:
            effective = module if spec.local != module.split('.')[0] else dotted
            if effective != module:
                return None
        elif not names and spec.imported:
            effective = module + '.' + spec.imported
        else:
            return None
        paths = [path for path in self.b.resolver.locate(self.b.units[fn.path], spec)
                 if path.replace('/', '.').removesuffix('.py').removesuffix('.__init__') == effective]
        return paths[0] if len(paths) == 1 else None

    def _bare_module(self, fn, root, dotted, cell, definitions, history):
        """证明已明确导入的完整bare namespace；不猜包加载优先级或执行初始化。"""
        b, index = self.b, self.b.namespace_index()
        if not definitions or len(definitions) != len(history) or any(row[0] != 'import' for row in definitions):
            return None
        owner = b.functions.get(definitions[0][2])
        if owner is None or any(row[2] != owner.id for row in definitions):
            return None
        unit = b.units[owner.path]
        rows = index.definitions.get((owner.path, root), ())
        if (owner.kind != 'module' or cell != unit.module_id + '#' + root
                or owner.path in index.blocked or not b.namespace_unit_usable(unit)
                or len(rows) != len(history) or any(row[0] != 'import' for row in rows)):
            return None
        # ImportSpec没有单独的as标记，因此还需AST的直接声明作交叉核对；
        # import pkg as pkg看似同名，仍不继承bare root共存的特殊证明。
        tree = b.framework_facts.get(owner.path, {}).get('python_http', {}).get('tree')
        if tree is None:
            return None
        aliases = [alias for statement in tree.body if isinstance(statement, ast.Import)
                   for alias in statement.names if (alias.asname or alias.name.split('.')[0]) == root]
        if (len(aliases) != len(history) or any(alias.asname is not None for alias in aliases)
                or sorted(alias.name for alias in aliases) != sorted(spec.module for spec in history)
                or self._namespace_written(tree, root)):
            return None
        selected = [spec for spec in history if spec.module == dotted]
        if not selected:
            return None  # import pkg不是任意pkg.child存在、已导入或不可变的证据。
        paths = b.resolver.locate(unit, selected[0])
        # 只核精确终点；若child.py与child/__init__.py均在清单，不过滤其中一条。
        # 根pkg.py/pkg/__init__.py不会据此被当成目标child，也不宣称其加载次序。
        if len(paths) != 1:
            return None
        path = paths[0]
        if path in index.blocked or not b.namespace_unit_usable(b.units[path]):
            return None
        relevant = {candidate for spec in history for candidate in b.resolver.locate(unit, spec)}
        # 跨文件通过模块别名写成员的既有失效索引同样有效；不能从导入声明复活旧身份。
        if any(candidate in relevant for candidate, _name in index.mutated):
            return None
        # 既有导出索引只直接追踪name.field；别的清单模块通过完整pkg.child
        # 链或显式别名写入时也须保守失效，不能只检查注册表所在文件。
        for other in b.units.values():
            b.budget.poll()
            other_tree = b.framework_facts.get(other.source.path, {}).get('python_http', {}).get('tree')
            if other_tree is None:
                continue
            for imported in other.imports:
                b.budget.poll()
                same_root = (imported.namespace and not imported.level and imported.module
                             and imported.module.split('.')[0] == root)
                if ((same_root or path in b.resolver.locate(other, imported))
                        and self._namespace_written(other_tree, imported.local)):
                    return None
        for i in range(1, len(dotted.split('.'))):
            package = '/'.join(dotted.split('.')[:i]) + '/__init__.py'
            if package in b.units and (package in index.blocked or not b.namespace_unit_usable(b.units[package])):
                return None
        self.namespace_conditions.add('明确bare绝对导入' + dotted + '来自' + owner.path
                                      + '，SHA256=' + unit.source.sha256 + '；精确清单终点' + path
                                      + '，SHA256=' + b.units[path].source.sha256
                                      + '；仅在普通绝对导入成功且包初始化未改写该命名空间的静态条件下成立，未执行初始化。')
        return path

    def _namespace_written(self, tree, root):
        """对bare namespace及其显式本地别名保守失效，含多层字段与setattr。"""
        aliases = {root}

        def rooted(value):
            while isinstance(value, (ast.Attribute, ast.Subscript)):
                value = value.value
            return isinstance(value, ast.Name) and value.id in aliases

        nodes = tuple(ast.walk(tree))
        for _round in range(16):
            before = set(aliases)
            for child in nodes:
                self.b.budget.poll()
                if isinstance(child, (ast.Assign, ast.AnnAssign)) and rooted(child.value):
                    targets = child.targets if isinstance(child, ast.Assign) else (child.target,)
                    aliases.update(target.id for target in targets if isinstance(target, ast.Name))
            if aliases == before:
                break
        else:
            return True  # 别名传播超过界限时不把未闭合的集合叫作稳定。
        for child in nodes:
            self.b.budget.poll()
            if isinstance(child, (ast.Attribute, ast.Subscript)) and isinstance(child.ctx, (ast.Store, ast.Del)) and rooted(child):
                return True
            if isinstance(child, ast.Call) and child.args and rooted(child.args[0]):
                name = child.func.id if isinstance(child.func, ast.Name) else child.func.attr if isinstance(child.func, ast.Attribute) else None
                if name in ('setattr', 'delattr'):
                    return True
        return False

    @staticmethod
    def _literal(node, value=None):
        return isinstance(node, ast.Constant) and type(node.value) is str and (value is None or node.value == value)

    def _selection(self, fn, loop):
        call = loop.iter
        if (not isinstance(loop.target, ast.Name) or not isinstance(call, ast.Call)
                or not isinstance(call.func, ast.Attribute) or call.func.attr != 'findall'
                or call.keywords or len(call.args) != 1 or not self._literal(call.args[0], 'attack')):
            return None
        parsed = call.func.value
        if (not isinstance(parsed, ast.Call) or parsed.keywords or len(parsed.args) != 1
                or not self._literal(parsed.args[0]) or self._target(fn, parsed.func) != 'xml.etree.ElementTree.parse'):
            return None
        path = posixpath.normpath(parsed.args[0].value.replace('\\', '/'))
        return self.configs.get(path) if not path.startswith(('../', '/')) else None

    def _registries(self):
        for identity, cls in self.h.classes.items():
            fn = cls.body
            declarations = {n.targets[0].id: n for n in cls.syntax.body
                if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
                and isinstance(n.value, ast.List) and not n.value.elts}
            for loop in cls.syntax.body:
                self.b.budget.poll()
                if not isinstance(loop, ast.For) or loop.orelse:
                    continue
                diagnostic_related = self._binding_anchor(fn, loop) if declarations else False
                selection = self._selection(fn, loop)
                if selection is None:
                    if diagnostic_related:
                        self._binding_gate('python_ir_selection', 'ir_selection_unresolved', fn, node=loop.iter)
                    continue
                self._binding_gate('python_ir_selection', 'ir_selection_closed', fn, node=loop.iter)
                assigned, constructed, appended, valid = set(), {}, [], True
                namespace_nodes = set()
                for child in loop.body:
                    if isinstance(child, ast.Assign) and len(child.targets) == 1 and isinstance(child.targets[0], ast.Name):
                        local = child.targets[0].id
                        if local in assigned or local == loop.target.id:
                            valid = False
                        assigned.add(local)
                        value = child.value
                        if not isinstance(value, ast.Call) or not isinstance(value.func, ast.Call):
                            continue
                        dynamic = value.func
                        if (not isinstance(dynamic.func, ast.Name) or dynamic.func.id != 'getattr'
                                or not self.b.resolver.cell(fn.id, 'getattr').startswith('external#')
                                or dynamic.keywords or len(dynamic.args) != 2):
                            continue
                        selector = dynamic.args[1]
                        if (not isinstance(selector, ast.Call) or selector.keywords or len(selector.args) != 1
                                or not self._literal(selector.args[0], 'class')
                                or not isinstance(selector.func, ast.Attribute) or selector.func.attr != 'findtext'
                                or not isinstance(selector.func.value, ast.Name) or selector.func.value.id != loop.target.id):
                            continue
                        path = self._module(fn, dynamic.args[0])
                        if path is None:
                            self._binding_gate('python_module_identity', 'module_identity_unresolved', fn, node=dynamic.args[0])
                            continue
                        self._binding_gate('python_module_identity', 'module_identity_closed', fn, node=dynamic.args[0])
                        classes = []
                        for name in selection.classes:
                            candidate = self.h.cells.get(self.b.units[path].module_id + '#' + name)
                            if candidate is None or not self._constructor_closed(candidate):
                                valid = False; break
                            classes.append(candidate)
                        self._binding_gate('python_constructor_closure',
                                           'constructor_classes_closed' if classes and valid else 'constructor_classes_unresolved',
                                           fn, node=dynamic)
                        if classes and valid:
                            constructed[local] = tuple(sorted(set(classes)))
                            # 只有_module已证唯一模块且XML构造全集闭合，才豁免本次
                            # factory中这个模块表达式的Load节点；同名的其他出现、
                            # registry读写及未知owner绝不继承该节点身份。
                            namespace_nodes.update(id(node) for node in ast.walk(dynamic.args[0]))
                    elif (isinstance(child, ast.Expr) and isinstance(child.value, ast.Call)
                            and isinstance(child.value.func, ast.Attribute) and isinstance(child.value.func.value, ast.Name)
                            and child.value.func.attr == 'append' and len(child.value.args) == 1
                            and not child.value.keywords and isinstance(child.value.args[0], ast.Name)):
                        appended.append((child.value.func.value.id, child.value.args[0].id))
                    else:
                        valid = False
                if not valid or len(appended) != 1:
                    self._binding_gate('python_registry_guard', 'registry_protocol_unresolved', fn, node=loop)
                    continue
                field, instance = appended[0]
                defs = self.b.definitions.get(cls.identity + '#' + field, ())
                if (field not in declarations or declarations[field].lineno >= loop.lineno
                        or instance not in constructed or len(defs) != 1 or defs[0][0] != 'assign'
                        or (identity, '*') in self.h.blocked_fields or (identity, field) in self.h.field_writes):
                    self._binding_gate('python_registry_guard', 'registry_protocol_unresolved', fn, node=loop)
                    continue
                def rejected(reason, child):
                    self._binding_gate('python_registry_guard', reason, fn, node=child)
                if not self._registry_safe(cls.syntax, field, loop, namespace_nodes=namespace_nodes, on_reject=rejected):
                    continue
                self._binding_gate('python_registry_guard', 'registry_guard_accepted', fn, node=loop)
                token = REGISTRY + stable_id('xml_registry', identity, field, selection.sha256)
                self.registries[token] = (self._family(constructed[instance]), selection)
                self.registry_fields[(identity, field)] = token
                self._binding_gate('python_registry_published', 'registry_published', fn, node=loop)

    def _constructor_closed(self, identity, seen=frozenset()):
        """未知外部父类可能改变metaclass/__new__，不能只按子类声明保留构造身份。"""
        if identity in seen or len(seen) >= 16 or (identity, '*') in self.h.blocked_fields:
            return False
        cls = self.h.classes[identity]
        base = self.h.bases.get(identity)
        if base is None:
            return True
        owner = self.b.functions[cls.owner]
        parent = self.h.class_of(base, owner)
        if parent:
            return self._constructor_closed(parent, seen | {identity})
        return base.kind == 'name' and base.name == 'object' and self.b.resolver.cell(owner.id, 'object').startswith('external#')

    @staticmethod
    def _registry_safe(node, field, permitted_loop, *, namespace_nodes=(), on_reject=None):
        allowed = {id(child) for child in ast.walk(permitted_loop)}
        declarations = {id(child) for child in node.body if isinstance(child, ast.Assign)
                        and len(child.targets) == 1 and isinstance(child.targets[0], ast.Name)
                        and child.targets[0].id == field and isinstance(child.value, ast.List) and not child.value.elts}
        def registry_root(value):
            while isinstance(value, ast.Subscript):
                value = value.value
            if id(value) in namespace_nodes and isinstance(getattr(value, 'ctx', None), ast.Load):
                return False
            return ((isinstance(value, ast.Name) and value.id == field)
                    or (isinstance(value, ast.Attribute) and value.attr == field))

        def reject(reason, child):
            if on_reject is not None:
                on_reject(reason, child)
            return False
        for child in ast.walk(node):
            if isinstance(child, (ast.Return, ast.Yield, ast.YieldFrom)) and child.value is not None:
                if any(registry_root(part) for part in ast.walk(child.value)):
                    return reject('registry_return_escape', child)
            if isinstance(child, (ast.Assign, ast.AugAssign, ast.AnnAssign, ast.Delete)):
                targets = child.targets if isinstance(child, (ast.Assign, ast.Delete)) else (child.target,)
                if id(child) not in declarations and any(registry_root(target) for target in targets):
                    return reject('registry_write', child)
                value = getattr(child, 'value', None)
                if value is not None and any(registry_root(part) for part in ast.walk(value)):
                    return reject('registry_alias_escape', child)  # 不追踪registry别名逃逸后再反向写入的效果。
            if isinstance(child, ast.Call):
                fn = child.func
                if ((isinstance(fn, ast.Name) and fn.id in ('setattr', 'delattr'))
                        or (isinstance(fn, ast.Attribute) and fn.attr in ('setattr', 'delattr'))):
                    if (len(child.args) < 2 or not isinstance(child.args[1], ast.Constant)
                            or type(child.args[1].value) is not str or child.args[1].value == field):
                        return reject('registry_dynamic_mutation', child)
                if isinstance(fn, ast.Attribute):
                    if registry_root(fn.value):
                        if id(child) not in allowed or not isinstance(fn.value, ast.Name):
                            return reject('registry_method_escape', child)
                    if isinstance(fn.value, ast.Name) and fn.value.id == field and id(child) not in allowed:
                        return reject('registry_method_escape', child)
                if any(registry_root(part) for arg in (*child.args, *(kw.value for kw in child.keywords))
                       for part in ast.walk(arg)):
                    # item/切片作为实参同样可能让登记表或其内容逃逸，不能只核直接Attribute。
                    return reject('registry_argument_escape', child)
        return True

    def _family(self, classes):
        ids = tuple(sorted(set(classes)))
        if not ids or len(ids) > 64 or any(identity not in self.h.classes for identity in ids):
            return None
        key = FAMILY + stable_id('python_class_set', *ids)
        self.families[key] = ids
        return key

    def _classes(self, role):
        from .python_http import INSTANCE_PREFIX
        if role and role.startswith(INSTANCE_PREFIX):
            identity = role[len(INSTANCE_PREFIX):]
            return (identity,) if identity in self.h.classes else ()
        return self.families.get(role, ())

    def _method(self, identity, name, seen=frozenset()):
        if identity in seen or len(seen) >= 16:
            return None
        cls = self.h.classes[identity]
        own = dict(cls.methods).get(name)
        if own:
            return own
        if any(getattr(node, 'name', None) == name for node in cls.syntax.body):
            return None
        for node in cls.syntax.body:
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Delete)):
                targets = node.targets if isinstance(node, (ast.Assign, ast.Delete)) else (node.target,)
                if any(isinstance(target, ast.Name) and target.id == name for target in targets):
                    return None
        base = self.h.bases.get(identity)
        parent = self.h.class_of(base, self.b.functions[cls.owner]) if base is not None else None
        return self._method(parent, name, seen | {identity}) if parent else None

    def targets(self, callee, caller):
        if callee.kind != 'field' or not callee.args:
            return ()
        classes = self._classes(self.h.role(callee.args[0], caller))
        name = self.h._field(callee)
        if not classes or name is None:
            return ()
        targets = []
        for identity in classes:
            if (identity, '*') in self.h.blocked_fields or (identity, name) in self.h.field_writes:
                return ()
            target = self._method(identity, name)
            if target is None:
                return ()
            targets.append(target)
        return tuple(sorted(set(targets)))

    def role(self, expression, function):
        if self.h.invalidated_container(expression, function):
            return None
        key = (function.id, expression.id)
        if key in self.active or len(self.active) >= 32 or (not self.binding and not self.converged):
            return None
        self.active.add(key)
        try:
            b = self.b
            if expression.kind == 'name':
                cell = b.resolver.cell(function.id, expression.name, b.scopes.get(expression.id, function.id))
                if cell in self.loop_roles:
                    return self.loop_roles[cell]
                if cell in self.parameter_classes:
                    return self._family(self.parameter_classes[cell])
            if expression.kind == 'field' and expression.args:
                name = self.h._field(expression)
                role = self.h.role(expression.args[0], function)
                classes = self._classes(role)
                if classes and name:
                    if any((identity, '*') in self.h.blocked_fields or (identity, name) in self.h.blocked_fields
                           for identity in classes):
                        return None
                    values = {self.registry_fields.get((identity, name)) or self.field_roles.get((identity, name))
                              for identity in classes}
                    if len(values) == 1 and None not in values:
                        return next(iter(values))
                if role == 'http.server.request' and name:
                    if not self.h.request_field_intact(expression.args[0], name, expression, function):
                        return None
                    classes = self.request_classes(expression.args[0], function)
                    if classes and all((identity, name) in self.derived_fields for identity in classes):
                        model = b.catalogue.resolve('python', 'http.server.request.parameters', roles={'source'})
                        if model is not None and self.registries:
                            return 'http.server.request.parameters'
            return None
        finally:
            self.active.remove(key)

    def request_classes(self, expression, function, seen=frozenset()):
        key = (function.id, expression.id)
        if key in seen or len(seen) >= 16:
            return ()
        seen = seen | {key}
        if expression.kind == 'field' and expression.args:
            name = self.h._field(expression)
            classes = self._classes(self.h.role(expression.args[0], function))
            rows = [self.h.field_writes.get((identity, name), ()) for identity in classes]
            if rows and all(len(row) == 1 for row in rows):
                result = set()
                for row in rows:
                    value, fid, _statement = row[0]
                    result.update(self.request_classes(value, self.b.functions[fid], seen))
                return tuple(sorted(result))
            return ()
        if expression.kind != 'name':
            return ()
        cell = self.b.resolver.cell(function.id, expression.name, self.b.scopes.get(expression.id, function.id))
        identity = self.h.receiver_classes.get(cell)
        if identity in self.h.handler_servers:
            return (identity,)
        return self.parameter_requests.get(cell, ())

    def _parse_fields(self):
        # 精确已登记HTTP类的解析赋值协议，不按params字符串或参数名字给予来源。
        for (identity, field), rows in self.h.field_writes.items():
            if identity not in self.h.handler_servers or len(rows) != 1:
                continue
            value, fid, statement = rows[0]
            fn = self.b.functions[fid]
            if (not fn.name.startswith('do_') or (identity, '*') in self.h.blocked_fields
                    or (identity, field) in self.h.blocked_fields or value.kind != 'call'
                    or len(value.args) != 2 or any(value.labels)
                    or self.b.qualify(value.args[0], fn) not in ('urllib.parse.parse_qs', 'urllib.parse.parse_qsl')):
                continue
            query = value.args[1]
            if query.kind != 'field' or self.h._field(query) != 'query' or not query.args:
                continue
            parsed = query.args[0]
            if parsed.kind == 'name':
                cell = self.b.resolver.cell(fid, parsed.name, self.b.scopes.get(parsed.id, fid))
                defs = self.b.definitions.get(cell, ())
                parsed = defs[0][1] if len(defs) == 1 and defs[0][0] == 'assign' else None
                if parsed is not None and not self._defined_before(parsed, fn, query):
                    parsed = None
            if (parsed is None or parsed.kind != 'call' or len(parsed.args) != 2 or any(parsed.labels)
                    or self.b.qualify(parsed.args[0], fn) not in ('urllib.parse.urlparse', 'urllib.parse.urlsplit')):
                continue
            source = parsed.args[1]
            if self.h.role(source, fn) != 'http.server.request.path':
                continue
            self.derived_fields[(identity, field)] = (source.origin, parsed.origin, value.origin, statement.origin)

    def _defined_before(self, value, function, read):
        before = read.origin.point('start_byte')
        if type(before) is not int:
            return False
        for statement in function.body:
            if statement.kind in ('return', 'throw'):
                return False
            if statement.kind == 'assign' and any(item.id == value.id for item in statement.expressions):
                end = statement.origin.point('end_byte')
                return type(end) is int and end <= before
        return False

    @staticmethod
    def _slots(function, call, receiver=None):
        args = ([receiver] if receiver is not None else []) + list(call.args[1:])
        labels = ([''] if receiver is not None else []) + list(call.labels or ('',) * (len(call.args) - 1))
        if len(args) != len(labels) or any(label in ('*', '**') for label in labels):
            return None
        positional, keywords = [], {}
        for value, label in zip(args, labels):
            if label:
                if label in keywords:
                    return None
                keywords[label] = value
            else:
                positional.append(value)
        mapped, index, used = [], 0, set()
        for p in function.parameters:
            if p.kind in ('vararg', 'kwarg', 'rest', 'pattern'):
                return None
            if p.kind != 'keyword_only' and index < len(positional):
                if p.name in keywords:
                    return None
                mapped.append(positional[index]); index += 1
            elif p.name in keywords and p.kind != 'positional_only':
                mapped.append(keywords[p.name]); used.add(p.name)
            else:
                mapped.append(None)
        return tuple(mapped) if index == len(positional) and set(keywords) == used else None

    def _receiver_role(self, callee, caller, target):
        """按实际方法目标分区隐式receiver；共享继承方法保留对应的全部子类。"""
        if callee.kind != 'field' or not callee.args:
            self._binding_gate('python_receiver_role', 'receiver_unresolved', caller, origin=callee.origin, node_id=callee.id)
            return None
        name = self.h._field(callee)
        classes = self._classes(self.h.role(callee.args[0], caller))
        if name is None or not classes:
            self._binding_gate('python_receiver_role', 'receiver_unresolved', caller, origin=callee.origin, node_id=callee.id)
            return None
        # targets()已经验证完整may族的每个类均有闭合方法；这里只对当前fid
        # 求交，不能把另一override的实例散播给本方法，也不能任挑一个类。
        matching = tuple(identity for identity in classes if self._method(identity, name) == target)
        self._binding_gate('python_receiver_role', 'receiver_partitioned' if matching else 'receiver_unresolved',
                           caller, origin=callee.origin, node_id=callee.id)
        return self._family(matching) if matching else None

    def bind(self):
        from .python_http import INSTANCE_PREFIX, REQUEST
        self.binding = True
        original, derived = dict(self.b.parameter_roles), {}
        try:
            self._parse_fields()
            for _round in range(8):
                self.b.budget.poll()
                # 每轮重新计算真实已知入边，冲突/未知实参不被上一轮值掩盖。
                incoming = {}
                for fn in self.b.program.functions:
                    for statement in self.b.statements(fn.body):
                        if statement.kind != 'for_each' or len(statement.expressions) != 1 or len(statement.targets) != 1:
                            continue
                        target = statement.targets[0]
                        if target.kind != 'name':
                            continue
                        token = self.h.role(statement.expressions[0], fn)
                        cell = self.b.resolver.cell(fn.id, target.name, self.b.scopes.get(target.id, fn.id), for_write=True)
                        if token in self.registries and len(self.b.definitions.get(cell, ())) == 1:
                            self.loop_roles[cell] = self.registries[token][0]
                for caller, call in self.calls:
                    identity = self.h.class_of(call.args[0], caller)
                    receiver, targets = None, ()
                    if identity:
                        target = self._method(identity, '__init__')
                        targets = (target,) if target else ()
                    else:
                        targets = self.targets(call.args[0], caller)
                        receiver = call.args[0].args[0] if targets else None
                    for fid in targets:
                        callee = self.b.functions[fid]
                        if identity:
                            from dataclasses import replace
                            receiver = replace(call.args[0], id=stable_id('implicit_instance', call.id, identity),
                                               kind='rule_object', name=INSTANCE_PREFIX + identity, args=())
                        slots = self._slots(callee, call, receiver)
                        if slots is None:
                            continue
                        for index, (p, actual) in enumerate(zip(callee.parameters, slots)):
                            cell = self.b.resolver.cell(fid, p.name, for_write=True)
                            role = (INSTANCE_PREFIX + identity if identity and index == 0 else
                                    self.h.role(actual, caller) if actual is not None else None)
                            if not identity and index == 0:
                                role = self._receiver_role(call.args[0], caller, fid)
                            requests = self.request_classes(actual, caller) if actual is not None and role == REQUEST else ()
                            incoming.setdefault(cell, []).append((role, requests, caller, call))
                updated, classes, requests, proofs = {}, {}, {}, {}
                for cell, rows in incoming.items():
                    defs = self.b.definitions.get(cell, ())
                    if len(defs) != 1 or defs[0][0] != 'parameter' or len(rows) > 64:
                        continue
                    if {row[0] for row in rows} == {REQUEST} and all(row[1] for row in rows):
                        updated[cell] = (REQUEST, '所有纳入的有限配置调用实参均为明确HTTP请求类；真实调度/初始化仍为条件。')
                        requests[cell] = tuple(sorted({cid for row in rows for cid in row[1]}))
                    elif all(self._classes(row[0]) for row in rows):
                        ids = tuple(sorted({cid for row in rows for cid in self._classes(row[0])}))
                        classes[cell] = ids
                        updated[cell] = (self._family(ids), '明确配置及调用协议支持有限实例集合，未宣称唯一接收者。')
                    else:
                        continue
                    proofs[cell] = tuple((row[2].path, row[3].id, row[3].origin.file_sha256) for row in rows)
                protocol_unchanged = classes == self.parameter_classes and requests == self.parameter_requests
                self.parameter_classes, self.parameter_requests, self.parameter_proofs = classes, requests, proofs
                self.b.parameter_roles = {**original, **updated}
                fields = {}
                for key, rows in self.h.field_writes.items():
                    if key in self.h.blocked_fields or (key[0], '*') in self.h.blocked_fields:
                        continue
                    roles = {self.h.role(value, self.b.functions[fid]) for value, fid, _s in rows
                             if self.b.functions[fid].name == '__init__'}
                    if len(rows) == 1 and len(roles) == 1 and None not in roles:
                        value = next(iter(roles))
                        if value == REQUEST or self._classes(value):
                            fields[key] = value
                unchanged = updated == derived and fields == self.field_roles and protocol_unchanged
                self.field_roles = fields
                if unchanged:
                    self.converged = True
                    break
                derived = updated
            if not self.converged:
                self.b.parameter_roles = original
                self.parameter_classes.clear(); self.parameter_requests.clear(); self.parameter_proofs.clear()
                self.loop_roles.clear(); self.field_roles.clear()
        finally:
            self.binding = False
            self._binding_gate('python_dispatch_convergence', 'dispatch_converged' if self.converged else 'dispatch_unresolved')

    def conditions(self, expression, function):
        if not self.converged:
            return []
        result = []
        result.extend(self.namespace_conditions)
        for _token, (_family, config) in self.registries.items():
            result.append('有限配置选择来自' + config.logical_path + '，SHA256=' + config.sha256
                          + '；仅解释已核XML字节中的class选择，不证明实际加载/构造或可达。')
        for cell, rows in self.parameter_proofs.items():
            if not cell.startswith(function.id + '#'):
                continue
            for path, call, digest in rows:
                result.append('参数身份由实际静态调用点' + path + '#' + call + '，SHA256=' + digest + '支持；动态副作用仍须复核。')
        if self.role(expression, function) == 'http.server.request.parameters':
            for (_identity, _field), origins in self.derived_fields.items():
                result.extend('派生请求字段前提' + origin.path + ':' + str(origin.point('start_line'))
                              + '，SHA256=' + origin.file_sha256
                              + '；path→urlparse.query→parse_qs→明确字段写仅为静态协议，未声称赋值已执行。'
                              for origin in origins)
        return sorted(set(result))
