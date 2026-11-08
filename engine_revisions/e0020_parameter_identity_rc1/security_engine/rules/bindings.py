# 规则模型身份来自词法单元、导入／构造及受限框架事实，不仅凭函数或参数拼写。
"""Model binding uses lexical cells/imports/constructors, not callee spelling."""
from dataclasses import replace
from hashlib import sha256
from security_engine.semantics.ir import Expr, Statement, Program, stable_id
from security_engine.semantics.bindings import Resolver, names
from security_engine.diagnostics import emit as diagnostic


DBAPI_DRIVERS = frozenset(('sqlite3', 'psycopg2', 'pymysql', 'pymssql', 'cx_Oracle'))


def field(expr):
    if expr.name:
        return expr.name
    if len(expr.args) > 1 and expr.args[1].kind == 'literal' and expr.args[1].atom:
        value = expr.args[1].atom[1]
        return str(value) if type(value) in (str, int) else None
    return None


def expressions(statement):
    pending = list((*statement.expressions, *statement.targets))
    while pending:
        item = pending.pop()
        yield item
        pending.extend(item.args)


def entry_family(language, first_parameter, *, django, express):
    """Framework presence in another language must not overwrite this role."""
    if language == 'python' and django and first_parameter == 'request':
        return 'django'
    if language == 'javascript' and express and first_parameter in ('req', 'request'):
        return 'express'
    return None


class ModelBindings:
    # 收集参数、定义、导入历史及表达式作用域，再建立具名框架角色和JS能力链接；重定义保持歧义。
    def __init__(self, program, catalogue, budget, framework_facts=None, *, auxiliary_configs=()):
        self.program, self.catalogue, self.budget = program, catalogue, budget
        self.resolver = Resolver(program, budget)
        self.functions = {f.id: f for f in program.functions}
        self.units = {u.source.path: u for u in program.units}
        self.framework_facts = framework_facts or {}
        from .config_inputs import AuxiliaryConfig, ConfigInputError, parse_xml_fact
        if (type(auxiliary_configs) is not tuple or len(auxiliary_configs) > 16
                or any(type(item) is not AuxiliaryConfig for item in auxiliary_configs)
                or len({item.logical_path for item in auxiliary_configs}) != len(auxiliary_configs)
                or sum(len(item.content) for item in auxiliary_configs) > 1048576):
            raise ConfigInputError('config_inventory_invalid')
        # M负责外层job/inventory绑定，本核只消费显式typed原件，绝不按路径自行找配置。
        self.xml_selections = tuple(parse_xml_fact(item, budget) for item in auxiliary_configs)
        # 已登记I3来源模型要求明确入口，不把req/request拼写本身升级为来源身份。
        self.explicit_entries = any(m['id'] in ('e-i3.django-input', 'e-i3.express-input') for m in catalogue.models)
        self.orm_origins = {}
        # A project-local replacement for Django is not the approved framework.
        self.external_django = not any(p == 'django.py' or p.startswith('django/') for p in self.units)
        self.definitions, self.imports, self.function_names = {}, {}, {}
        self.import_history = {}
        self.dbapi_choices = {}
        self.scopes, self.parameter_roles, self.sources, self.calls = {}, {}, {}, {}
        # 可能接收者假设绝不写入已证明调用表；旧目录没有hypothesis模型时保持关闭。
        self.possible_calls = {}
        self.entry_conditions = {}
        self.activations, self.ambiguities = set(), set()
        self.usage_gaps = []
        self.project_express = any((s.module or '').removeprefix('node:') == 'express'
                                   for u in program.units for s in u.imports)
        for fn in program.functions:
            for p in fn.parameters:
                cell = self.resolver.cell(fn.id, p.name, for_write=True)
                self.definitions.setdefault(cell, []).append(('parameter', None, fn.id, fn.id))
            for stmt in self.statements(fn.body):
                budget.poll()
                scope = self.resolver.scope(fn.id, stmt)
                for expr in expressions(stmt):
                    self.scopes[expr.id] = scope
                    if expr.kind in ('assign_expr', 'augment_expr') and len(expr.args) > 1:
                        for name in names(expr.args[0]):
                            cell = self.resolver.cell(fn.id, name, scope, for_write=True)
                            value = expr.args[1] if expr.kind == 'assign_expr' else None
                            self.definitions.setdefault(cell, []).append(('assignment_expression', value, fn.id, scope))
                if stmt.kind == 'import' and stmt.labels:
                    spec = self.units[fn.path].imports[int(stmt.labels[0])]
                    cell = self.resolver.cell(fn.id, stmt.name, scope, for_write=True)
                    self.imports[cell] = spec
                    self.import_history.setdefault(cell, []).append(spec)
                    self.definitions.setdefault(cell, []).append(('import', None, fn.id, scope))
                for target in stmt.targets:
                    for name in names(target):
                        cell = self.resolver.cell(fn.id, name, scope, for_write=True)
                        value = stmt.expressions[0] if len(stmt.expressions) == 1 and stmt.kind in ('assign', 'declare', 'with') else None
                        # A destructured import binds a member, never the whole
                        # module. Keep this projection private to API binding;
                        # do not rewrite E1/E2 statements or their runtime state.
                        if value is not None and target.kind == 'object':
                            projected = None
                            for key, member in zip(target.args[::2],target.args[1::2]):
                                if name in set(names(member)) and key.kind=='literal' and key.atom and key.atom[0]=='str':
                                    projected = replace(value,id=stable_id('model_binding_member',value.id,member.id),
                                        kind='field',args=(value,),name=key.atom[1],atom=None,labels=())
                            value = projected
                        self.definitions.setdefault(cell, []).append((stmt.kind, value, fn.id, scope))
                        if stmt.kind == 'function' and stmt.name in self.functions:
                            self.function_names[cell] = stmt.name
        from .python_relations import DbapiRelations
        self.dbapi_relations = DbapiRelations(self, DBAPI_DRIVERS)
        from .commonjs import CommonJS
        self.cjs = CommonJS(self)
        from .api_mutations import ApiMutations
        self.api_mutations = ApiMutations(self)
        from .python_http import HttpRelations
        if catalogue.resolve('python', 'http.server.request.path', roles={'source'}) is not None:
            self.python_http = HttpRelations(self, xml_selections=self.xml_selections)
            self.python_http.bind()
        for fn in program.functions:
            unit = self.units[fn.path]
            # Conditional entry clues are labelled; a parameter name alone is
            # not declared an externally reachable endpoint.
            django = any((s.module or '').startswith('django') for s in unit.imports)
            family = entry_family(fn.language, fn.parameters[0].name, django=django, express=self.project_express) if fn.parameters else None
            if family == 'django' and not self.explicit_entries:
                self.role(fn, 0, 'django.request', 'Django风格参数；路由到达性未静态闭合')
            if family == 'express' and not self.explicit_entries:
                self.role(fn, 0, 'express.request', 'Express项目中的处理器形态；实际路由/中间件条件待核')
                if len(fn.parameters) > 1 and fn.parameters[1].name in ('res', 'response'):
                    self.role(fn, 1, 'express.response', '响应对象的运行时角色仍以框架条件为前提')
        from .js_links import JsLinks
        self.js_links = JsLinks(self)
        # 成员写入检查必须先于路由登记；被替换的app.get不能再授予回调框架身份。
        self.routes()
        self.js_links.bind()
        from .capabilities import CapabilityLinks
        self.capability_links = CapabilityLinks(self)
        from .possible_receivers import PossibleReceivers
        self.possible_receivers = PossibleReceivers(self)
        if self.explicit_entries:
            self.unproven_entries()

    def unproven_entries(self):
        """请求样式字段只能提示缺口，不能反过来证明任何参数是HTTP输入。"""
        from .capabilities import CapabilityGap
        seen = set()
        for fn in self.program.functions:
            params = {p.name:p for p in fn.parameters}
            for stmt in self.statements(fn.body):
                for item in expressions(stmt):
                    self.budget.poll()
                    if item.kind not in ('field','optional_field') or not item.args or field(item) not in ('GET','POST','query','body','params','headers'):
                        continue
                    root = item.args[0]
                    if root.kind != 'name' or root.name not in params:
                        continue
                    cell = self.resolver.cell(fn.id,root.name,self.scopes.get(root.id,fn.id))
                    if cell in self.parameter_roles or cell in seen:
                        continue
                    seen.add(cell)
                    self.capability_links.gaps.append(CapabilityGap(fn.id,root.name,params[root.name].origin,
                        'framework_parameter_identity_unproven'))

    @staticmethod
    def statements(body):
        pending = list(reversed(body))
        while pending:
            stmt = pending.pop()
            yield stmt
            pending.extend(reversed((*stmt.body, *stmt.alternate, *stmt.cleanup,
                                     *(s for h in stmt.handlers for s in h.body))))

    # 只有唯一原始参数定义才能登记条件性角色，已重绑定参数不晋级框架身份。
    def role(self, fn, index, value, condition):
        p = fn.parameters[index]
        cell = self.resolver.cell(fn.id, p.name, for_write=True)
        defs = self.definitions.get(cell, ())
        if len(defs) == 1 and defs[0][0] == 'parameter':
            self.parameter_roles[cell] = (value, condition)

    def namespace_index(self):
        # 复用既有静态声明/覆盖索引，不执行包初始化；缓存归属仍为当前私有Resolver。
        if not hasattr(self.resolver, '_export_links'):
            from security_engine.semantics.static_exports import StaticExports
            self.resolver._export_links = StaticExports(self.resolver)
        return self.resolver._export_links

    @staticmethod
    def namespace_unit_usable(unit):
        # partial可来自无关表达式；解析/资源中断则不能证明声明集合完整。
        return unit.processing_state not in ('failed', 'not_run') and not any(
            d.reason in ('file_deadline', 'parse_lower_deadline', 'parser_or_lowering_resource',
                         'python_parse_failed', 'shared_graph', 'traversal_depth', 'function_population', 'diagnostic_limit')
            for d in unit.diagnostics)

    def python_namespace(self, expr, fn, depth=0, seen=frozenset()):
        """仅恢复唯一词法导入/别名的模块身份，不把父包与子模块两路径当函数候选。"""
        self.budget.poll(depth=depth)
        if fn.language != 'python' or depth > 16 or expr.kind != 'name':
            return ()
        cell = self.resolver.cell(fn.id, expr.name, self.scopes.get(expr.id, fn.id))
        defs = self.definitions.get(cell, ())
        if cell in seen or len(defs) != 1:
            return ()
        owner = self.functions[defs[0][2]]
        unit, index = self.units[owner.path], self.namespace_index()
        # 局部参数/条件导入不继承模块同名import；别名也必须是唯一顶层赋值。
        if (cell != unit.module_id + '#' + expr.name or owner.path in index.blocked
                or not self.namespace_unit_usable(unit)):
            return ()
        rows = index.definitions.get((owner.path, expr.name), ())
        if len(rows) != 1:
            return ()
        if rows[0][0] == 'value' and rows[0][1] is not None:
            return self.python_namespace(rows[0][1], owner, depth + 1, seen | {cell})
        if rows[0][0] != 'import' or cell not in self.imports:
            return ()
        spec = self.imports[cell]
        if spec.namespace:
            # import pkg.child（无as）绑定pkg，不是child；暂不推测这类字段链。
            if spec.module and '.' in spec.module and spec.local == spec.module.split('.')[0]:
                return ()
            paths = self.resolver.locate(unit, spec)
        else:
            paths = index.namespace_paths(unit, spec)
            others = set(self.resolver.locate(unit, spec)) - set(paths)
            for path in others:
                # from pkg import child只有父包未提供同名值/动态导出时，才采用唯一子模块。
                if (not path.endswith('/__init__.py') or not self.namespace_unit_usable(self.units[path])
                        or path in index.blocked or (path, spec.imported) in index.mutated
                        or index.definitions.get((path, spec.imported))):
                    return ()
        if len(paths) != 1 or not self.namespace_unit_usable(self.units[paths[0]]):
            return ()
        return paths

    def python_member_functions(self, expr, fn):
        """按具体顶层声明证明回调；整文件partial不是任意成员已知，也不是全部未知。"""
        paths = self.python_namespace(expr.args[0], fn)
        name, index = field(expr), self.namespace_index()
        if len(paths) != 1 or name is None:
            return ()
        path = paths[0]
        rows = index.definitions.get((path, name), ())
        if path in index.blocked or (path, name) in index.mutated or len(rows) != 1 or rows[0][0] != 'function':
            return ()
        target = self.functions.get(rows[0][1])
        if target is None or target.parent != self.units[path].module_id or target.kind != 'function':
            return ()
        return (target.id,)

    # 本地可解析模块不冒充外部API；Django默认Model需真实框架语法事实且没有项目内替代。
    def imported(self, fn, spec):
        module = (spec.module or '').removeprefix('node:')
        if module == 'hypothesis' or module.startswith('hypothesis.'):
            return None  # 私有假设命名空间不能被源码中的同名包/具名导入自报。
        if module == 'builtin' or module.startswith(('builtin.', 'http.server.request',
                                                    'python.instance.', 'python.family.', 'python.registry.')):
            return None  # 内部运行时/实例标签不是可自报的外部包。
        if fn.language == 'python' and (module == 'dbapi' or module.startswith(('dbapi.', 'builtin.')) or module == 'builtin'):
            # dbapi是本绑定器内部规范身份；任意同名外部包不能凭字符串伪造批准驱动。
            return None
        if fn.language == 'javascript' and any(module == internal or module.startswith(internal + '.')
                for internal in ('sequelize.instance', 'express.router')):
            return None  # 内部实例身份不是一个可按包名自报的外部模块。
        node_builtin = fn.language == 'javascript' and module in ('fs', 'path', 'crypto', 'child_process', 'http', 'https')
        located = self.resolver.locate(self.units[fn.path], spec)
        if not node_builtin and located:
            if self.external_django and fn.language == 'python' and len(located) == 1 and spec.imported:
                # A local class import is not an immutable manager capability:
                # reject module-visible overrides of that imported receiver.
                final = self.framework_facts.get(fn.path, {}).get('imports', {}).get(spec.local)
                if final != (spec.module, spec.imported, spec.level):
                    return None
                target = located[0]
                node = self.framework_facts.get(target, {}).get('models', {}).get(spec.imported)
                if node is not None:
                    self.orm_origins[(fn.path, spec.local)] = (target, node.lineno, self.units[target].source.sha256)
                    return 'django.model'
            return None
        if module.startswith(('.', '/')):
            return None
        if spec.imported and spec.imported not in ('default', '*'):
            result = module + '.' + spec.imported
            if any(result == internal or result.startswith(internal + '.') for internal in
                   ('builtin', 'http.server.request', 'python.instance', 'python.family', 'python.registry')):
                return None
            if fn.language == 'javascript' and any(result == internal or result.startswith(internal + '.')
                    for internal in ('sequelize.instance', 'express.router')):
                return None  # ESM具名导入也不能自报内部实例/方法身份。
            return result
        if fn.language == 'python' and spec.namespace and spec.local == module.split('.')[0]:
            return module.split('.')[0]
        return module

    def dbapi_module(self, cell):
        """批准驱动的条件性选择另由有界合并器解释；初始化与配置未证条件随调用保留。"""
        return self.dbapi_relations.module(cell)

    # 有界递归恢复支持的别名／导入／构造身份，动态属性替换、冲突定义和未支持值返回未知。
    def qualify(self, expr, fn, scope=None, depth=0, seen=frozenset()):
        self.budget.poll(depth=depth)
        if depth > 16:
            return None
        scope = scope or self.scopes.get(expr.id, fn.id)
        if fn.language == 'python' and hasattr(self, 'python_http'):
            if self.python_http.invalidated_container(expr, fn):
                # 已证容器在此读取前被子项/别名写失效，不能从旧initializer重新拼回source能力。
                return None
            role = self.python_http.role(expr, fn)
            if role is not None:
                return self.intact(role, fn)
        if expr.kind == 'name':
            cell = self.resolver.cell(fn.id, expr.name, scope)
            defs = self.definitions.get(cell, ())
            if cell in self.parameter_roles and len(defs) == 1:
                return self.parameter_roles[cell][0]
            if cell in self.imports and len(defs) == 1:
                if (fn.language == 'python' and self.imports[cell].module in DBAPI_DRIVERS
                        and not self.dbapi_relations.definition_available(cell, expr.id)):
                    return None  # 单个批准导入也不能从已证False/失去控制边界的声明中复活。
                return self.intact(self.imported(fn, self.imports[cell]), fn)
            if fn.language == 'python' and cell in self.imports and len(defs) > 1 and self.dbapi_module(cell):
                return self.intact('dbapi', fn)
            if fn.language == 'python' and len(defs) > 1:
                instance = self.dbapi_relations.instance(cell)
                if instance:
                    return self.intact(instance, fn)
            # Only syntax-proven final module imports/classes may resolve a
            # duplicated import. Local/conditional assignments never use this.
            owner = self.resolver.layouts.get(cell.rsplit('#', 1)[0])
            facts = self.framework_facts.get(fn.path, {})
            module_read = fn.kind != 'module' and (owner is None or self.functions[owner.owner].kind == 'module')
            if fn.language == 'python' and self.external_django and module_read:
                final = facts.get('imports', {}).get(expr.name)
                spec = self.imports.get(cell)
                history = self.import_history.get(cell, ())
                identities = {(s.module, s.imported, s.level, s.namespace) for s in history}
                if (final and spec and len(identities) == 1 and all(d[0] == 'import' for d in defs)
                        and final == (spec.module, spec.imported, spec.level)):
                    # Same module-scope API imported twice is one identity, not
                    # two possible receivers. Final AST evidence still excludes
                    # assignments/deletions, conditional-only and conflicting imports.
                    return self.imported(fn, spec)
                if final and spec and all(d[0] == 'import' for d in defs) and final == (spec.module, spec.imported, spec.level):
                    imported = self.imported(fn, spec)
                    if imported == 'django.model':
                        return imported
                node = facts.get('models', {}).get(expr.name)
                if node is not None:
                    self.orm_origins[(fn.path, expr.name)] = (fn.path, node.lineno, self.units[fn.path].source.sha256)
                    return 'django.model'
            if len(defs) == 1 and defs[0][1] is not None and cell not in seen:
                _, value, fid, at = defs[0]
                result = self.qualify(value, self.functions[fid], at, depth + 1, seen | {cell})
                if (fn.language == 'python' and result in ('sqlite3.connection', 'sqlite3.cursor',
                        'dbapi.connection', 'dbapi.cursor')
                        and not self.dbapi_relations.definition_available(cell, expr.id)):
                    return None
                return result
            if cell in self.function_names and len(defs) == 1:
                return 'local:' + self.function_names[cell]
            if defs:
                if len(defs) > 1:
                    self.ambiguities.add((fn.path, expr.name))
                return None
            if cell.startswith('external#'):
                if fn.language == 'javascript' and expr.name in ('__dirname','__filename'):
                    unit=self.units[fn.path]
                    if unit.imports and not unit.exports and not fn.path.endswith('.mjs'):
                        return 'builtin.'+expr.name
                allowed = ({'input', 'str', 'int', 'open', 'eval', 'exec', 'print'} if fn.language == 'python' else
                           {'String', 'Number', 'parseInt', 'eval', 'Function', 'fetch', 'decodeURIComponent', 'process', 'console', 'AbortSignal'})
                if expr.name in allowed:
                    return self.intact('builtin.' + expr.name, fn)
                if fn.language == 'javascript' and expr.name == 'require':
                    return 'builtin.require'
            return None
        if expr.kind in ('field', 'optional_field') and expr.args:
            if hasattr(self, 'js_links') and fn.language == 'javascript' and self.js_links.modified(expr, fn):
                self.ambiguities.add((fn.path, 'modified API member'))
                return None
            if fn.language == 'javascript' and hasattr(self, 'cjs') and hasattr(self.cjs, 'capability'):
                capability = self.cjs.capability(expr, fn)
                if capability:
                    return self.intact(capability, fn)
            name, owner = field(expr), self.qualify(expr.args[0], fn, scope, depth + 1, seen)
            if (fn.language == 'python' and (owner == 'http.server.request'
                    or (owner or '').startswith(('python.instance.', 'python.family.', 'python.registry.')))):
                # 私有实例字段必须由helper证明；失败/改写保护不能靠字符串再拼回来源身份。
                return None
            result = owner + '.' + name if name is not None and owner else None
            if result in ('sequelize.instance', 'express.router', 'dbapi.connection', 'dbapi.cursor'):
                return None  # 这些身份必须来自获准构造/闭合导出，不由普通属性拼出。
            return self.intact(result, fn)
        if expr.kind == 'binary' and expr.name in ('Div', '/') and len(expr.args) == 2 and fn.language == 'python':
            # Path / segment仍是Path；没有已绑定左接收者时不猜重载运算符。
            if self.qualify(expr.args[0], fn, scope, depth + 1, seen) == 'pathlib.Path':
                return 'pathlib.Path'
        if expr.kind == 'literal' and expr.atom and expr.atom[0] == 'str':
            return 'builtin.str.literal'
        if expr.kind in ('call', 'construct') and expr.args:
            target = self.qualify(expr.args[0], fn, scope, depth + 1, seen)
            if target == 'builtin.require' and len(expr.args) == 2 and expr.args[1].atom and expr.args[1].atom[0] == 'str':
                name = expr.args[1].atom[1].removeprefix('node:')
                if name in ('hypothesis', 'builtin') or name.startswith(('hypothesis.', 'builtin.')):
                    return None
                if any(name == internal or name.startswith(internal + '.')
                       for internal in ('sequelize.instance', 'express.router')):
                    return None
                return name if not name.startswith(('.', '/')) else None
            # JSON等已登记来源返回类可继续词法传播；同名普通方法不因此获得请求身份。
            model = self.catalogue.resolve(fn.language, target or '', roles={'constructor', 'flow', 'sanitize', 'source'})
            if model and model['returns_class']:
                if (model['returns_class'] in ('sequelize.instance', 'express.router') and hasattr(self, 'js_links')
                        and self.js_links.constructor_modified(expr.args[0], fn)):
                    self.ambiguities.add((fn.path, 'modified registered constructor prototype'))
                    return None
                return model['returns_class']
            if expr.kind == 'call' and hasattr(self, 'capability_links'):
                return self.capability_links.return_role(expr, fn)
        return None

    def intact(self, target, fn):
        if hasattr(self, 'api_mutations') and self.api_mutations.modified(target):
            self.ambiguities.add((fn.path, 'modified API member: ' + target))
            return None
        if (target == 'dbapi.connect' and hasattr(self, 'api_mutations')
                and any(self.api_mutations.modified(driver + '.connect') for driver in DBAPI_DRIVERS)):
            # 另一个明确驱动别名上的connect改写也不能在抽象家族身份中复活。
            self.ambiguities.add((fn.path, 'modified approved DB-API connect'))
            return None
        return target

    def local_functions(self, expr, fn):
        if fn.language == 'python' and hasattr(self, 'python_http'):
            targets = self.python_http.targets(expr, fn)
            if targets:
                return targets
        if fn.language == 'javascript' and hasattr(self, 'cjs'):
            found = self.cjs.functions(expr, fn)
            if found:
                return found
        if expr.kind == 'function' and expr.name in self.functions:
            return (expr.name,)
        if expr.kind == 'name':
            cell = self.resolver.cell(fn.id, expr.name, self.scopes.get(expr.id, fn.id))
            if cell in self.function_names and len(self.definitions.get(cell, ())) == 1:
                return (self.function_names[cell],)
            # lambda在既有lowerer中已经是Function表达式；只有唯一直接赋值可恢复原声明。
            # 不把动态返回、别名多写、同名参数或任意“看似透明”函数推断成已知目标。
            defs = self.definitions.get(cell, ())
            if fn.language == 'python' and len(defs) == 1:
                kind, value, _fid, _at = defs[0]
                target = self.functions.get(value.name) if value is not None and value.kind == 'function' else None
                if (kind == 'assign' and target is not None and target.language == 'python'
                        and target.kind == 'function' and self.dbapi_relations.lambda_available(cell, expr.id)):
                    return (target.id,)
            value = self.resolver.import_value(fn.id, expr.name)
            return tuple(sorted(value.functions & self.functions.keys())) if value and not value.unknowns else ()
        if expr.kind == 'field' and expr.args and expr.args[0].kind == 'name':
            if fn.language == 'python':
                return self.python_member_functions(expr, fn)
            value = self.resolver.import_value(fn.id, expr.args[0].name)
            if value is not None and field(expr):
                member = self.resolver.module_member(value.points, field(expr))
                return tuple(sorted(member.functions & self.functions.keys())) if not member.unknowns else ()
        return ()

    # 静态路由关联只为实际处理器参数附条件身份，不证明运行时到达或权限。
    def routes(self):
        for fn in self.program.functions:
            for stmt in self.statements(fn.body):
                for expr in expressions(stmt):
                    if expr.kind != 'call' or not expr.args:
                        continue
                    target = self.qualify(expr.args[0], fn)
                    model = self.catalogue.resolve(fn.language, target or '', roles={'route'})
                    if model is None:
                        diagnostic('binding', origin=expr.origin, function_id=fn.id, node_id=expr.id,
                                   operation='route_registration', target=target,
                                   reason='route_model_unresolved', registered=True)
                        continue
                    # Flask路径参数不是请求对象；路由角色仅在已有明确框架语义中登记。
                    family = ('django' if fn.language == 'python' and (target or '').startswith(('django.urls.', 'django.conf.urls.'))
                              else 'express' if fn.language == 'javascript' and (target or '').startswith('express.') else None)
                    if family is None:
                        continue
                    self.activations.add((model['id'], target))
                    for argument in expr.args[1:]:
                        for fid in self.local_functions(argument, fn):
                            handler = self.functions[fid]
                            diagnostic('binding', origin=expr.origin, function_id=fn.id,
                                       node_id=expr.id, operation='route_handler', target=target,
                                       model_id=model['id'], reason='route_handler_related', registered=True)
                            if family == 'express' and (len(handler.parameters) >= 4 or any(
                                    p.kind in ('rest', 'pattern') for p in handler.parameters)):
                                # Express错误中间件按四参(err,req,res,next)识别，不能套普通处理器槽。
                                # 当前不建模其错误传播/默认形参数量条件，保留精确声明缺口而非伪造来源。
                                self.usage_gaps.append((handler.origin, handler.id, expr.id,
                                                        'express_error_middleware_role_not_supported'))
                                continue
                            if handler.parameters:
                                condition = '静态路由登记关联原声明；不证明包初始化、运行时可达或权限'
                                declaration = next((s for s in self.functions[handler.parent].body
                                                    if s.kind == 'function' and s.name == fid), None) if handler.parent in self.functions else None
                                if ('decorator_replacement_unknown' in handler.unknowns
                                        or declaration is not None and 'decorated' in declaration.labels):
                                    condition += '；原声明体仅条件适用，装饰器替换/透传未证实'
                                self.role(handler, 0, family + '.request', condition)
                                self.entry_conditions.setdefault(fid, set()).add(condition + '；登记来自' + fn.path + '#' + expr.id
                                    + '，SHA256=' + expr.origin.file_sha256 + '；目标声明SHA256=' + handler.origin.file_sha256)
                                if family == 'express' and len(handler.parameters) > 1:
                                    self.role(handler, 1, 'express.response', '静态处理器响应参数关联')

    # 只改内部私有IR以绑定获准模型，来源token绑定源摘要和节点；不改源字节或执行源码。
    def transform(self):
        from .parameter_bindings import MODEL as PARAMETER_MODEL, ParameterBindings
        parameter_bindings = ParameterBindings(self)
        from .python_slots import SlotBindings
        from .library_bindings import LibraryBindings
        slot_bindings = SlotBindings(self)
        library_bindings = LibraryBindings(self, slot_bindings)

        def closed_capture(value, consumer, scope, seen=()):
            """只重求获准纯标量初始化；静态const索引本身不证明任意call纯。"""
            if len(seen) >= 16 or value.name in seen:
                return None
            found = self.namespace_index().capture_initializer(consumer, value.name, scope)
            if found is None:
                return None
            initializer, module, declaration = found
            if declaration.path != value.origin.path or declaration.file_sha256 != value.origin.file_sha256:
                return None
            nested_seen = (*seen, value.name)

            def pure(node):
                self.budget.poll()
                if node.kind == 'literal' and node.atom and node.atom[0] == 'str':
                    return node
                if node.kind == 'name':
                    target = self.qualify(node, module)
                    model = self.catalogue.resolve('javascript', target or '', roles={'intrinsic'})
                    if model and target in ('builtin.__dirname', 'builtin.__filename'):
                        return node
                    return closed_capture(node, consumer, scope, nested_seen)
                if node.kind == 'binary' and node.name == '+' and len(node.args) == 2:
                    parts = tuple(pure(x) for x in node.args)
                    return replace(node, args=parts) if all(x is not None for x in parts) else None
                if node.kind == 'call' and node.args and not any(x in ('*', '**') for x in node.labels):
                    target = self.qualify(node.args[0], module)
                    model = self.catalogue.resolve('javascript', target or '', roles={'flow'})
                    if (model is None or model['returns_type'] != 'str' or model['condition'] != 'always'
                            or target not in ('path.join', 'path.resolve', 'path.normalize', 'path.dirname',
                                              'path.basename', 'path.extname')):
                        return None
                    parts = tuple(pure(x) for x in node.args[1:])
                    return replace(node, args=(node.args[0], *parts)) if all(x is not None for x in parts) else None
                return None

            prepared = pure(initializer)
            if prepared is None:
                return None
            cell = self.resolver.cell(consumer.id, value.name, scope)
            # 保留原读取节点与真实初始化节点的Origin；执行时真实state优先，不覆盖TDZ或已有写。
            return replace(value, kind='rule_closed_capture', args=(expr(prepared, module),), labels=(cell,))

        def expr(value, fn, *, guard=False):
            self.budget.poll()
            scope = self.scopes.get(value.id, fn.id)
            if (not guard and fn.language == 'python' and hasattr(self, 'python_http')
                    and self.python_http.invalidated_container(value, fn)):
                row = (value.origin, fn.id, value.id, 'derived_request_container_written_before_use')
                if row not in self.usage_gaps:
                    self.usage_gaps.append(row)
            if not guard and fn.language == 'javascript' and value.kind == 'name':
                target=self.qualify(value,fn,scope)
                intrinsic=self.catalogue.resolve('javascript',target or '',roles={'intrinsic'})
                if intrinsic:
                    self.activations.add((intrinsic['id'],target))
                    return replace(value,kind='rule_intrinsic',name=intrinsic['id'])
                if target in ('express.application','express.router'):
                    cell=self.resolver.cell(fn.id,value.name,scope)
                    owner=self.resolver.layouts.get(cell.rsplit('#',1)[0])
                    if owner and owner.owner != fn.id and self.functions[owner.owner].kind == 'module':
                        # A specific source-proved framework constructor, NOT
                        # arbitrary captured globals or a local TDZ repair.
                        return replace(value,kind='rule_object',name=target)
                captured = closed_capture(value, fn, scope)
                if captured is not None:
                    return captured
            if not guard and value.kind == 'name' and self.qualify(value, fn, scope) == 'django.model':
                # Proved default Model class import; not a fabricated closure or
                # an arbitrary unbound global. Operations on it remain unknown
                # unless separately modelled (filter/save/construct may throw).
                return replace(value, kind='rule_object', name='django.model')
            if fn.language == 'python':
                # 私有运算协议保留原顺序各求一次；未知比较仍沿原副作用路径。
                comparisons = {'Eq', 'NotEq', 'Lt', 'LtE', 'Gt', 'GtE', 'Is', 'IsNot', 'In', 'NotIn'}
                operators = value.labels if value.kind == 'compare_chain' else (value.name,)
                if (value.kind in ('binary', 'compare_chain') and len(value.args) >= 2
                        and len(operators) == len(value.args) - 1 and all(op in comparisons for op in operators)):
                    return replace(value, kind='rule_python_compare', name='', labels=operators,
                                   args=tuple(expr(argument, fn) for argument in value.args))
                if (value.kind == 'call' and len(value.args) == 1 and value.args[0].kind == 'field'
                        and value.args[0].name == 'keys' and len(value.args[0].args) == 1
                        and parameter_bindings.container(value.args[0].args[0], fn)):
                    return replace(value, kind='rule_parameter_keys', name='', labels=(),
                                   args=(expr(value.args[0].args[0], fn),))
            if not guard and fn.language == 'python':
                access = parameter_bindings.access(value, fn)
                if access is not None:
                    model, target = access.model, access.target
                    token = 'source:' + sha256((value.origin.file_sha256 + value.id + model['id']).encode()).hexdigest()
                    self.sources[token] = {'token': token, 'model': model, 'target': target,
                        'origin': value.origin, 'function_id': fn.id,
                        'conditions': ['接口身份来自静态绑定；框架/运行时按声明模型提供此输入时适用。',
                            '仅按已证HTTP parse_qs参数容器、未改写字段和读取/索引正常完成分支适用；缺键、None与越界异常不视为已获得参数内容。']
                            + sorted(self.entry_conditions.get(fn.id, ())) + self.capability_links.conditions(value, fn)
                            + self.python_http.conditions(value, fn) + self.python_http.conditions(access.receiver, fn)}
                    self.activations.add((model['id'], target))
                    diagnostic('binding', origin=value.origin, function_id=fn.id, node_id=value.id,
                               operation='source_binding', target=target, model_id=model['id'],
                               reason='source_model_bound', registered=True)
                    # 最外层完整读取只登记一次；不能先把get改为str再对它伪造列表索引。
                    return replace(value, kind='rule_parameter_access', name=token, atom=None,
                                   args=tuple(expr(argument, fn) for argument in access.arguments), labels=access.labels)
                container_identity = parameter_bindings.container_identity(value, fn) if value.kind == 'field' else None
                if container_identity is not None:
                    # 承载器没有具名来源，原field仅作一次实际guard求值。name别名只读其
                    # 已有运行值，不重放initializer或把重赋后的值重新铸为新参数容器。
                    return replace(value, kind='rule_parameter_container', name='', atom=None,
                                   args=(expr(value, fn, guard=True),), labels=('parse_qs', container_identity))
            if fn.language == 'python':
                # guard也只按已证plain/stdlib身份读值；不重复执行字段初始化或目标函数。
                plan = library_bindings.plan(value, fn) or slot_bindings.plan(value, fn)
                if plan is not None:
                    self.entry_conditions.setdefault(fn.id, set()).update(plan.conditions)
                    if plan.kind == 'rule_library_value' and plan.labels == ('library-v1', 'morsel_value'):
                        # 当前只闭合Cookie成功值为内建str的协议，未建立内容source映射；
                        # 将这一限制保在已有公开gap投影，不能把无具名候选说成安全。
                        self.usage_gaps.append((value.origin, fn.id, value.id, 'cookie_content_provenance_unresolved'))
                    return replace(value, kind=plan.kind, name=plan.name, labels=plan.labels, atom=plan.atom,
                                   args=tuple(expr(argument, fn) for argument in plan.arguments))
            if not guard and value.kind in ('field', 'optional_field', 'call'):
                target = self.qualify(value.args[0], fn, scope) if value.kind == 'call' and value.args else self.qualify(value, fn, scope)
                model = self.catalogue.resolve(fn.language, target or '', roles={'source'})
                if fn.language == 'python' and model is not None and model['id'] == PARAMETER_MODEL:
                    # 此prefix目录身份不再把任意成员/getlist/parse_qsl直接扁平化为str。
                    # 未获上面专属parse_qs读取证明的关系保持普通未知语义；headers等旧源不变。
                    model = None
                method_source = target in ('flask.request.get_json', 'express.request.get', 'express.request.header',
                                           'http.server.request.rfile.read', 'http.server.request.rfile.readline')
                allowed = (value.kind == 'call' if method_source else value.kind != 'call' or target == 'builtin.input' or
                           (target or '').rsplit('.', 1)[-1] in ('get', 'getlist', 'get_json', 'header'))
                if model and allowed:
                    token = 'source:' + sha256((value.origin.file_sha256 + value.id + model['id']).encode()).hexdigest()
                    self.sources[token] = {'token': token, 'model': model, 'target': target,
                        'origin': value.origin, 'function_id': fn.id,
                        'conditions': ['接口身份来自静态绑定；框架/运行时按声明模型提供此输入时适用。']
                            + sorted(self.entry_conditions.get(fn.id, ())) + self.capability_links.conditions(value, fn)
                            + (self.python_http.conditions(value, fn) if fn.language == 'python' and hasattr(self, 'python_http') else [])}
                    self.activations.add((model['id'], target))
                    diagnostic('binding', origin=value.origin, function_id=fn.id, node_id=value.id,
                               operation='source_binding', target=target, model_id=model['id'],
                               reason='source_model_bound', registered=True)
                    actual = value.args[1:] if value.kind == 'call' else ()
                    return replace(value, kind='rule_source', name=token, args=tuple(expr(x, fn) for x in actual))
            if value.kind in ('call', 'optional_call', 'construct') and value.args:
                target = self.qualify(value.args[0], fn, scope)
                python_conditions = self.dbapi_relations.conditions(value.args[0], fn) if fn.language == 'python' else ()
                for reason in python_conditions:
                    self.usage_gaps.append((value.origin, fn.id, value.id, reason))
                model = self.catalogue.resolve(fn.language, target or '', roles={'sink', 'flow', 'sanitize', 'constructor', 'route', 'structural', 'opaque', 'callback'})
                if (model and model['role'] == 'constructor' and fn.language == 'javascript'
                        and model['returns_class'] in ('express.router', 'sequelize.instance')
                        and self.js_links.constructor_modified(value.args[0], fn)):
                    # 实例派生与调用登记复用同一身份/改写门，不能一个拒绝另一个报model_bound。
                    diagnostic('binding', origin=value.origin, function_id=fn.id, node_id=value.id,
                               operation=value.kind, target=target, model_id=model['id'],
                               reason='constructor_identity_or_mutation_unresolved', registered=True)
                    model = None
                if target in ('builtin.str.literal.format', 'builtin.str.format', 'builtin.str.literal.join', 'builtin.str.join') and value.args[0].kind not in ('field', 'optional_field'):
                    model = None  # 方法别名没有此处可证明的实际receiver，不把bound method当字符串。
                if model:
                    diagnostic('binding', origin=value.origin, function_id=fn.id, node_id=value.id,
                               operation=value.kind, target=target, model_id=model['id'],
                               reason='call_model_bound', registered=True)
                    conditions = []
                    if fn.language == 'python':
                        for reason in python_conditions:
                            conditions.append('Python条件性DB-API绑定缺口：' + reason + '；仅分析成功初始化的正常调用分支。')
                    if (target or '').startswith('dbapi.'):
                        conditions.append('仅静态批准DB-API驱动选择与构造身份；具体驱动、配置分支可达、连接成功及paramstyle仍需复核。')
                    if target == 'sequelize.instance.query':
                        conditions.append('仅在已证明闭合普通字段装配、正常模块初始化及获准Sequelize构造成功时适用；真实配置、驱动、部署与初始化异常仍须复核。')
                    if target == 'django.model.objects.raw':
                        pending = [value.args[0]]
                        while pending:
                            part = pending.pop(); pending.extend(part.args)
                            origin = self.orm_origins.get((fn.path, part.name)) if part.kind == 'name' else None
                            if origin:
                                conditions.append('Django默认objects模型身份来自' + origin[0] + ':' + str(origin[1]) + '，SHA256=' + origin[2] + '；动态改写/自定义管理器不在本模型范围。')
                    self.calls[value.id] = {'model': model, 'target': target, 'origin': value.origin, 'conditions': conditions}
                    self.activations.add((model['id'], target))
                    callee = value.args[0]
                    receiver = callee.args[0] if callee.kind in ('field', 'optional_field') else callee
                    guard_expr = expr(receiver, fn, guard=True)
                    bound = replace(callee, kind='rule_callee', name='model:' + model['id'], args=(guard_expr,))
                    if target in ('builtin.str.literal.format', 'builtin.str.format', 'builtin.str.literal.join', 'builtin.str.join'):
                        # bound format的模板在实际receiver；额外参数是否使用由受限字段投影决定。
                        actual = (receiver, *value.args[1:])
                        labels = ('', *(value.labels or ('',) * (len(value.args) - 1)))
                        self.calls[value.id]['conditions'].append('字符串格式化仅受限字面字段投影；转换/任意对象效果未证明')
                        return replace(value, args=(bound, *(expr(x, fn) for x in actual)), labels=labels)
                    from .path_effects import receiver_argument
                    if receiver_argument(target, model):
                        # Path.read_text()的路径在receiver而非内容/mode槽；真实注入值和证明一起求值。
                        actual = (receiver, *value.args[1:])
                        labels = ('', *(value.labels or ('',) * (len(value.args) - 1)))
                        self.calls[value.id]['conditions'].append('路径参数来自明确Path实例receiver；未执行文件操作或证明根目录/符号链接约束。')
                        return replace(value, args=(bound, *(expr(x, fn) for x in actual)), labels=labels)
                    return replace(value, args=(bound, *(expr(x, fn) for x in value.args[1:])))
                diagnostic('binding', origin=value.origin, function_id=fn.id, node_id=value.id,
                           operation=value.kind, target=target, reason='call_model_unresolved', registered=True)
                if fn.language == 'python' and value.kind == 'call' and hasattr(self, 'python_http'):
                    targets = self.python_http.targets(value.args[0], fn)
                    if targets and value.args[0].kind == 'field' and value.args[0].args:
                        receiver = value.args[0].args[0]
                        bound = replace(value.args[0], kind='rule_local_callee_set', name='',
                                        args=(expr(receiver, fn, guard=True),), labels=tuple(sorted(targets)))
                        # Python绑定实例方法的self是真正第0实参，非按全部形参撒来源；多目标仍有限may集。
                        return replace(value, args=(bound, expr(receiver, fn), *(expr(x, fn) for x in value.args[1:])),
                                       labels=('', *(value.labels or ('',) * (len(value.args) - 1))))
                if fn.language == 'javascript' and value.kind == 'call':
                    assumed = self.possible_receivers.resolve(value.args[0], fn)
                    if assumed is not None:
                        hypothesis_model = self.catalogue.resolve('javascript', assumed['target'], roles={'sink'})
                        if hypothesis_model is not None and hypothesis_model['id'] == assumed['model_id']:
                            reasons = tuple(sorted(set(assumed['reasons']) | {'possible_receiver_identity'}))
                            self.possible_calls[value.id] = {
                                'model': hypothesis_model, 'target': assumed['target'], 'origin': value.origin,
                                'reasons': reasons, 'provenance': assumed['provenance'],
                                'conditions': ['可能接收者身份未证明；仅在获准构造、模块初始化及明确字段仍保持该实例、query成员仍为该API时适用。']}
                            self.activations.add((hypothesis_model['id'], assumed['target']))
                            for reason in reasons:
                                self.usage_gaps.append((value.origin, fn.id, value.id, reason))
                            diagnostic('binding', origin=value.origin, function_id=fn.id, node_id=value.id,
                                       operation=value.kind, target=assumed['target'], model_id=hypothesis_model['id'],
                                       reason='possible_receiver_identity', registered=True)
                            # callee仍先求真实接收者guard，保留可能异常；只有实参正常求值才会进入假设模型。
                            receiver = value.args[0].args[0]
                            bound = replace(value.args[0], kind='rule_possible_callee',
                                            name='model:' + hypothesis_model['id'], args=(expr(receiver, fn, guard=True),))
                            return replace(value, args=(bound, *(expr(x, fn) for x in value.args[1:])))
                if fn.language == 'python' and value.kind == 'call' and value.args[0].kind == 'name':
                    targets = self.local_functions(value.args[0], fn)
                    if len(targets) == 1:
                        # 捕获模块lambda时开放入口没有执行模块赋值；只按唯一源声明授予条件目标。
                        # 本地lambda仍由rule_local_callee原guard检查初始化，不跳过unbound语义。
                        cell = self.resolver.cell(fn.id, value.args[0].name, scope)
                        defs = self.definitions.get(cell, ())
                        if (len(defs) == 1 and defs[0][0] == 'assign' and defs[0][1] is not None
                                and defs[0][1].kind == 'function'):
                            bound = replace(value.args[0], kind='rule_local_callee', name=targets[0],
                                            args=(expr(value.args[0], fn, guard=True),))
                            return replace(value, args=(bound, *(expr(x, fn) for x in value.args[1:])))
                if fn.language == 'javascript' and value.kind == 'call':
                    targets = self.js_links.targets(value.args[0], fn)
                    callee = value.args[0]
                    relative_function = (len(targets)==1 and self.functions[targets[0]].path!=fn.path
                        and not self.js_links.modified(callee,fn))
                    if (len(targets) == 1 and (relative_function or (callee.kind in ('field','optional_field')
                            and len(self.js_links.instance(callee.args[0],fn)) == 1))):
                        # The actual source call still uses the native summary
                        # engine and argument/evidence binding. No source token
                        # is created just because a parameter has a familiar name.
                        bound = replace(callee, kind='rule_local_callee', name=targets[0],
                                        args=(expr(callee.args[0] if callee.kind in ('field','optional_field')else callee, fn, guard=True),))
                        return replace(value, args=(bound, *(expr(x, fn) for x in value.args[1:])))
            return replace(value, args=tuple(expr(x, fn, guard=guard) for x in value.args))

        def statement(value, fn):
            return replace(value, expressions=tuple(expr(x, fn) for x in value.expressions),
                           targets=tuple(expr(x, fn, guard=True) for x in value.targets),
                           body=tuple(statement(x, fn) for x in value.body),
                           alternate=tuple(statement(x, fn) for x in value.alternate),
                           cleanup=tuple(statement(x, fn) for x in value.cleanup),
                           handlers=tuple(replace(h, body=tuple(statement(x, fn) for x in h.body),
                                                  test=expr(h.test, fn) if h.test else None) for h in value.handlers))
        units = tuple(replace(u, functions=tuple(replace(fn, body=tuple(statement(s, fn) for s in fn.body))
                                                 for fn in u.functions)) for u in self.program.units)
        return Program(units)
