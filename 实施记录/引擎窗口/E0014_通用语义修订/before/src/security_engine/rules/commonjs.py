# 规则私有CommonJS链接只接受可核的字面相对require及唯一直接函数导出，动态变更保留缺口。
"""Source-bound CommonJS function exports, private to the rule stage.

Only unique direct exports and closed literal export objects are linked. No loader,
project imports, execution, directory search, package hooks or dynamic exports.
The original parser/Resolver/public interfaces remain unchanged.
"""
from security_engine.semantics.ir import ImportSpec
from security_engine.semantics.bindings import names
from .bindings import field, expressions


def chain(expr):
    names = []
    while expr.kind in ('field', 'optional_field') and expr.args:
        name = field(expr)
        if name is None:
            return None
        names.append(name); expr = expr.args[0]
    return (expr.name, *reversed(names)) if expr.kind == 'name' else None


class CommonJS:
    # 收集模块直接导出；别名、计算属性、删除、向未知调用传exports等变更使原稳定导出不可用。
    def __init__(self, bindings):
        self.b, self.exports, self.poisoned = bindings, {}, set()
        self.positions, self.initializers = {}, {}
        self._capability_active = set()
        for unit in bindings.program.units:
            if unit.source.language != 'javascript':
                continue
            fn = bindings.functions[unit.module_id]
            direct = {s.id for s in fn.body}
            # 对象导出在赋值当时捕获值，不能用文件末尾的const/let值回填。
            # 只有直接函数声明可提升；条件声明/嵌套写入没有确定初始化时刻。
            for ordinal, stmt in enumerate(fn.body):
                for target in stmt.targets:
                    for name in names(target):
                        self.initializers[bindings.resolver.cell(fn.id, name, bindings.resolver.scope(fn.id, stmt), for_write=True)] = ordinal
                for value in expressions(stmt):
                    self.positions[value.id] = ordinal
                    if (value.kind == 'assign_expr' and value.args and len(stmt.expressions) == 1
                            and stmt.expressions[0].id == value.id):
                        for name in names(value.args[0]):
                            self.initializers[bindings.resolver.cell(fn.id, name, bindings.resolver.scope(fn.id, stmt), for_write=True)] = ordinal
            for stmt in bindings.statements(fn.body):
                for value in expressions(stmt):
                    if value.kind != 'assign_expr' or len(value.args) != 2:
                        continue
                    target = chain(value.args[0])
                    name = None
                    if target == ('module', 'exports'):
                        name = 'default'
                    elif target and len(target) == 3 and target[:2] == ('module', 'exports'):
                        name = target[2]
                    elif target and len(target) == 2 and target[0] == 'exports':
                        cell = bindings.resolver.cell(fn.id, 'exports')
                        if not bindings.definitions.get(cell):
                            name = target[1]
                    if name is None or bindings.definitions.get(bindings.resolver.cell(fn.id, 'module')):
                        continue
                    actual = stmt.id in direct and len(stmt.expressions) == 1 and stmt.expressions[0].id == value.id
                    self.exports.setdefault((fn.path, name), []).append(value.args[1] if actual else None)
        # An aliased/computed/deleted export is NOT a unique stable function
        # export. Do not silently resurrect its earlier direct declaration.
        for fn in bindings.program.functions:
            if fn.language!='javascript':continue
            for stmt in bindings.statements(fn.body):
                for value in expressions(stmt):
                    if value.kind in ('assign_expr','augment_expr')and value.args:
                        target=value.args[0];parts=chain(target)
                        if target.kind in ('field','optional_field')and target.args and self.export_base(target.args[0],fn)=='exports':
                            direct=parts and ((len(parts)==3 and parts[:2]==('module','exports'))or(len(parts)==2 and parts[0]=='exports'))
                            if not direct or value.kind!='assign_expr' or fn.kind!='module':self.poisoned.add(fn.path)
                    if value.kind=='unary'and value.name=='delete'and value.args:
                        target=value.args[0]
                        if target.args and self.export_base(target.args[0],fn)=='exports':self.poisoned.add(fn.path)
                    if value.kind=='call'and any(self.export_base(a,fn)in ('exports','module')for a in value.args[1:]):self.poisoned.add(fn.path)
                    if value.kind in ('assign_expr','augment_expr')and value.args:
                        target=value.args[0]
                        if target.kind in ('field','optional_field')and target.args and self.export_base(target.args[0],fn)=='module':
                            if field(target)!='exports' or value.kind!='assign_expr' or fn.kind!='module':self.poisoned.add(fn.path)
        bindings.ambiguities.update((p,'dynamic or aliased CommonJS export mutation')for p in self.poisoned)

    def export_base(self,expr,fn,seen=frozenset()):
        self.b.budget.poll()
        if expr.kind=='name':
            cell=self.b.resolver.cell(fn.id,expr.name,self.b.scopes.get(expr.id,fn.id));defs=self.b.definitions.get(cell,())
            if not defs and expr.name in ('module','exports'):return expr.name
            if cell not in seen and len(defs)==1 and defs[0][1]is not None:
                return self.export_base(defs[0][1],self.b.functions[defs[0][2]],seen|{cell})
        if expr.kind in ('field','optional_field')and expr.args and field(expr)=='exports'and self.export_base(expr.args[0],fn,seen)=='module':return 'exports'
        return None

    # 只沿唯一静态定义恢复相对require模块，限制深度和循环，不走包加载钩子。
    def module(self, expr, fn, depth=0, seen=frozenset(), at=None):
        self.b.budget.poll(depth=depth)
        if depth > 16:
            return ()
        if expr.kind == 'call' and len(expr.args) == 2 and self.b.qualify(expr.args[0], fn) == 'builtin.require':
            atom = expr.args[1].atom
            if atom and atom[0] == 'str' and atom[1].startswith(('./', '../')):
                spec = ImportSpec('', atom[1], None, True, 0, expr.origin)
                return self.b.resolver.locate(self.b.units[fn.path], spec)
        if expr.kind == 'name':
            cell = self.b.resolver.cell(fn.id, expr.name, self.b.scopes.get(expr.id, fn.id))
            defs = self.b.definitions.get(cell, ())
            if len(defs) == 1 and defs[0][1] is not None and cell not in seen and self.readable(cell, defs, at):
                return self.module(defs[0][1], self.b.functions[defs[0][2]], depth+1, seen|{cell},
                                   self.initializers.get(cell) if at is not None else None)
        return ()

    def readable(self, cell, definitions, at):
        """无捕获点时维持普通调用链接；导出捕获点必须有直接且先行的初始化。"""
        if at is None:
            return True
        position = self.initializers.get(cell)
        return position is not None and (definitions[0][0] == 'function' or position < at)

    # 混用默认替换与具名写入、污染或不完整文件均拒绝唯一导出推断。
    def exported(self, path, name, depth, seen):
        if path in self.poisoned:return ()
        key = ('export', path, name)
        rows = self.exports.get((path, name), ())
        # 单次module.exports对象字面量可按实际键投影；不是任意运行时对象模型。
        # spread/getter/计算键/原型键/重复键，以及随后成员写入都不能恢复成唯一导出。
        defaults = self.exports.get((path, 'default'), ())
        if name != 'default' and defaults:
            if len(defaults) != 1 or defaults[0] is None or defaults[0].kind != 'object':
                return ()
            if any(p == path and n != 'default' for p, n in self.exports):
                return ()
            obj = defaults[0]
            if len(obj.args) % 2:
                return ()
            members = {}
            for key_expr, value in zip(obj.args[::2], obj.args[1::2]):
                if (key_expr.kind != 'literal' or not key_expr.atom or key_expr.atom[0] != 'str'
                        or key_expr.atom[1] in members or key_expr.atom[1] in ('__proto__', 'prototype')):
                    return ()
                members[key_expr.atom[1]] = value
            rows = (members[name],) if name in members else ()
        if key in seen or len(rows) != 1 or rows[0] is None:
            return ()
        unit = self.b.units[path]
        if unit.processing_state in ('failed','not_run') or any(d.reason in ('file_deadline','parser_or_lowering_resource','javascript_parse_failed')for d in unit.diagnostics):
            return ()
        at = self.positions.get(rows[0].id)
        if at is None:
            return ()
        return self.functions(rows[0], self.b.functions[unit.module_id], depth+1, seen|{key}, at)

    def capability(self, expr, fn):
        """只恢复相对require的闭合导出成员能力，不把任意对象成员当库实例。"""
        key = (fn.id, expr.id)
        if key in self._capability_active or len(self._capability_active) >= 16:
            return None
        if expr.kind not in ('field', 'optional_field') or not expr.args or field(expr) is None:
            return None
        if hasattr(self.b, 'js_links') and self.b.js_links.modified(expr, fn):
            return None
        self._capability_active.add(key)
        try:
            paths = self.module(expr.args[0], fn)
            if len(paths) != 1:
                return None
            path, name = paths[0], field(expr)
            if path in self.poisoned:
                return None
            unit = self.b.units[path]
            if (unit.processing_state in ('failed', 'not_run') or any(d.reason in (
                    'file_deadline', 'parse_lower_deadline', 'parser_or_lowering_resource',
                    'javascript_parse_failed', 'javascript_parse_error') for d in unit.diagnostics)):
                return None
            rows = self.exports.get((path, name), ())
            defaults = self.exports.get((path, 'default'), ())
            if defaults:
                # 这里只接受原对象字面量，不模拟任意db对象的逐步组装、getter或动态写入。
                if (len(defaults) != 1 or defaults[0] is None or defaults[0].kind != 'object'
                        or any(p == path and n != 'default' for p, n in self.exports)):
                    return None
                obj = defaults[0]
                if len(obj.args) % 2 or any(label != 'pair' for label in obj.labels):
                    return None
                members = {}
                for key_expr, value in zip(obj.args[::2], obj.args[1::2]):
                    if (key_expr.kind != 'literal' or not key_expr.atom or key_expr.atom[0] != 'str'
                            or key_expr.atom[1] in members or key_expr.atom[1] in ('__proto__', 'prototype')):
                        return None
                    members[key_expr.atom[1]] = value
                rows = (members[name],) if name in members else ()
            if len(rows) != 1 or rows[0] is None or rows[0].id not in self.positions:
                return None
            return self._value_capability(rows[0], self.b.functions[unit.module_id], 0,
                                          frozenset(), self.positions[rows[0].id])
        finally:
            self._capability_active.remove(key)

    def _value_capability(self, expr, fn, depth, seen, at):
        """能力必须来自目录中的明确构造器；普通对象/结构化Model不升级成SQL接口。"""
        self.b.budget.poll(depth=depth)
        if depth > 16:
            return None
        if expr.kind == 'name':
            cell = self.b.resolver.cell(fn.id, expr.name, self.b.scopes.get(expr.id, fn.id))
            defs = self.b.definitions.get(cell, ())
            if cell in seen or len(defs) != 1 or not self.readable(cell, defs, at):
                return None
            # 实例成员在导出模块中被改写，也不能由另一模块的别名复活原API。
            if hasattr(self.b, 'js_links'):
                member = self.b.js_links.member_key(expr, fn)
                if member and self.b.js_links.member_index.get(member[:2]):
                    return None
            if defs[0][1] is not None:
                return self._value_capability(defs[0][1], self.b.functions[defs[0][2]], depth+1,
                                               seen | {cell}, self.initializers.get(cell))
            return None
        if expr.kind in ('call', 'construct') and expr.args:
            target = self.b.qualify(expr.args[0], fn)
            # 目录只声明构造身份，不执行构造器或承诺其成功/驱动版本。
            model = self.b.catalogue.resolve('javascript', target or '', roles={'constructor'})
            if model and model['returns_class'] == 'sequelize.instance':
                if hasattr(self.b, 'js_links') and self.b.js_links.constructor_modified(expr.args[0], fn):
                    return None
                return model['returns_class']
        return None

    # 只链接支持的函数引用／唯一导出，成员已修改或存在多定义时不复活旧绑定。
    def functions(self, expr, fn, depth=0, seen=frozenset(), at=None):
        self.b.budget.poll(depth=depth)
        if depth > 16:
            return ()
        if expr.kind == 'function' and expr.name in self.b.functions:
            return (expr.name,)
        if expr.kind == 'name':
            cell = self.b.resolver.cell(fn.id, expr.name, self.b.scopes.get(expr.id, fn.id))
            defs = self.b.definitions.get(cell, ())
            if cell in seen or len(defs) != 1 or not self.readable(cell, defs, at):
                return ()
            if cell in self.b.function_names:
                return (self.b.function_names[cell],)
            value = defs[0][1]
            if value is not None:
                return self.functions(value, self.b.functions[defs[0][2]], depth+1, seen|{cell},
                                      self.initializers.get(cell) if at is not None else None)
        if expr.kind in ('field', 'optional_field') and expr.args:
            if hasattr(self.b,'js_links') and self.b.js_links.modified(expr,fn):
                return ()
            paths = self.module(expr.args[0],fn,at=at)
            if len(paths) == 1 and field(expr):
                return self.exported(paths[0],field(expr),depth,seen)
        if expr.kind == 'call':
            paths = self.module(expr,fn,at=at)
            if len(paths) == 1:
                return self.exported(paths[0],'default',depth,seen)
        return ()
