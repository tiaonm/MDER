# 规则私有CommonJS链接只接受可核的字面相对require及唯一直接函数导出，动态变更保留缺口。
"""Source-bound CommonJS function exports, private to the rule stage.

Only unique direct exports and literal relative require are linked. No loader,
project imports, execution, directory search, package hooks or dynamic exports.
The original parser/Resolver/public interfaces remain unchanged.
"""
from security_engine.semantics.ir import ImportSpec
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
        for unit in bindings.program.units:
            if unit.source.language != 'javascript':
                continue
            fn = bindings.functions[unit.module_id]
            direct = {s.id for s in fn.body}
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
                    if value.kind=='call'and any(self.export_base(a,fn)=='exports'for a in value.args[1:]):self.poisoned.add(fn.path)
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
    def module(self, expr, fn, depth=0, seen=frozenset()):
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
            if len(defs) == 1 and defs[0][1] is not None and cell not in seen:
                return self.module(defs[0][1], self.b.functions[defs[0][2]], depth+1, seen|{cell})
        return ()

    # 混用默认替换与具名写入、污染或不完整文件均拒绝唯一导出推断。
    def exported(self, path, name, depth, seen):
        if path in self.poisoned:return ()
        key = ('export', path, name)
        rows = self.exports.get((path, name), ())
        # Mixing replacement of module.exports with named writes needs an
        # ordering/prototype model we do not claim. Keep it unresolved.
        if name != 'default' and (path,'default') in self.exports:
            return ()
        if key in seen or len(rows) != 1 or rows[0] is None:
            return ()
        unit = self.b.units[path]
        if unit.processing_state in ('failed','not_run') or any(d.reason in ('file_deadline','parser_or_lowering_resource','javascript_parse_failed')for d in unit.diagnostics):
            return ()
        return self.functions(rows[0], self.b.functions[unit.module_id], depth+1, seen|{key})

    # 只链接支持的函数引用／唯一导出，成员已修改或存在多定义时不复活旧绑定。
    def functions(self, expr, fn, depth=0, seen=frozenset()):
        self.b.budget.poll(depth=depth)
        if depth > 16:
            return ()
        if expr.kind == 'function' and expr.name in self.b.functions:
            return (expr.name,)
        if expr.kind == 'name':
            cell = self.b.resolver.cell(fn.id, expr.name, self.b.scopes.get(expr.id, fn.id))
            defs = self.b.definitions.get(cell, ())
            if cell in seen or len(defs) != 1:
                return ()
            if cell in self.b.function_names:
                return (self.b.function_names[cell],)
            value = defs[0][1]
            if value is not None:
                return self.functions(value, self.b.functions[defs[0][2]], depth+1, seen|{cell})
        if expr.kind in ('field', 'optional_field') and expr.args:
            if hasattr(self.b,'js_links') and self.b.js_links.modified(expr,fn):
                return ()
            paths = self.module(expr.args[0],fn)
            if len(paths) == 1 and field(expr):
                return self.exported(paths[0],field(expr),depth,seen)
        if expr.kind == 'call':
            paths = self.module(expr,fn)
            if len(paths) == 1:
                return self.exported(paths[0],'default',depth,seen)
        return ()
