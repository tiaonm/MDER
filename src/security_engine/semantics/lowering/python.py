# Python AST按求值结构降为私有语义IR；有限字面量、作用域及完成路径保留，未支持语义显式partial。
"""CPython AST -> ordered private semantic IR. This module does not execute targets."""

from .common import Builder, require_source
from ..ir import Function, Parameter, Handler, ImportSpec, ExportSpec, SemanticError
from ..limits import BudgetStop


class PythonLowerer:
    def __init__(self, builder, ast):
        self.b, self.ast = builder, ast

    def loc(self, node):
        if not hasattr(node, "lineno"):
            return self.b.origin()
        s = self.b.source
        return self.b.origin(s.view_offset(node.lineno, node.col_offset),
                             s.view_offset(node.end_lineno, node.end_col_offset))

    # 保留调用实参顺序、关键字、短路和比较链；超界字面量／推导式副作用／未支持表达式保留未知。
    def expr(self, node, depth=0):
        self.b.budget.poll(depth=depth)
        a, b = self.ast, self.b
        if node is None:
            return b.expr("literal", b.origin(), atom=("null", None))
        o = self.loc(node)
        sub = lambda n: self.expr(n, depth + 1)
        if isinstance(node, a.Constant):
            value = node.value
            kind = "null" if value is None else ("bool" if type(value) is bool else
                    "int" if type(value) is int else "float" if type(value) is float else
                    "str" if type(value) is str else "bytes" if type(value) is bytes else "opaque")
            if (kind == "opaque" or (kind in ("str", "bytes") and len(value) > 4096) or
                    (kind == "float" and (value != value or value in (float("inf"), -float("inf")))) or
                    (kind == "int" and value.bit_length() > 4096)):
                b.issue("literal_not_in_finite_domain", o)
                return b.expr("unknown", o, name="literal_not_in_finite_domain")
            return b.expr("literal", o, atom=(kind, value))
        if isinstance(node, a.Name):
            return b.expr("name", o, name=node.id)
        if isinstance(node, a.Attribute):
            return b.expr("field", o, (sub(node.value),), name=node.attr)
        if isinstance(node, a.Subscript):
            if isinstance(node.slice, a.Slice):
                # 切片不是普通对象字段读取；只描述求值顺序，受限载体与索引由转移层核验。
                item = node.slice
                return b.expr("slice_read", o, (sub(node.value), sub(item.lower), sub(item.upper), sub(item.step)))
            return b.expr("field", o, (sub(node.value), sub(node.slice)))
        if isinstance(node, (a.Tuple, a.List, a.Set)):
            return b.expr("array" if not isinstance(node, a.Set) else "set", o,
                          tuple(sub(x) for x in node.elts))
        if isinstance(node, a.Dict):
            pairs = []
            labels = []
            for key, value in zip(node.keys, node.values):
                pairs.extend((sub(key), sub(value)))
                labels.append("spread" if key is None else "pair")
            return b.expr("object", o, pairs, labels=labels)
        if isinstance(node, a.Call):
            args, labels = [sub(node.func)], []
            for x in node.args:
                labels.append("*" if isinstance(x, a.Starred) else "")
                args.append(sub(x.value if isinstance(x, a.Starred) else x))
            for kw in node.keywords:
                labels.append("**" if kw.arg is None else kw.arg)
                args.append(sub(kw.value))
            return b.expr("call", o, args, labels=labels)
        if isinstance(node, a.BinOp):
            return b.expr("binary", o, (sub(node.left), sub(node.right)), name=type(node.op).__name__)
        if isinstance(node, a.UnaryOp):
            return b.expr("unary", o, (sub(node.operand),), name=type(node.op).__name__)
        if isinstance(node, a.BoolOp):
            return b.expr("logical", o, tuple(sub(v) for v in node.values),
                          name="and" if isinstance(node.op, a.And) else "or")
        if isinstance(node, a.Compare):
            return b.expr("compare_chain", o, (sub(node.left), *(sub(x) for x in node.comparators)),
                          labels=tuple(type(x).__name__ for x in node.ops))
        if isinstance(node, a.IfExp):
            return b.expr("conditional", o, (sub(node.test), sub(node.body), sub(node.orelse)))
        if isinstance(node, a.NamedExpr):
            return b.expr("assign_expr", o, (sub(node.target), sub(node.value)))
        if isinstance(node, a.Lambda):
            fid = self.function(node, "<lambda>", depth + 1)
            return b.expr("function", o, name=fid)
        if isinstance(node, (a.Await, a.Yield, a.YieldFrom)):
            kind = "await" if isinstance(node, a.Await) else "yield"
            b.issue("suspension_semantics_partial", o)
            return b.expr(kind, o, (sub(node.value),), name=type(node).__name__)
        if isinstance(node, a.JoinedStr):
            return b.expr("format", o, tuple(sub(x.value if isinstance(x, a.FormattedValue) else x)
                                            for x in node.values))
        if isinstance(node, a.Starred):
            return b.expr("spread", o, (sub(node.value),))
        if isinstance(node, (a.ListComp, a.SetComp, a.DictComp, a.GeneratorExp)):
            b.issue("comprehension_effects_unknown", o)
            # Python先在外层求最左iter；target及后续iter/filter/body属于隐式局部域，
            # 不能把循环变量当外层未绑定名读取并错误地产生确定异常。主体仍显式未知，
            # 不假装展开推导式、运行自定义迭代器或提前执行生成器主体。
            parts = [sub(node.generators[0].iter)] if node.generators else []
            # walrus会写入最近非推导式作用域。主体不展开求值，但这些可能写不能从
            # 词法绑定集合消失，否则后续会错误保留被重绑的请求/导入身份。
            roots = [value for gen in node.generators for value in gen.ifs]
            roots.extend(gen.iter for gen in node.generators[1:])
            roots.extend((node.key, node.value) if isinstance(node, a.DictComp) else (node.elt,))
            pending = [(value, depth + 1) for value in roots]
            while pending:
                value, nested_depth = pending.pop()
                b.budget.poll(depth=nested_depth)
                if isinstance(value, (a.Lambda, a.FunctionDef, a.AsyncFunctionDef, a.ClassDef)):
                    continue  # 新函数/类内的NamedExpr不属于当前外层词法单元。
                if isinstance(value, a.NamedExpr) and isinstance(value.target, a.Name):
                    marker_origin = self.loc(value)
                    parts.append(b.expr("assign_expr", marker_origin,
                        (sub(value.target), b.expr("unknown", marker_origin, name="comprehension_binding_unknown"))))
                pending.extend((child, nested_depth + 1) for child in a.iter_child_nodes(value))
            return b.expr("comprehension", o, parts,
                          labels=(type(node).__name__, "async" if any(g.is_async for g in node.generators) else "sync"))
        b.issue("expression_unsupported", o, type(node).__name__)
        return b.expr("opaque", o, tuple(sub(x) for x in a.iter_child_nodes(node) if isinstance(x, a.expr)),
                      name=type(node).__name__)

    # 默认值先在外层构造，函数体切换归属后登记global/nonlocal及挂起种类，finally恢复父函数。
    def function(self, node, name, depth):
        a, b = self.ast, self.b
        parent, origin = b.current, self.loc(node)
        fid = b.function_id(name, origin)
        params = []
        positional = [*node.args.posonlyargs, *node.args.args]
        defaults = [None] * (len(positional) - len(node.args.defaults)) + list(node.args.defaults)
        for i, (arg, default) in enumerate(zip(positional, defaults)):
            params.append(Parameter(arg.arg, "positional_only" if i < len(node.args.posonlyargs) else "positional",
                                    self.loc(arg), self.expr(default, depth) if default is not None else None))
        if node.args.vararg:
            params.append(Parameter(node.args.vararg.arg, "vararg", self.loc(node.args.vararg)))
        for arg, default in zip(node.args.kwonlyargs, node.args.kw_defaults):
            params.append(Parameter(arg.arg, "keyword_only", self.loc(arg),
                                    self.expr(default, depth) if default is not None else None))
        if node.args.kwarg:
            params.append(Parameter(node.args.kwarg.arg, "kwarg", self.loc(node.args.kwarg)))
        b.current = fid
        try:
            if isinstance(node, a.Lambda):
                body = (b.stmt("return", self.loc(node.body), (self.expr(node.body, depth),)),)
            else:
                body = self.body(node.body, depth)
            directives = [(x.kind, x.labels) for x in self.walk(body) if x.kind in ("global", "nonlocal")]
            global_ = tuple(sorted({n for k, ns in directives if k == "global" for n in ns}))
            nonlocal_ = tuple(sorted({n for k, ns in directives if k == "nonlocal" for n in ns}))
            exprs = [e for s in self.walk(body) for e in s.expressions]
            pending = list(exprs)
            generator = False
            while pending:
                b.budget.poll()
                item = pending.pop()
                generator = generator or item.kind == "yield"
                pending.extend(item.args)
            async_ = isinstance(node, a.AsyncFunctionDef)
            kind = "async_generator" if async_ and generator else "async" if async_ else "generator" if generator else "function"
            b.functions.append(Function(fid, b.source.path, name, "python", parent, origin,
                                        tuple(params), body, kind, global_, nonlocal_))
        finally:
            b.current = parent
        return fid

    @staticmethod
    def walk(statements):
        pending = list(reversed(statements))
        while pending:
            s = pending.pop()
            yield s
            pending.extend(reversed((*s.body, *s.alternate, *s.cleanup,
                                     *(x for h in s.handlers for x in h.body))))

    def body(self, nodes, depth=0):
        result = []
        for node in nodes:
            result.extend(self.stmt(node, depth + 1))
        return tuple(result)

    # 按顺序展开赋值、分支、循环和try/finally；装饰器替换、类创建及上下文管理器不假装完整模拟。
    def stmt(self, node, depth):
        a, b = self.ast, self.b
        b.budget.poll(depth=depth)
        o = self.loc(node)
        x = lambda n: self.expr(n, depth + 1)
        body = lambda ns: self.body(ns, depth + 1)
        if isinstance(node, (a.FunctionDef, a.AsyncFunctionDef)):
            fid = self.function(node, node.name, depth + 1)
            defaults = tuple(p.default for f in b.functions if f.id == fid for p in f.parameters if p.default is not None)
            decorators = tuple(x(v) for v in node.decorator_list)
            if decorators:
                b.issue("decorator_replacement_unknown", o)
            return (b.stmt("function", o, (*decorators, *defaults), name=fid,
                           targets=(b.expr("name", o, name=node.name),),
                           labels=("decorated",) if decorators else ()),)
        if isinstance(node, a.ClassDef):
            # Keep methods as independent functions, but do not pretend to resolve
            # metaclass/descriptor or class-body execution from a name alone.
            parent = b.current
            fid = b.function_id(node.name, o)
            b.current = fid
            try:
                suite = body(node.body)
                b.functions.append(Function(fid, b.source.path, node.name, "python", parent, o,
                                            (), suite, "class_body", unknowns=("class_creation_unknown",)))
            finally:
                b.current = parent
            b.issue("class_creation_unknown", o)
            return (b.stmt("class", o, tuple(x(v) for v in (*node.bases, *node.decorator_list)),
                           targets=(b.expr("name", o, name=node.name),), name=fid),)
        if isinstance(node, a.Assign):
            return (b.stmt("assign", o, (x(node.value),), tuple(x(t) for t in node.targets)),)
        if isinstance(node, a.AnnAssign):
            if node.value is None:
                return (b.stmt("declare", o, targets=(x(node.target),), labels=("annotation",)),)
            return (b.stmt("assign", o, (x(node.value),), (x(node.target),)),)
        if isinstance(node, a.AugAssign):
            return (b.stmt("augment", o, (x(node.value),), (x(node.target),), name=type(node.op).__name__),)
        if isinstance(node, a.Delete):
            return (b.stmt("delete", o, targets=tuple(x(t) for t in node.targets)),)
        if isinstance(node, a.Expr):
            return (b.stmt("eval", o, (x(node.value),)),)
        if isinstance(node, a.If):
            return (b.stmt("if", o, (x(node.test),), body=body(node.body), alternate=body(node.orelse)),)
        if isinstance(node, a.While):
            return (b.stmt("while", o, (x(node.test),), body=body(node.body), alternate=body(node.orelse)),)
        if isinstance(node, (a.For, a.AsyncFor)):
            if isinstance(node, a.AsyncFor):
                b.issue("async_iteration_unknown", o)
            return (b.stmt("for_each", o, (x(node.iter),), (x(node.target),), body(node.body),
                           body(node.orelse), labels=("async",) if isinstance(node, a.AsyncFor) else ()),)
        if isinstance(node, (a.Break, a.Continue)):
            return (b.stmt("break" if isinstance(node, a.Break) else "continue", o),)
        if isinstance(node, a.Return):
            return (b.stmt("return", o, (x(node.value),)),)
        if isinstance(node, a.Raise):
            return (b.stmt("throw", o, (x(node.exc),)),)
        if isinstance(node, (a.Try, a.TryStar)):
            if isinstance(node, a.TryStar):
                b.issue("exception_group_partial", o)
            handlers = tuple(Handler(self.loc(h), body(h.body), h.name or "",
                                     x(h.type) if h.type is not None else None, h.type is None) for h in node.handlers)
            return (b.stmt("try", o, body=body(node.body), alternate=body(node.orelse),
                           cleanup=body(node.finalbody), handlers=handlers,
                           labels=("exception_group",) if isinstance(node, a.TryStar) else ()),)
        if isinstance(node, (a.With, a.AsyncWith)):
            b.issue("context_manager_unknown", o)
            exprs = tuple(x(i.context_expr) for i in node.items)
            targets = tuple(x(i.optional_vars) for i in node.items if i.optional_vars is not None)
            return (b.stmt("with", o, exprs, targets, body(node.body)),)
        if isinstance(node, (a.Global, a.Nonlocal)):
            return (b.stmt("global" if isinstance(node, a.Global) else "nonlocal", o, labels=tuple(node.names)),)
        if isinstance(node, (a.Import, a.ImportFrom)):
            result = []
            for alias in node.names:
                local = alias.asname or (alias.name.split(".")[0] if isinstance(node, a.Import) else alias.name)
                spec = ImportSpec(local, alias.name if isinstance(node, a.Import) else node.module,
                                  None if isinstance(node, a.Import) else alias.name,
                                  isinstance(node, a.Import), 0 if isinstance(node, a.Import) else node.level, o)
                b.imports.append(spec)
                result.append(b.stmt("import", o, name=local, labels=(str(len(b.imports) - 1),)))
            return tuple(result)
        if isinstance(node, a.Pass):
            return (b.stmt("pass", o),)
        if isinstance(node, a.Assert):
            return (b.stmt("assert", o, (x(node.test),)),)
        b.issue("statement_unsupported", o, type(node).__name__)
        expressions = tuple(x(n) for n in a.iter_child_nodes(node) if isinstance(n, a.expr))
        return (b.stmt("opaque", o, expressions, name=type(node).__name__),)


# 语法版本限定3.8至3.12；.pyi仅登记无运行体，解析失败／局部资源限额与全局取消分别处理。
def lower(source, permit, budget, *, python_minor=12):
    require_source(source, permit, "python")
    if type(python_minor) is not int or not 8 <= python_minor <= 12:
        raise SemanticError("syntax_unsupported")
    b = Builder(source, budget, "python-3." + str(python_minor))
    if source.path.endswith(".pyi"):
        b.issue("declaration_has_no_runtime_body", b.origin())
        return b.finish((), "not_run")
    if not source.path.endswith(".py"):
        raise SemanticError("source_kind_unsupported")
    budget.begin_parse(source)
    try:
        import ast
        tree = ast.parse(source.data.decode("utf-8"), filename=source.path, mode="exec",
                         feature_version=(3, python_minor), type_comments=True)
        budget.poll(force=True)
        return b.finish(PythonLowerer(b, ast).body(tree.body))
    except SyntaxError:
        b.issue("python_parse_failed", b.origin(len(source.data), len(source.data)))
        return b.finish((), "failed")
    except BudgetStop as error:
        if error.reason in ("cancelled", "job_deadline"):
            raise
        budget.file_started = None
        b.issue(error.reason, b.origin())
        return b.finish((), "partial")
    except (MemoryError, RecursionError):
        b.issue("parser_or_lowering_resource", b.origin())
        return b.finish((), "partial")
    finally:
        budget.file_started = None
