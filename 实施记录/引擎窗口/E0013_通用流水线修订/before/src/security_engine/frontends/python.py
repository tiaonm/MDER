# Python语法前端只解析文本为内部节点与词法绑定，不导入、编译执行或调用项目源码。
"""CPython AST frontend. Parses text only; never compiles/executes user modules."""

from .base import Options, require_python_runtime
from ..versions import PYTHON_FRONTEND_ID, FRONTEND_VERSION
from ..ir.syntax import Builder, Import, Issue
from ..limits import Interrupted


# 把CPython AST字节列位置映射到当前解析视图，源字节与位置核验由Source负责。
def _range(node, source):
    return (
        source.view_offset(node.lineno, node.col_offset),
        source.view_offset(node.end_lineno, node.end_col_offset),
    )


def _callee(node, ast):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        return (node.id, *reversed(parts))
    return None


# 语法错误优先定位真实UTF-8字符范围；EOF用锚点，不伪造非空源跨度。
def _syntax_issue(source, error):
    text = source.data.decode("utf-8")
    lines = text.splitlines(keepends=True) or [""]
    line = min(max((error.lineno or 1), 1), len(lines))
    column = len(lines[line - 1][:max((error.offset or 1) - 1, 0)].encode("utf-8"))
    start = min(source.view.view_line_starts[line - 1] + column, len(source.data))
    if start >= len(source.data):
        return Issue("PARSE_EOF", "parse", "Python syntax error at end of input",
                     anchor=len(source.data), severity="error")
    end = start + 1
    while end < len(source.data) and source.data[end] & 0xC0 == 0x80:
        end += 1
    return Issue("PARSE_ERROR", "parse", "Python syntax rejected by declared grammar",
                 start, end, severity="error")


class PythonFrontend:
    # 按声明的Python小版本语法解析；声明文件未请求记未运行，语法／局部资源失败保留failed或partial。
    def parse(self, source, budget, options: Options):
        require_python_runtime()
        if source.language != "python" or not source.path.endswith((".py", ".pyi")):
            import engine_protocol as ep
            raise ep.ProtocolError(ep.ErrorCode.VERSION_UNSUPPORTED, "$python", "unsupported Python input kind")
        import ast

        b = Builder(source, budget, PYTHON_FRONTEND_ID, FRONTEND_VERSION, "python-3." + str(options.python_minor))
        declaration = source.path.endswith(".pyi")
        if declaration and not options.include_declarations:
            b.issues.append(Issue("DECLARATIONS_DISABLED", "parse", "Declaration input not requested"))
            return b.finish(state="not_run", declaration=True)
        budget.begin_file()
        try:
            tree = ast.parse(source.data.decode("utf-8"), filename=source.path, mode="exec",
                             type_comments=True, feature_version=(3, options.python_minor))
            budget.poll(force=True)
            self._map(tree, b, ast)
            budget.poll(force=True)
            return b.finish(declaration=declaration)
        except SyntaxError as error:
            b.issues.append(_syntax_issue(source, error))
            return b.finish(state="failed", declaration=declaration)
        except Interrupted as error:
            if error.reason not in ("walk_depth", "file_deadline"):
                raise
            b.issues.append(Issue("BUDGET_LIMIT", "parse", "Python frontend mapping limit reached"))
            return b.finish(state="partial", declaration=declaration)
        except (RecursionError, MemoryError):
            b.issues.append(Issue("BUDGET_LIMIT", "parse", "Python parser resource limit reached"))
            return b.finish(state="partial", declaration=declaration)
        finally:
            budget.file_started = None

    # 显式栈遍历作用域、导入和调用；装饰器、动态exec/eval、条件绑定及重赋值保留不确定性。
    def _map(self, tree, b, ast):
        source, budget = b.source, b.budget
        pending = [(tree, b.root, 0, False)]

        def schedule(nodes, scope, depth, guarded=False):
            pending.extend((child, scope, depth, guarded) for child in reversed(list(nodes)) if isinstance(child, ast.AST))

        def bounds(node):
            return _range(node, source)

        def parameters(args, scope):
            nodes = [*args.posonlyargs, *args.args, *args.kwonlyargs]
            nodes += [x for x in (args.vararg, args.kwarg) if x is not None]
            for arg in nodes:
                start, end = bounds(arg)
                b.bind(arg.arg, scope, "parameter", start, end, parameter=True)

        # 默认值与注解在外层求值，不能误归入新函数体作用域。
        def outer_arguments(args):
            nodes = [*args.defaults, *(x for x in args.kw_defaults if x is not None)]
            all_args = [*args.posonlyargs, *args.args, *args.kwonlyargs]
            all_args += [x for x in (args.vararg, args.kwarg) if x is not None]
            nodes += [x.annotation for x in all_args if x.annotation is not None]
            return nodes

        while pending:
            node, scope, depth, guarded = pending.pop()
            budget.poll(depth=depth)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                start, end = bounds(node)
                inner = b.scope(scope, "function", start, end, node.name)
                b.bind(node.name, scope, "function", start, end, target_scope=inner,
                       uncertain=guarded or bool(node.decorator_list))
                parameters(node.args, inner)
                for param in getattr(node, "type_params", ()):
                    a, z = bounds(param)
                    b.bind(param.name, inner, "type_parameter", a, z, uncertain=True)
                if node.decorator_list:
                    b.issues.append(Issue("DECORATED_CALLABLE", "index",
                                          "Decorated callable may be replaced", start, end))
                schedule(node.body, inner, depth + 1)
                outer = [*node.decorator_list, *outer_arguments(node.args)]
                if node.returns is not None:
                    outer.append(node.returns)
                schedule(outer, scope, depth + 1, guarded)
                continue
            if isinstance(node, ast.ClassDef):
                start, end = bounds(node)
                inner = b.scope(scope, "class", start, end, node.name)
                b.bind(node.name, scope, "class", start, end, target_scope=inner,
                       uncertain=guarded or bool(node.decorator_list))
                schedule(node.body, inner, depth + 1, guarded)
                schedule([*node.bases, *(kw.value for kw in node.keywords), *node.decorator_list],
                         scope, depth + 1, guarded)
                continue
            if isinstance(node, ast.Lambda):
                start, end = bounds(node)
                inner = b.scope(scope, "lambda", start, end)
                parameters(node.args, inner)
                schedule([node.body], inner, depth + 1)
                schedule(outer_arguments(node.args), scope, depth + 1, guarded)
                continue
            if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                start, end = bounds(node)
                inner = b.scope(scope, "comprehension", start, end)
                for i, gen in enumerate(node.generators):
                    schedule([gen.target, *gen.ifs], inner, depth + 1, guarded)
                    schedule([gen.iter], scope if i == 0 else inner, depth + 1, guarded)
                values = [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
                schedule(values, inner, depth + 1, guarded)
                continue
            if isinstance(node, (ast.Global, ast.Nonlocal)):
                b.directive(scope, node.names, global_=isinstance(node, ast.Global))
                continue
            if isinstance(node, ast.Import):
                for alias in node.names:
                    start, end = bounds(alias if hasattr(alias, "lineno") else node)
                    name = alias.asname or alias.name.split(".")[0]
                    sym = b.bind(name, scope, "import", start, end, uncertain=guarded)
                    # A dotted import without alias binds its top-level package.
                    b.imports.append(Import(sym, scope, alias.name, None, name, namespace=True,
                                            bound_prefix=tuple(alias.name.split(".")[1:]) if not alias.asname else ()))
                continue
            if isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    start, end = bounds(alias if hasattr(alias, "lineno") else node)
                    name = alias.asname or alias.name
                    sym = b.bind(name, scope, "import", start, end, uncertain=guarded or alias.name == "*")
                    b.imports.append(Import(sym, scope, node.module or "", alias.name, name,
                                            node.level, dynamic=alias.name == "*"))
                continue
            if isinstance(node, ast.Call):
                start, end = bounds(node)
                target = _callee(node.func, ast)
                b.call(scope, start, end, target)
                if target in (("exec",), ("eval",)):
                    b.taint(scope)
                    b.issues.append(Issue("DYNAMIC_SCOPE", "index", "Dynamic name effects are not resolved", start, end))
            if isinstance(node, ast.Return):
                start, end = bounds(node)
                b.item("Return", None, scope, start, end, "return")
            if isinstance(node, ast.Constant):
                start, end = bounds(node)
                b.item("Literal", None, scope, start, end, "literal")
            if isinstance(node, ast.ExceptHandler) and node.name is not None:
                start, end = bounds(node)
                b.bind(node.name, scope, "exception", start, end, uncertain=True)
            if isinstance(node, ast.MatchAs) and node.name is not None:
                start, end = bounds(node)
                b.bind(node.name, scope, "pattern", start, end, uncertain=True)
            if isinstance(node, ast.MatchStar) and node.name is not None:
                start, end = bounds(node)
                b.bind(node.name, scope, "pattern", start, end, uncertain=True)
            if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                start, end = bounds(node)
                b.bind(node.id, scope, "deleted" if isinstance(node.ctx, ast.Del) else "variable",
                       start, end, uncertain=True)
            if isinstance(node, ast.NamedExpr) and b.scopes[scope].kind == "comprehension":
                target_scope = scope
                while b.scopes[target_scope].kind == "comprehension":
                    target_scope = b.scopes[target_scope].parent
                schedule([node.target], target_scope, depth + 1, True)
                schedule([node.value], scope, depth + 1, guarded)
                continue
            conditional = guarded or isinstance(node, (ast.If, ast.For, ast.AsyncFor, ast.While,
                                                       ast.Try, ast.TryStar, ast.Match))
            schedule(ast.iter_child_nodes(node), scope, depth + 1, conditional)
