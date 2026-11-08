"""只读的Python反序列化配方：来源、转换及加载器模型由冻结JSON驱动。

不导入目标模块、不调用反序列化器、不执行源码。候选表示有静态请求来源的
条件性风险；未知绑定、未知Loader及未建模关系必须保留缺口，不能补为安全。
旧源码写入分析器保持原字节，新配方拥有独立实现与数据身份。
"""
from copy import deepcopy
from dataclasses import dataclass
import ast
import io
import json
from pathlib import Path, PurePosixPath
import re
import tokenize

from .. import contracts as c
from .e_summary_bridge import SummaryBridge, BodyResult, dependency_manifest

RECIPE_ID = "python-request-deserialization/0.3.0-rc1"
_ROOT = Path(__file__).resolve().parents[4]
_HOME = _ROOT / "rules/python-request-deserialization/0.3.0-rc1"


def recipe():
    """返回新配方独立副本；实际模型文件摘要必须与配方记录一致。"""
    value = json.loads((_HOME / "recipe.json").read_bytes())
    _models(value)
    return value


def _models(value):
    """只读固定位置的模型字节，不允许配方传任意文件路径或可执行回调。"""
    raw = (_HOME / "function-models.json").read_bytes()
    ref = value.get("function_models_ref", {})
    if ref != {"path": "rules/python-request-deserialization/0.3.0-rc1/function-models.json", "sha256": c.digest(raw)}:
        c.fail("RULE_MODEL_CHANGED", "反序列化函数模型与固定摘要不符。", 409)
    return json.loads(raw)


def validate_recipe(value):
    """完整闭合配方，不忽略额外字段，也不接模型输出的任意规则代码。"""
    if type(value) is not dict or c.encoded(value) != c.encoded(recipe()):
        c.fail("RULE_RECIPE", "反序列化规则不是本版本完整登记配方。", 409)
    return deepcopy(value)


@dataclass(frozen=True)
class Value:
    """抽象值不是实际Python对象；sources只保存原字节位置与保源转换。"""
    kind: str = "unknown"
    data: object = None
    sources: tuple = ()
    value_type: str = "unknown"

    def __post_init__(self):
        # 类型与来源分开：编码不清除来源，常量类型也不自动证明调用成功。
        if self.value_type == "unknown" and self.kind == "constant":
            tag = "text" if type(self.data) is str else "bytes" if type(self.data) is bytes else "object"
            object.__setattr__(self, "value_type", tag)


class DefiniteRaise(Exception):
    """注册Python3 API下必先异常，仅传递抽象控制，不执行目标调用。"""
    def __init__(self, name, node):
        self.name, self.node = name, node


UNKNOWN = Value()


def _parse(raw, limits):
    """先限制原字节，再检查UTF-8/AST节点；不继承旧原生5秒监督承诺。"""
    if type(raw) is not bytes or len(raw) > limits["file_bytes"]:
        raise ValueError("source_byte_limit")
    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
        if encoding.replace("_", "-").lower() not in {"utf-8", "utf-8-sig"}:
            raise ValueError("unsupported_encoding")
        text = raw.decode("utf-8-sig")
        tree = ast.parse(text)
    except (UnicodeError, SyntaxError, RecursionError) as exc:
        raise ValueError("source_parse_failed") from exc
    if sum(1 for _ in ast.walk(tree)) > limits["ast_nodes"]:
        raise ValueError("ast_node_limit")
    return text, tree


def _locals(function):
    """函数局部赋值在整个作用域遮蔽全局；不进入内层函数借用其绑定。"""
    names = set()

    def visit(node):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
            return
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            names.add(node.id)
        if isinstance(node, ast.Import):
            names.update(a.asname or a.name.split(".")[0] for a in node.names)
        if isinstance(node, ast.ImportFrom):
            names.update(a.asname or a.name for a in node.names if a.name != "*")
        if isinstance(node, ast.ExceptHandler) and node.name:
            names.add(node.name)
        for child in ast.iter_child_nodes(node):
            visit(child)

    for node in function.body:
        visit(node)
    return names


def _join(left, right):
    """分支合流保留可能来源；未知值不被另一分支的常量冒充成确定关系。"""
    if left == right:
        return left
    sources = tuple(x for i, x in enumerate(left.sources + right.sources) if x not in (left.sources + right.sources)[:i])
    tag = left.value_type if left.value_type == right.value_type else "unknown"
    if left.kind in {"input", "constant"} and right.kind in {"input", "constant"} and sources:
        return Value("input", sources=sources, value_type=tag)
    return Value("unknown", sources=sources, value_type=tag)


class Analyzer:
    """单文件有界抽象解释；函数分开分析，不真实调用包装函数或外部库。"""
    def __init__(self, raw, path, value, project_shadows=None, dependency=None, project_files=None, project_index=None):
        self.raw, self.path, self.rule = raw, path, value
        self.sha = c.digest(raw)
        self.models = _models(value)
        self.project_shadows = project_shadows
        self.dependency = dependency or {"status": "not_provided", "evidence": []}
        self.limitations = []
        self.relevant = False
        self.slice_lines = set()
        self.current_scope = None
        self.project_files = project_files
        self.project_index = {} if project_index is None else project_index
        self.expression_usage = 'definition'
        self.module_env = None
        self.local_functions = {}
        self.bridge = None
        self.bindings = [{"path": path, "source_sha256": self.sha,
            "import_scope": "single_file_no_project_search_path_context" if project_shadows is None else "provided_project_files_only_no_runtime_sys_path"}]
        self.text, self.tree = _parse(raw, value["limits"])
        self.has_model_import = any(isinstance(part, (ast.Import, ast.ImportFrom)) and any(
            name.split('.')[0] in {'pickle', 'yaml'} for name in ([a.name for a in part.names] if isinstance(part, ast.Import) else [part.module or ''])) for part in self.tree.body)
        self.offsets = []
        offset = 3 if raw.startswith(b"\xef\xbb\xbf") else 0
        for line in self.text.splitlines(keepends=True):
            self.offsets.append(offset)
            offset += len(line.encode("utf8"))
        self.bindings.extend(self.dependency.get("evidence", []))
        self.candidates, self.gaps = [], []
        self.seen, self.gap_seen = set(), set()
        self.steps = 0
        self.django = "django" not in (project_shadows or {}) and any(isinstance(n, ast.ImportFrom) and (n.module or "").startswith("django.") or
            isinstance(n, ast.Import) and any(a.name == "django" or a.name.startswith("django.") for a in n.names)
            for n in self.tree.body)

    def point(self, node, role):
        """AST列按UTF-8字节计量，BOM及CRLF保留在原始字节定位中。"""
        lo = getattr(node, "lineno", 1)
        hi = getattr(node, "end_lineno", lo)
        return {"role": role, "path": self.path, "source_sha256": self.sha,
            "start_line": lo, "end_line": hi,
            "start_byte": self.offsets[lo-1] + getattr(node, "col_offset", 0),
            "end_byte": self.offsets[hi-1] + getattr(node, "end_col_offset", 0)}

    def scope_related(self, node, env):
        """只区分本方法与泛语言限制；原unknown仍逐项保存，不宣称全语言闭合。"""
        roots = {name.split('.')[0] for name in self.models['sinks']}
        imports = {}
        for part in self.tree.body:
            if isinstance(part, ast.Import):
                imports.update({a.asname or a.name.split('.')[0]: a.name for a in part.names})
            elif isinstance(part, ast.ImportFrom):
                imports.update({a.asname or a.name: (part.module or '')+'.'+a.name for a in part.names if a.name!='*'})
        for part in ast.walk(node):
            if isinstance(part, ast.Call):
                target = part.func
                if isinstance(target, ast.Attribute) and target.attr in {'load', 'loads', 'unsafe_load'}:
                    if isinstance(target.value, ast.Name) and imports.get(target.value.id, '').split('.')[0] in roots:
                        return True
                if isinstance(target, ast.Name) and (imports.get(target.id) in self.models['sinks'] or
                        env.get(target.id, UNKNOWN).kind == 'api' and env[target.id].data in self.models['sinks']):
                    return True
        return False

    def scope_slice(self, node):
        """从可见sink向局部赋值反向取依赖行；不把之后的页面渲染当成sink前置。"""
        if isinstance(node, ast.Module):
            body = [n for n in node.body if not isinstance(n, (ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef))]
            node = ast.Module(body=body, type_ignores=[])
        calls = [part for part in ast.walk(node) if isinstance(part, ast.Call) and (
            isinstance(part.func,ast.Attribute) and part.func.attr in {'load','loads','unsafe_load'} or
            isinstance(part.func,ast.Name) and part.func.id in {a.asname or a.name for n in self.tree.body if isinstance(n,ast.ImportFrom) for a in n.names if (n.module or '')+'.'+a.name in self.models['sinks']})]
        latest_sink = max((getattr(call,'lineno',0) for call in calls), default=0)
        needed = {n.id for call in calls for n in ast.walk(call) if isinstance(n,ast.Name)}
        chosen = list(calls)
        statements = [part for part in ast.walk(node) if isinstance(part,(ast.Assign,ast.AnnAssign,ast.AugAssign,ast.With,ast.AsyncWith)) and getattr(part,'lineno',0)<=latest_sink]
        changed = True
        while changed:
            changed = False
            for part in statements:
                assigned = {n.id for n in ast.walk(part) if isinstance(n,ast.Name) and isinstance(n.ctx,ast.Store)}
                if assigned & needed and part not in chosen:
                    chosen.append(part)
                    old = len(needed)
                    needed.update(n.id for n in ast.walk(part) if isinstance(n,ast.Name))
                    changed = changed or len(needed)>old
        if calls:
            # 同函数固定文件堆可能由write/pickle.dump定义，不能按句柄变量不同漏掉。
            chosen.extend(part for part in ast.walk(node) if isinstance(part,ast.Call) and isinstance(part.func,ast.Attribute) and part.func.attr in {'write','dump','close','seek','truncate'} and part.lineno<=latest_sink)
        located = []
        for part in chosen:
            if isinstance(part,(ast.With,ast.AsyncWith)):
                # with的句柄绑定只依赖context表达式，不能把整个body中后续输出也算依赖。
                located.extend(item.context_expr for item in part.items)
            else:
                located.append(part)
        return {line for part in located for line in range(getattr(part,'lineno',0),getattr(part,'end_lineno',getattr(part,'lineno',0))+1)}

    def route_parameters(self, node, module):
        """仅从准确Flask/Blueprint实例的字面route取参，不按形参名或项目名猜入口。"""
        names = set()
        for decorator in node.decorator_list:
            if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
                continue
            owner = decorator.func.value
            if not isinstance(owner, ast.Name) or module.get(owner.id, UNKNOWN).kind != 'flask_app' or decorator.func.attr not in {'route', 'get', 'post'}:
                continue
            rule = decorator.args[0] if decorator.args else next((k.value for k in decorator.keywords if k.arg=='rule'), None)
            if isinstance(rule, ast.Constant) and type(rule.value) is str:
                names.update(re.findall(r'<(?:[A-Za-z_][A-Za-z_0-9]*(?:\([^<>]*\))?:)?([A-Za-z_][A-Za-z_0-9]*)>', rule.value))
        return names

    def open_file(self, args, kws, node, env, expanded):
        """文件仅为分支环境内抽象堆；从不创建、读取或删除目标文件。"""
        path = args[0] if args else kws.get('file', UNKNOWN)
        mode = args[1] if len(args)>1 else kws.get('mode', Value('constant', 'r'))
        if expanded or path.kind != 'constant' or type(path.data) is not str or mode.kind != 'constant' or type(mode.data) is not str:
            self.gap('file_path_or_mode_unknown', node)
            return Value('unknown', sources=path.sources)
        if mode.data not in {'r', 'rb', 'rt', 'r+', 'rb+', 'r+b', 'w', 'wb', 'wt', 'w+', 'wb+', 'w+b', 'a', 'ab', 'a+', 'ab+'}:
            self.gap('file_mode_unsupported', node)
            return UNKNOWN
        key = '\0file:'+str(PurePosixPath(path.data.replace('\\', '/')))
        if mode.data.startswith('w'):
            env[key] = Value('constant', b'')
        handle = '\0handle:'+str(node.lineno)+':'+str(node.col_offset)
        env[handle] = Value('constant', False)
        env[handle+':position'] = Value('constant', 'end' if mode.data.startswith('a') else 'start')
        return Value('local_file', (key, mode.data, handle))

    def invalidate_files(self, values, env):
        """文件句柄交给未知调用后不再借用早先内容证明安全；别名共享同一堆键。"""
        for value in values:
            if value.kind == 'local_file':
                key, _, _ = value.data
                old = env.get(key, UNKNOWN)
                env[key] = Value('unknown', sources=old.sources)

    def file_method(self, file, method, args, kws, node, env, expanded):
        """支持顺序全量写/读；追加、随机定位、部分读取等不能虚构精确内容。"""
        key, mode, handle = file.data
        closed = env.get(handle, UNKNOWN)
        if method == 'close':
            env[handle] = Value('constant', True)
            return UNKNOWN
        if closed.kind != 'constant' or closed.data is not False:
            self.gap('file_handle_closed_or_unknown', node)
            return UNKNOWN
        if method == 'read':
            if expanded or args or kws or not ('r' in mode or '+' in mode):
                self.gap('file_partial_read_or_access_unknown', node)
                return UNKNOWN
            position = env.get(handle+':position', UNKNOWN)
            if position == Value('constant', 'end'):
                return Value('constant', b'')
            if position != Value('constant', 'start'):
                self.gap('file_offset_unknown', node)
                return UNKNOWN
            env[handle+':position'] = Value('constant', 'end')
            value = env.get(key, UNKNOWN)
            return Value(value.kind, value.data, value.sources+((self.point(node, 'file_content_read'),) if value.sources else ()), 'bytes' if 'b' in mode else 'text')
        if method == 'write':
            data = args[0] if args else kws.get('data', UNKNOWN)
            if expanded or not ('w' in mode or 'a' in mode or '+' in mode):
                env[key] = Value('unknown', sources=data.sources)
                self.gap('file_write_access_unknown', node)
                return UNKNOWN
            if data.value_type in {'bytes','text'} and data.value_type != ('bytes' if 'b' in mode else 'text'):
                self.definite_raise('TypeError',node,'definite_file_write_type_mismatch',data)
            old = env.get(key, UNKNOWN)
            # 只有刚截空的文件首写可代换；既有内容、追加及偏移未知均保守合流。
            if old.kind == 'constant' and old.data in {b'', ''}:
                value = data
            elif old == data and old.kind == 'constant':
                value = old
            else:
                value = Value('unknown', sources=old.sources+data.sources)
            env[key] = Value(value.kind, value.data, value.sources+((self.point(node, 'file_content_write'),) if value.sources else ()),value.value_type)
            env[handle+':position'] = Value('constant', 'end')
            return UNKNOWN
        if method == 'flush':
            return UNKNOWN
        if method == 'seek' and len(args)==1 and args[0] == Value('constant',0) and not kws and not expanded:
            env[handle+':position'] = Value('constant', 'start')
            return Value('constant',0)
        self.invalidate_files([file], env)
        self.gap('file_operation_or_offset_unknown', node)
        return UNKNOWN

    def gap(self, reason, node=None):
        """同原因同原位去重，不把不同位置的真实缺口合并或清零。"""
        row = {"reason": reason, **(self.point(node, "gap") if node else {"path": self.path, "source_sha256": self.sha})}
        key = c.digest(c.encoded(row))
        if key not in self.gap_seen:
            self.gap_seen.add(key)
            on_slice = node is not None and any(line in self.slice_lines for line in range(getattr(node,'lineno',0), getattr(node,'end_lineno',getattr(node,'lineno',0))+1))
            wrapper_return = reason == 'cross_file_or_unmodeled_callable' and self.expression_usage == 'return' and isinstance(node.func,ast.Name) and not self.relevant
            if self.relevant and on_slice or reason in {"control_path_budget", "project_local_module_shadows_registered_model"} or wrapper_return or (reason == "unresolved_star_import" and self.current_scope is None and not self.has_model_import):
                self.gaps.append(row)
            else:
                self.limitations.append({**row, "scope": "general_language_outside_registered_deserializer_slice"})

    def typed(self, value, tag, node=None):
        """转换只改变已证明类型，不把不确定来源升级为已知来源。"""
        evidence = value.sources + ((self.point(node, "typed_preserving_transform"),) if node is not None and value.sources else ())
        return Value(value.kind, value.data, evidence, tag)

    def definite_raise(self, name, node, reason, value):
        """记录为何sink不可成功到达；保留类型/原位，而不是用unknown抹去真缺口。"""
        self.limitations.append({**self.point(node,"definite_exception"),"reason":reason,
            "exception":name,"input_type":value.value_type,
            "scope":"under_registered_python3_api_semantics_not_runtime_verification"})
        raise DefiniteRaise(name,node)

    def expr(self, node, env, depth=0):
        """封闭表达式求值；输入经未知调用后仅保留不确定关系，不能猜成已清洗。"""
        self.steps += 1
        if depth > self.rule["limits"]["expr_depth"] or self.steps > 100000:
            raise ValueError("analysis_step_limit")
        if node is None:
            return UNKNOWN
        sub = lambda x: self.expr(x, env, depth+1)
        if isinstance(node, ast.Constant):
            return Value("constant", node.value)
        if isinstance(node, ast.NamedExpr):
            value = sub(node.value)
            self.assign(node.target, value, env)
            return value
        if isinstance(node, ast.FormattedValue):
            return sub(node.value)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            values = tuple(sub(value) for value in node.elts)
            return Value("sequence", values, tuple(s for value in values for s in value.sources))
        if isinstance(node, ast.Name):
            if node.id in env:
                return env[node.id]
            if node.id in {"str", "bytes", "open"}:
                return Value("api", "builtins." + node.id)
            return UNKNOWN
        if isinstance(node, ast.Attribute):
            base = sub(node.value)
            if base.kind == "shadow_api":
                return Value("shadow_api", base.data + "." + node.attr)
            if base.kind == "api":
                name = base.data + "." + node.attr
                return Value("request", "flask.import_bound_request") if name in self.models["request_imports"] else Value("api", name)
            if base.kind == "request":
                fields = self.models["request_fields"]["flask" if base.data.startswith("flask.") else "django"]
                if node.attr in fields:
                    kind = "input" if fields[node.attr] == "scalar" else "container"
                    tag = self.models["request_field_types"]["flask" if base.data.startswith("flask.") else "django"].get(node.attr,"unknown")
                    return Value(kind, sources=base.sources+({**self.point(node, "request_input"), "source_precision": base.data},),value_type=tag)
            if base.kind in {"request", "input", "container", "local_file", "constant", "flask_app"} or base.value_type in {"bytes","text"}:
                return Value("method", (base, node.attr))
            return Value("unknown", sources=base.sources)
        if isinstance(node, ast.Subscript):
            base = sub(node.value)
            if base.kind == "sequence":
                key = sub(node.slice)
                if key.kind == "constant" and type(key.data) is int and -len(base.data) <= key.data < len(base.data):
                    return base.data[key.data]
                return Value("unknown", sources=base.sources)
            if base.kind in {"input", "container"}:
                tag = base.value_type.split(":",1)[1] if base.value_type.startswith("mapping:") else "unknown"
                return Value("input", sources=base.sources, value_type=tag)
            if base.kind == "mapping":
                key = sub(node.slice)
                if key.kind == "constant":
                    return dict(base.data).get(key.data, UNKNOWN)
                # 选择键来自请求，不代表固定映射里的值也来自请求。
                values = [v for _, v in base.data]
                return values[0] if values and all(v == values[0] for v in values) else UNKNOWN
            return Value("unknown", sources=base.sources)
        if isinstance(node, ast.Dict):
            pairs = []
            for key, value in zip(node.keys, node.values):
                k, v = sub(key), sub(value)
                if k.kind != "constant":
                    return UNKNOWN
                try:
                    hash(k.data)
                except TypeError:
                    return UNKNOWN
                pairs.append((k.data, v))
            return Value("mapping", tuple(pairs))
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            value = sub(node.operand)
            return Value("constant", not value.data) if value.kind == "constant" else UNKNOWN
        if isinstance(node, ast.IfExp):
            test = sub(node.test)
            if test.kind == "constant":
                return sub(node.body if test.data else node.orelse)
            return _join(sub(node.body), sub(node.orelse))
        if isinstance(node, ast.BoolOp):
            possible = None
            value = UNKNOWN
            for index, part in enumerate(node.values):
                value = sub(part)
                if value.kind == "constant" and ((isinstance(node.op, ast.And) and not value.data) or
                                                (isinstance(node.op, ast.Or) and value.data)):
                    return value if possible is None else _join(possible, value)
                if value.kind != "constant" and index < len(node.values)-1:
                    possible = value if possible is None else _join(possible, value)
            return value if possible is None else _join(possible, value)
        if isinstance(node, (ast.BinOp, ast.Compare, ast.JoinedStr)):
            values = [sub(child) for child in ast.iter_child_nodes(node) if isinstance(child, ast.expr)]
            origins = tuple(s for v in values for s in v.sources)
            return Value("input", sources=origins) if origins and all(v.kind in {"input", "constant"} for v in values) else Value("unknown", sources=origins)
        if isinstance(node, ast.Call):
            callee = sub(node.func)
            args = [sub(a) for a in node.args]
            kws = {k.arg: sub(k.value) for k in node.keywords if k.arg is not None}
            expanded = any(k.arg is None for k in node.keywords) or any(isinstance(a, ast.Starred) for a in node.args)
            all_values = args + list(kws.values())
            if callee.kind=="function" and callee.data in self.local_functions and self.bridge is not None:
                return self.local_call(self.local_functions[callee.data],node,args,kws,env)
            if callee.kind == "shadow_api":
                self.gap("project_local_module_shadows_registered_model", node)
                return Value("unknown", sources=tuple(s for value in all_values for s in value.sources))
            if callee.kind == "method":
                base, method = callee.data
                if base.kind == "container" and method in self.models["container_read_methods"]:
                    tag = base.value_type.split(":",1)[1] if base.value_type.startswith("mapping:") else "unknown"
                    return Value("input", sources=base.sources, value_type=tag)
                request_methods = self.models["request_methods"]["flask" if str(base.data).startswith("flask.") else "django"]
                if base.kind == "request" and method in request_methods:
                    tag = "unknown"
                    if method == "get_data":
                        as_text = kws.get("as_text", Value("constant",False))
                        tag = ("text" if as_text.data else "bytes") if as_text.kind=="constant" and type(as_text.data)is bool else "unknown"
                    return Value(request_methods[method], sources=base.sources+({**self.point(node, "request_input"), "source_precision": base.data},),value_type=tag)
                if method in {"encode","decode"} and (base.kind in {"input","constant","locally_serialized"} or base.value_type in {"bytes","text"}):
                    expected = "text" if method=="encode" else "bytes"
                    if base.value_type in {"text","bytes"} and base.value_type!=expected:
                        self.definite_raise("AttributeError",node,"definite_text_bytes_method_mismatch",base)
                    tag = "bytes" if method=="encode" else "text"
                    if base.kind=="constant" and not args and not kws and not expanded and type(base.data)in{str,bytes}:
                        try: raw = base.data.encode() if method=="encode" else base.data.decode()
                        except UnicodeError as error:
                            self.definite_raise(type(error).__name__,node,"definite_literal_codec_failure",base)
                        return Value("constant",raw,value_type=tag)
                    return self.typed(base,tag,node)
                if base.kind == "input" and method == "read":
                    if base.value_type in {"bytes","text","object"}:
                        self.definite_raise("AttributeError",node,"read_requires_stream_protocol",base)
                    tag = "bytes" if base.value_type=="uploaded_file" else "unknown"
                    return Value("input", sources=base.sources + (self.point(node,"preserving_transform"),),value_type=tag)
                if base.kind == "local_file":
                    return self.file_method(base, method, args, kws, node, env, expanded)
                if base.kind == "flask_app":
                    return UNKNOWN
                if base.kind == "input":
                    self.gap("unmodeled_input_method", node)
                    return Value("unknown", sources=base.sources)
            if callee.kind == "api":
                api = callee.data
                if api in self.models["flask_app_factories"]:
                    return Value("flask_app", api)
                if api in self.models['opaque_non_deserializing_apis']:
                    # 只知道此调用不是对象加载sink；若它的返回再进sink，来源仍未知而非安全。
                    origins=tuple(s for value in all_values for s in value.sources)
                    tag=self.models['return_types'].get(api,'unknown')
                    return Value('input' if origins else 'unknown', sources=origins,value_type=tag)
                if api in self.models["safe_apis"]:
                    if api in self.models["safe_result_preserving"]:
                        spec = self.models["safe_result_preserving"][api]
                        value = args[0] if args else kws.get(spec["keyword"], UNKNOWN)
                        return Value(spec["kind"], sources=value.sources + ((self.point(node, "safe_parser_result_preserves_origin"),) if value.sources else ()))
                    if api in self.models["local_serializing_apis"]:
                        value = args[0] if args else kws.get("obj", UNKNOWN)
                        return Value("locally_serialized", value, value_type="bytes")
                    if api == "pickle.dump":
                        value = args[0] if args else kws.get("obj", UNKNOWN)
                        file = args[1] if len(args)>1 else kws.get("file", UNKNOWN)
                        if expanded:
                            self.invalidate_files([file], env)
                            self.gap("expanded_serializing_arguments", node)
                        elif file.kind == "local_file":
                            self.file_method(file,"write",[Value("locally_serialized",value,value_type="bytes")],{},node,env,False)
                        return UNKNOWN
                    return UNKNOWN
                transforms = self.models["preserving_apis"]
                if api in transforms:
                    spec = transforms[api]
                    value = args[spec["argument"]] if len(args) > spec["argument"] else kws.get(spec["keyword"], UNKNOWN)
                    if expanded:
                        self.gap("expanded_transform_arguments", node)
                        return Value("unknown", sources=value.sources)
                    tag = self.models['return_types'].get(api,value.value_type)
                    if api == "builtins.bytes" and value.value_type=="text" and len(args)<2 and "encoding"not in kws:
                        self.definite_raise("TypeError",node,"text_to_bytes_requires_encoding",value)
                    if api == "builtins.bytes.fromhex" and value.value_type=="bytes":
                        self.definite_raise("TypeError",node,"fromhex_requires_text",value)
                    return Value(value.kind,value.data,value.sources+((self.point(node,"preserving_transform"),)if value.sources else()),tag)
                if api == "builtins.open":
                    return self.open_file(args, kws, node, env, expanded)
                if api in self.models["sinks"]:
                    spec = self.models["sinks"][api]
                    value = args[0] if args else next((kws[k] for k in spec["input_keywords"] if k in kws), UNKNOWN)
                    if api=="pickle.load":
                        if value.kind=="local_file":
                            value=self.file_method(value,"read",[],{},node,env,expanded)
                        elif value.value_type=="uploaded_file":
                            value=Value(value.kind,value.data,value.sources+(self.point(node,"registered_uploaded_stream_read"),),"bytes")
                        elif value.value_type!="unknown":
                            self.definite_raise("TypeError",node,"pickle_load_requires_file_protocol",value)
                    elif api=="pickle.loads" and value.kind == "local_file":
                        # loads不接受文件对象；必须由显式.read获得字节。
                        self.definite_raise("TypeError",node,"pickle_loads_rejects_file_object",value)
                    elif api in {"yaml.load","yaml.unsafe_load"} and value.kind=="local_file":
                        value=self.file_method(value,"read",[],{},node,env,expanded)
                    if expanded:
                        self.gap("expanded_sink_arguments", node)
                        return UNKNOWN
                    allowed = self.models['sink_input_types'].get(api)
                    if allowed and value.value_type!="unknown" and value.value_type not in allowed:
                        self.definite_raise("TypeError",node,"definite_type_error_before_deserialization",value)
                    if api in self.models["local_deserializing_apis"] and value.kind == "locally_serialized":
                        # 本地pickle.dumps封装不等于请求原始pickle字节；解包只恢复原值来源。
                        return value.data
                    policy = spec["loader_policy"]
                    if policy == "select":
                        loader = args[1] if len(args) > 1 else kws.get("Loader", UNKNOWN)
                        if loader.kind == "api" and loader.data in self.models["safe_loaders"]:
                            return Value("container", sources=value.sources + ((self.point(node, "safe_parser_result_preserves_origin"),) if value.sources else ()))
                        if not (loader.kind == "api" and loader.data in self.models["unsafe_loaders"]):
                            absent = len(args) < 2 and "Loader" not in kws
                            version = self.dependency.get("version") if self.dependency.get("status") == "exact_declared" else None
                            policy = self.models["default_loader_versions"].get(version) if absent else None
                            if policy == "legacy_unsafe":
                                # 只证明声明版本条件；不冒充当前已安装版本或实际路由可达。
                                value = Value(value.kind, value.data, value.sources + tuple(self.dependency["evidence"]))
                            elif policy == "loader_required":
                                self.gap("declared_yaml_loader_required_call_invalid", node)
                                return UNKNOWN
                            else:
                                self.gap("missing_loader_version_unknown" if absent else "loader_identity_or_version_unknown", node)
                                return UNKNOWN
                    self.sink(node, api, value)
                    return UNKNOWN
            self.invalidate_files(all_values, env)
            if any(v.sources for v in all_values):
                self.gap("cross_file_or_unmodeled_callable" if callee.kind in {"function", "api"} else "unresolved_callable_identity", node)
                return Value("unknown", sources=tuple(s for v in all_values for s in v.sources))
            return UNKNOWN
        # 未支持表达式不得静默吞掉相关调用/赋值。保留缺口并失效内部赋值，
        # 不执行推导式/lambda或猜测其迭代及捕获上下文。
        related = any(isinstance(part, ast.Name) and (env.get(part.id, UNKNOWN).sources or
                      env.get(part.id, UNKNOWN).kind == "request") for part in ast.walk(node))
        if related:
            self.gap("unsupported_expression", node)
        for part in ast.walk(node):
            if isinstance(part, ast.NamedExpr):
                self.assign(part.target, UNKNOWN, env)
        return UNKNOWN

    def e_gap(self, reason, node, target):
        """E边界未闭合不能变成空成功；仅与本方法有关时为方法gap，否则保其他限制。"""
        related=self.relevant or self.scope_related(target,self.module_env or {})
        row={**self.point(node,"gap"),"reason":reason}
        if related:
            key=c.digest(c.encoded(row))
            if key not in self.gap_seen:
                self.gap_seen.add(key);self.gaps.append(row)
        else:
            self.limitations.append({**row,"scope":"general_language_outside_registered_deserializer_slice"})

    def local_call(self, target, call, args, kws, caller_env):
        """消费真实E参数/返回摘要，不执行Python函数，也不另写第二个参数绑定器。"""
        effects=any(isinstance(part,(ast.Global,ast.Nonlocal,ast.With,ast.AsyncWith,ast.Yield,ast.YieldFrom)) or
            isinstance(part,(ast.Attribute,ast.Subscript)) and isinstance(part.ctx,(ast.Store,ast.Del)) or
            isinstance(part,ast.Call) and isinstance(part.func,ast.Name) and part.func.id in {"open","exec","eval"}
            for part in ast.walk(target))
        # E摘要只闭合参数与返回值，不携带M文件堆或外部对象写集合；不能把这些副作用丢掉后宣称纯函数。
        values_in_scope=args+list(kws.values())+[(self.module_env or {}).get(part.id,UNKNOWN)
            for part in ast.walk(target)if isinstance(part,ast.Name)and isinstance(part.ctx,ast.Load)]
        effects=effects or any(value.kind=='local_file'for value in values_in_scope)
        if effects:
            self.e_gap("e_function_effect_outside_pure_boundary",call,target)
            return Value('unknown',sources=tuple(p for value in args+list(kws.values())for p in value.sources))
        labels=["*" if isinstance(value,ast.Starred)else "" for value in call.args]
        values=list(args);points=[self.point(value,"local_function_argument")for value in call.args]
        for keyword in call.keywords:
            labels.append(keyword.arg if keyword.arg is not None else "**")
            values.append(kws[keyword.arg] if keyword.arg is not None else UNKNOWN)
            points.append(self.point(keyword.value,"local_function_argument"))
        saved_scope=(self.current_scope,self.relevant,self.slice_lines,self.expression_usage)
        candidate_start=len(self.candidates);seen_before=set(self.seen)
        body_control={"throws":set()}

        def body(bound):
            # 同模块全局绑定加E实际参数；不继承调用者局部变量/文件堆。
            env=deepcopy(self.module_env if self.module_env is not None else caller_env)
            for name in _locals(target):env[name]=UNKNOWN
            env.update(bound)
            self.current_scope=target;self.relevant=self.scope_related(target,env);self.slice_lines=self.scope_slice(target)
            before_gaps=len(self.gaps)
            states=self._paths(target.body,env)
            normal=[state for state,control in states if control in {"normal","return"}]
            throws={control.split(":",1)[1]for _,control in states if control.startswith("raise:")}
            body_control["throws"]=throws
            returned=[state.get('\0return',Value('constant',None))for state in normal]
            value=returned[0]if returned else UNKNOWN
            for item in returned[1:]:value=_join(value,item)
            return_points=tuple(state['\0return_point'].data for state in normal if '\0return_point'in state)
            partial=len(self.gaps)>before_gaps
            return BodyResult(value,returns_normally=bool(normal),may_throw=bool(throws),
                processing_state='partial'if partial else'complete',
                reasons=('m_body_method_gap',)if partial else(),return_points=return_points)

        try:
            outcome=self.bridge.call(target,values,labels,points,self.point(call,'local_function_call'),body)
        finally:
            self.current_scope,self.relevant,self.slice_lines,self.expression_usage=saved_scope
        if outcome.summary is None or not outcome.binding_valid or not outcome.callback_ran:
            # 失败/递归/超时后的迟到候选不提交；其他已有上下文不受影响。
            del self.candidates[candidate_start:];self.seen=seen_before
            for reason in outcome.gaps:self.e_gap(reason,call,target)
            return outcome.value
        for reason in outcome.gaps:
            # 已闭合的partial摘要不是新的调用点CWE；原callee gap/返回UNKNOWN均保留。
            # 调用结果若再进入真实sink，仍会在该sink按未知来源保方法gap。
            self.limitations.append({**self.point(call,'summary_limit'),"reason":reason,
                "scope":"closed_partial_summary_see_callee_gaps_and_E_receipt"})
        for row in self.candidates[candidate_start:]:
            row.setdefault('e_summary_refs',[]).append(outcome.summary_ref)
        if not outcome.returns_normally:
            names=body_control['throws'];name=next(iter(names))if len(names)==1 else '*'
            raise DefiniteRaise(name,call)
        # 必须消费E apply后的值；partial不能借callback返回值冒充确定结果。
        return outcome.value

    def sink(self, node, api, value):
        """只有精确sink与确定请求来源闭合时提出候选；本地/未知来源保留缺口。"""
        if value.kind == "constant":
            return
        if value.kind != "input" or not value.sources:
            self.gap("deserialization_input_origin_unknown", node)
            return
        point = self.point(node, "deserialization_sink")
        key = (point["start_byte"], api)
        if key in self.seen:
            return
        self.seen.add(key)
        evidence = []
        for row in (*value.sources, point):
            if row not in evidence:
                evidence.append(row)
        conditions = ["本方法按注册Python3库语义分析；实际解释器与部署未独立验证。",
            "确认实际HTTP入口、输入完整性验证、库版本、调用权限及部署隔离。",
            "Base64及字节编码不是来源认证；本轮未执行反序列化或证明实际影响。"]
        if any(row['role'].startswith('file_content_') for row in evidence):
            conditions.append("文件中继仅为同函数顺序抽象；须确认无其他进程/请求写入、路径别名和外部竞争。")
        if any(row['role']=='declared_dependency' for row in evidence):
            conditions.append("Loader行为以获准材料中的准确依赖声明为条件，尚未核实实际安装环境。")
        self.candidates.append({"rule_id": RECIPE_ID, "path": self.path, "source_sha256": self.sha,
            **{k: point[k] for k in ("start_line", "end_line", "start_byte", "end_byte")},
            "evidence": evidence, "destination": api, "classification": "candidate_only", "review_required": True,
            "source_precision": "framework_shaped_not_route_confirmed" if any(
                str(e.get("source_precision", "")).startswith("django.") for e in evidence) else "import_bound_request_not_route_confirmed",
            "conditions": conditions})

    def assign(self, target, value, env):
        """绑定更新按顺序生效；属性重绑定使原模块身份失效，不继续借用旧模型。"""
        if isinstance(target, ast.Name):
            env[target.id] = value
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self.assign(item, UNKNOWN, env)
        elif isinstance(target, ast.Attribute):
            base = self.expr(target.value, env)
            if base.kind == "api":
                # 两个模块别名引用同一模块对象，属性重绑定使全部同对象别名失效。
                # from pickle import loads捕获的是函数对象，data不同，仍保留原绑定。
                for name, bound in list(env.items()):
                    if bound.kind == "api" and bound.data == base.data:
                        env[name] = UNKNOWN
                self.gap("module_attribute_rebound", target)
            elif isinstance(target.value, ast.Name):
                env[target.value.id] = UNKNOWN
                if value.sources:
                    self.gap("unsupported_assignment_target", target)
        elif value.sources:
            self.gap("unsupported_assignment_target", target)

    def imports(self, node, env):
        """只生成语法可见API身份，不import模块；跨文件普通导入保持未知身份。"""
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                shadow = (self.project_shadows or {}).get(root)
                env[alias.asname or root] = Value("shadow_api" if shadow else "api", alias.name if alias.asname else root)
                if shadow:
                    self.gap("project_local_module_shadows_registered_model", node)
                    self.bindings.append({"path": self.path, "source_sha256": self.sha,
                        "import_line": node.lineno, "model_module": root, **shadow})
        else:
            for alias in node.names:
                if alias.name == "*":
                    material = self.star_material(node)
                    if material is not None:
                        self.bindings.append({**self.point(node,'provided_star_module_boundary'), **material})
                        # 原未知仍原位记录；只把已提供/解析且无登记sink的模块限制与缺件分开。
                        self.gap('provided_star_module_no_registered_deserializer_site',node)
                    else:
                        self.gap("unresolved_star_import", node)
                    continue
                api = ((node.module + ".") if node.module else "") + alias.name
                root = (node.module or "").split(".")[0]
                shadow = (self.project_shadows or {}).get(root) if not node.level else None
                if shadow:
                    env[alias.asname or alias.name] = Value("shadow_api", api)
                    self.gap("project_local_module_shadows_registered_model", node)
                    self.bindings.append({"path": self.path, "source_sha256": self.sha,
                        "import_line": node.lineno, "model_module": root, **shadow})
                    continue
                kind = "request" if api in self.models["request_imports"] and not node.level else "api"
                env[alias.asname or alias.name] = Value(kind, "flask.import_bound_request" if kind == "request" else api if not node.level else "relative:" + api)

    def star_material(self, node):
        """只读获准相邻模块，不import、不构造其导出值；缺件/动态加载不视作已覆盖。"""
        if self.project_files is None or not node.module:
            return None
        parent = PurePosixPath(self.path).parent
        if node.level:
            for _ in range(node.level-1):
                parent = parent.parent
            roots = [parent]
        else:
            roots = []
            while True:
                roots.append(parent)
                # requirements形成子应用边界，不能借兄弟项目或外层碰巧同名模块。
                if str(parent/'requirements.txt') in self.project_files or str(parent)=='.':
                    break
                parent = parent.parent
        matches = []
        relative = node.module.replace('.','/')
        for root in roots:
            for suffix in (relative+'.py', relative+'/__init__.py'):
                path = str(root/suffix)
                if path in self.project_files:
                    matches.append(path)
        if len(matches)!=1:
            return None
        path = matches[0]
        if path in self.project_index:
            return self.project_index[path]
        material = self.inspect_star_material(path)
        self.project_index[path] = material
        return material

    def inspect_star_material(self, path):
        """每次project调用共享只读边界缓存；同一原字节最多附加解析一次，避免星导入平方放大。"""
        raw = self.project_files[path]
        try:
            _, tree = _parse(raw, self.rule['limits'])
        except (ValueError,RecursionError):
            return None
        roots = {name.split('.')[0] for name in self.models['sinks']}
        for part in ast.walk(tree):
            if isinstance(part,ast.Import) and any(a.name.split('.')[0] in roots for a in part.names):
                return None
            if isinstance(part,ast.ImportFrom) and ((part.module or '').split('.')[0] in roots or any(a.name=='*' for a in part.names)):
                return None
            if isinstance(part,ast.Call) and (isinstance(part.func,ast.Name) and part.func.id in {'exec','eval','__import__'} or
                    isinstance(part.func,ast.Attribute) and part.func.attr in {'load','loads','unsafe_load','import_module'}):
                return None
        return {'dependency_path':path,'dependency_sha256':c.digest(raw),
            'boundary':'provided_source_has_no_registered_deserializer_site_not_export_or_runtime_resolution',
            'source_execution':False}

    def _merge_envs(self, environments, uncertain=False):
        """只在同控制状态合流；异常入口不确定时不能用旧常量补成确定安全。"""
        output = deepcopy(environments[0])
        for branch in environments[1:]:
            output = {name: _join(output.get(name, UNKNOWN), branch.get(name, UNKNOWN))
                      for name in output.keys() | branch.keys()}
        if uncertain:
            output = {name: Value("unknown", sources=value.sources) if value.sources else value
                      for name, value in output.items()}
        return output

    def _paths(self, body, env, exception_entries=None):
        """保留normal/return/raise每条路径；finally之前不能丢弃已终止路径的赋值。"""
        states = [(env, "normal")]
        for node in body:
            next_states = []
            for current, control in states:
                if control != "normal":
                    next_states.append((current, control))
                    continue
                self.steps += 1
                if self.steps > 100000:
                    raise ValueError("analysis_step_limit")
                implicit_index=len(exception_entries) if exception_entries is not None else 0
                if exception_entries is not None and self._may_raise(node):
                    exception_entries.append(deepcopy(current))
                try:
                    next_states.extend(self._statement(node,current,exception_entries))
                except DefiniteRaise as error:
                    # 只有精确注册API且字面实参可证明没有此前的求值异常；
                    # request取值/嵌套调用仍保留先前可能异常，不假装只有最终TypeError。
                    call=error.node
                    callee=call.func if isinstance(call,ast.Call)else None
                    owner=callee.value if isinstance(callee,ast.Attribute)else callee
                    static_owner=(isinstance(owner,ast.Constant) or isinstance(owner,ast.Name) and
                        (current.get(owner.id,UNKNOWN).kind=="api" or owner.id in {"bytes","str"} and owner.id not in current))
                    literal_args=static_owner and isinstance(call,ast.Call) and all(isinstance(arg,ast.Constant)for arg in call.args) and all(kw.arg is not None and isinstance(kw.value,ast.Constant)for kw in call.keywords)
                    if literal_args and exception_entries is not None:
                        del exception_entries[implicit_index:]
                    next_states.append((current,"raise:"+error.name))
            states = next_states
            if len(states) > 64:
                self.gap("control_path_budget", node)
                groups = {}
                for current, control in states:
                    groups.setdefault(control, []).append(current)
                states = [(self._merge_envs(group, uncertain=True), control) for control, group in groups.items()]
        return states

    def _may_raise(self, node):
        """只观察本语句实际求值部分；函数体/惰性表达式不属于定义时异常入口。"""
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            return True
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return any(self._may_raise(n) for n in [*node.decorator_list, *node.args.defaults,
                *(x for x in node.args.kw_defaults if x is not None)])
        if isinstance(node, ast.Lambda):
            return any(self._may_raise(n) for n in [*node.args.defaults,
                *(x for x in node.args.kw_defaults if x is not None)])
        if isinstance(node, ast.If):
            return self._may_raise(node.test)
        if isinstance(node, (ast.Try, ast.ClassDef)):
            return False
        if isinstance(node, (ast.With, ast.AsyncWith)):
            return any(self._may_raise(item.context_expr) for item in node.items)
        if isinstance(node, (ast.For, ast.AsyncFor)):
            return self._may_raise(node.iter)
        if isinstance(node, ast.While):
            return self._may_raise(node.test)
        if isinstance(node, ast.Match):
            return self._may_raise(node.subject)
        if isinstance(node, (ast.Call, ast.Attribute, ast.Subscript, ast.BinOp)):
            return True
        return any(self._may_raise(child) for child in ast.iter_child_nodes(node))

    def _handle(self, handler, env, uncertain=False):
        """异常别名在handler内遮蔽API，退出handler后按Python语义清除。"""
        state = self._merge_envs([env], uncertain=uncertain)
        if handler.name:
            state[handler.name] = UNKNOWN
        paths = self._paths(handler.body, state)
        if handler.name:
            for current, _ in paths:
                current[handler.name] = UNKNOWN
        return paths

    def _try(self, node, env):
        """正常、显式异常与隐式异常分别进入handler/finally；最后只续行normal。"""
        implicit = []
        body = self._paths(node.body, deepcopy(env), implicit)
        completed = []
        for state, control in body:
            if control == "normal":
                completed.extend(self._paths(node.orelse, state))
            elif not control.startswith("raise:"):
                completed.append((state, control))
            else:
                name = control.split(":", 1)[1]
                matched = False
                for handler in node.handlers:
                    types = [part.id for part in ast.walk(handler.type) if isinstance(part, ast.Name)] if handler.type else []
                    if handler.type is None or name in types or any(t in {"Exception", "BaseException"} for t in types):
                        completed.extend(self._handle(handler, state))
                        matched = True
                        break
                if not matched:
                    if name == "*" and node.handlers:
                        self.gap("exception_type_unknown", node)
                        for handler in node.handlers:
                            completed.extend(self._handle(handler, state, uncertain=True))
                    completed.append((state, control))
        if implicit:
            # 不能证明调用/索引会抛何异常；其入口取实际前缀状态，不恢复入try的旧值。
            uncertain = self._merge_envs(implicit, uncertain=True)
            if node.handlers:
                self.gap("implicit_exception_entry_unknown", node)
                for handler in node.handlers:
                    completed.extend(self._handle(handler, uncertain, uncertain=True))
            completed.append((uncertain, "raise:*"))
        if not node.finalbody:
            return completed
        output = []
        for state, incoming in completed:
            for updated, final_control in self._paths(node.finalbody, deepcopy(state)):
                output.append((updated, incoming if final_control == "normal" else final_control))
        return output

    def _statement(self, node, env, exception_entries=None):
        """普通语句求值与路径控制分离；未知相关语句必须留下具名缺口。"""
        self.expression_usage = 'return' if isinstance(node,ast.Return) else 'assignment' if isinstance(node,(ast.Assign,ast.AnnAssign,ast.AugAssign)) else 'side_effect_only' if isinstance(node,ast.Expr) else 'control_or_definition'
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            self.imports(node, env)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            token=(node.name,node.lineno,node.col_offset) if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef))else node.name
            env[node.name]=Value("function",token)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and id(node) not in self.function_ids:
                self.gap("nested_or_conditional_definition_not_analyzed", node)
            if isinstance(node, ast.ClassDef) and id(node) not in self.class_ids:
                self.gap("nested_or_conditional_class_not_analyzed", node)
        elif isinstance(node, ast.Assign):
            value = self.expr(node.value, env)
            for target in node.targets:
                self.assign(target, value, env)
        elif isinstance(node, ast.AnnAssign):
            self.assign(node.target, self.expr(node.value, env), env)
        elif isinstance(node, ast.AugAssign):
            left, right = self.expr(node.target, env), self.expr(node.value, env)
            if isinstance(node.op, ast.Add) and left.kind in {"input", "constant"} and right.kind in {"input", "constant"}:
                value = Value("input", sources=left.sources + right.sources) if left.sources or right.sources else UNKNOWN
            else:
                self.gap("augmented_assignment_semantics_unknown", node)
                value = Value("unknown", sources=left.sources + right.sources)
            self.assign(node.target, value, env)
        elif isinstance(node, ast.Expr):
            self.expr(node.value, env)
        elif isinstance(node, ast.Return):
            env['\0return']=self.expr(node.value,env)
            env['\0return_point']=Value('source_point',self.point(node,'local_function_return'))
            return [(env, "return")]
        elif isinstance(node, ast.Raise):
            self.expr(node.exc, env)
            if node.cause:
                self.expr(node.cause, env)
            name = node.exc.func.id if isinstance(node.exc, ast.Call) and isinstance(node.exc.func, ast.Name) else "*"
            return [(env, "raise:" + name)]
        elif isinstance(node, ast.Assert):
            test = self.expr(node.test, env)
            if test.kind == "constant" and test.data:
                return [(env, "normal")]
            exceptional = deepcopy(env)
            self.expr(node.msg, exceptional)
            if test.kind == "constant":
                return [(exceptional, "raise:AssertionError")]
            return [(env, "normal"), (exceptional, "raise:AssertionError")]
        elif isinstance(node, ast.If):
            test = self.expr(node.test, env)
            if test.kind == "constant":
                return self._paths(node.body if test.data else node.orelse, env, exception_entries)
            return self._paths(node.body, deepcopy(env), exception_entries) + self._paths(node.orelse, deepcopy(env), exception_entries)
        elif isinstance(node, ast.Try):
            return self._try(node, env)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            handles = []
            for item in node.items:
                value = self.expr(item.context_expr, env)
                if value.kind == 'local_file':
                    handles.append(value)
                if item.optional_vars:
                    self.assign(item.optional_vars, value, env)
            paths = self._paths(node.body, env, exception_entries)
            for current, _ in paths:
                for value in handles:
                    current[value.data[2]] = Value('constant',True)
            return paths
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.While, ast.Match)):
            if any(isinstance(n, ast.Name) and (env.get(n.id, UNKNOWN).sources or env.get(n.id, UNKNOWN).kind == "request") for n in ast.walk(node)):
                self.gap("unsupported_control_flow", node)
            for name in _locals(type("Scope", (), {"body": [node]})()):
                env[name] = UNKNOWN
            # 未展开控制可能改文件，不让之前的常量堆穿过循环后被借成安全证明。
            for name, value in list(env.items()):
                if name.startswith('\0file:'):
                    env[name] = Value('unknown', sources=value.sources)
        elif isinstance(node, ast.Delete):
            for target in node.targets:
                self.assign(target, UNKNOWN, env)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            self.gap("unsupported_scope_mutation", node)
        elif not isinstance(node, ast.Pass):
            if any(isinstance(n, ast.Name) and (env.get(n.id, UNKNOWN).sources or env.get(n.id, UNKNOWN).kind == "request") for n in ast.walk(node)):
                self.gap("unsupported_statement", node)
        return [(env, "normal")]

    def block(self, body, env):
        """兼容既有调用入口；只有可续行状态合流，终止状态不污染后续语句。"""
        paths = self._paths(body, env)
        continuing = [state for state, control in paths if control == "normal"]
        chosen = continuing or [state for state, _ in paths]
        return self._merge_envs(chosen) if chosen else env, not continuing

    def run(self):
        """顶层函数独立分析；Django形状仅是精度标签，不声称真实路由已确认。"""
        functions = [node for node in self.tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
        top_functions=list(functions)
        self.local_functions={(node.name,node.lineno,node.col_offset):node for node in top_functions}
        self.bridge=SummaryBridge(self.raw,self.path,top_functions,
            constant_factory=lambda data:Value('constant',data),unknown_factory=lambda reason:UNKNOWN) if top_functions else None
        self.class_ids = {id(node) for node in self.tree.body if isinstance(node, ast.ClassDef)}
        # 普通类方法可使用同一模块导入与显式request形参；不猜self字段/继承关系。
        for cls in (node for node in self.tree.body if isinstance(node, ast.ClassDef)):
            functions.extend(node for node in cls.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)))
            if any(isinstance(node, ast.ClassDef) for node in cls.body):
                self.gap("nested_class_context_not_analyzed", cls)
        self.function_ids = {id(node) for node in functions}
        self.relevant = self.scope_related(self.tree, {})
        self.slice_lines = self.scope_slice(self.tree)
        module, _ = self.block(self.tree.body, {})
        self.module_env=module
        called={module[part.func.id].data for part in ast.walk(self.tree)if isinstance(part,ast.Call)and
            isinstance(part.func,ast.Name)and part.func.id in module and module[part.func.id].kind=='function'and module[part.func.id].data in self.local_functions}
        for node in functions:
            token=(node.name,node.lineno,node.col_offset)
            routed=bool(self.route_parameters(node,module))or any(isinstance(decorator,ast.Call)and isinstance(decorator.func,ast.Attribute)and decorator.func.attr in {'route','get','post'}for decorator in node.decorator_list)
            django_parameter=self.django and any(arg.arg=='request'for arg in [*node.args.posonlyargs,*node.args.args,*node.args.kwonlyargs])
            if token in called and not routed and not django_parameter:
                self.limitations.append({**self.point(node,'entry_coverage'),'reason':'local_helper_only_known_call_contexts','scope':'external_unproven_entry_not_claimed_closed'})
                continue
            self.current_scope = node
            self.relevant = self.scope_related(node, module)
            self.slice_lines = self.scope_slice(node)
            env = deepcopy(module)
            for name in _locals(node):
                env[name] = UNKNOWN
            args = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
            if node.args.vararg:
                args.append(node.args.vararg)
            if node.args.kwarg:
                args.append(node.args.kwarg)
            route_names = self.route_parameters(node, module)
            for arg in args:
                if self.django and arg.arg == "request":
                    env[arg.arg] = Value("request", "django.framework_shaped_parameter")
                elif arg.arg in route_names:
                    env[arg.arg] = Value("input", sources=({**self.point(arg, "request_route_parameter"),
                        "source_precision": "flask.literal_route_parameter_not_runtime_confirmed"},))
                else:
                    env[arg.arg] = UNKNOWN
            self.block(node.body, env)
            if any(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) for n in node.body):
                self.gap("nested_function_context_not_analyzed", node)
        return self.output()

    def output(self):
        """与旧配方共享结果结构，语义及recipe身份保持独立。"""
        return {"schema": "experience-source-review/1", "recipe_id": RECIPE_ID,
            "recipe_sha256": c.digest(c.encoded(self.rule)), "path": self.path, "source_sha256": self.sha,
            "candidates": self.candidates, "gaps": self.gaps, "binding_evidence": self.bindings,
            "coverage_limitations": self.limitations,
            "gap_scope": "registered_deserializer_and_provenance_slice_not_all_language_semantics",
            "dependency_resolution": deepcopy(self.dependency),
            "runtime_condition": self.rule['runtime_condition'],
            "e_summary_evidence":list(self.bridge.receipts)if self.bridge is not None else [],
            "e_summary_dependency":dependency_manifest(),
            "type_evidence":[row for row in self.limitations if row.get('role')=='definite_exception'],
            "source_execution": False, "security_confirmation": False}


def _analyze(source, path, recipe_value, project_shadows=None, dependency=None, project_files=None, project_index=None):
    """单文件求值及内部项目索引入口，不接外部路径或执行上下文。"""
    value = validate_recipe(recipe_value)
    c.relative_path(path)
    if type(source) is not bytes:
        c.fail("RULE_SOURCE_BYTES", "源码必须是原始字节。")
    try:
        if not path.lower().endswith((".py", ".pyw")):
            raise ValueError("unsupported_language")
        return Analyzer(source, path, value, project_shadows, dependency, project_files, project_index).run()
    except (ValueError, RecursionError) as exc:
        return {"schema": "experience-source-review/1", "recipe_id": RECIPE_ID,
            "recipe_sha256": c.digest(c.encoded(value)), "path": path, "source_sha256": c.digest(source),
            "coverage_limitations": [], "candidates": [], "gaps": [{"reason": str(exc) if isinstance(exc, ValueError) else "analysis_recursion_limit",
                "path": path, "source_sha256": c.digest(source)}], "binding_evidence": [],
            "source_execution": False, "security_confirmation": False}


def analyze(source, path, recipe_value):
    """单文件没有项目importpath上下文；此限制随binding_evidence显式保存。"""
    return _analyze(source, path, recipe_value)


def _dependency(path, files):
    """最近祖先requirements为独立声明边界；不扫描系统环境、不跨兄弟应用借版本。"""
    parent = PurePosixPath(path).parent
    selected = None
    while True:
        name = str(parent / 'requirements.txt')
        if name in files:
            selected = name
            break
        if str(parent) == '.':
            break
        parent = parent.parent
    if selected is None:
        return {'status':'not_provided','evidence':[]}
    raw = files[selected]
    evidence = []
    try:
        text = raw.decode('utf-8-sig')
    except UnicodeError:
        return {'status':'invalid_encoding','evidence':[{'role':'declared_dependency','path':selected,'source_sha256':c.digest(raw),'installed':False}]}
    pins = []
    uncertain = False
    offset = 3 if raw.startswith(b'\xef\xbb\xbf') else 0
    for number, line in enumerate(text.splitlines(keepends=True),1):
        body = line.split('#',1)[0].strip()
        # include、markers、选项和非pin表达式不展开；不能仅取恰好可读的pin冒充完整环境。
        is_yaml = bool(re.match(r'(?i)^pyyaml(?:\s|[<>=!~\[;@]|$)',body))
        if body.startswith('-'):
            uncertain = True
        if is_yaml:
            match = re.fullmatch(r'(?i)pyyaml\s*==\s*(\d+\.\d+(?:\.\d+)?)',body)
            row = {'role':'declared_dependency','path':selected,'source_sha256':c.digest(raw),
                'start_line':number,'end_line':number,'start_byte':offset,
                'end_byte':offset+len(line.rstrip('\r\n').encode('utf8')),'installed':False,
                'dependency':'PyYAML','declaration':body}
            if match:
                row['version'] = match.group(1)
                pins.append(match.group(1))
            else:
                uncertain = True
            evidence.append(row)
        offset += len(line.encode('utf8'))
    status = 'exact_declared' if len(set(pins))==1 and not uncertain else 'conflicting_or_incomplete' if pins or uncertain else 'not_declared_in_nearest_scope'
    return {'status':status,'version':pins[0] if status=='exact_declared' else None,'evidence':evidence}


def analyze_project(files, recipe_value):
    """同一获准快照的至多128文件/4MiB；不读外部邻居、不假造跨文件闭包。"""
    value = validate_recipe(recipe_value)
    if type(files) is not dict or len(files) > 128 or any(type(k) is not str or type(v) is not bytes for k, v in files.items()) or sum(len(v) for v in files.values()) > 4*1024*1024:
        c.fail("RULE_PROJECT_LIMIT", "反序列化资料最多128文件、总4MiB。", 409)
    files = dict(files)
    for path in files:
        c.relative_path(path)
        if path.endswith('requirements.txt') and (len(files[path])>value['limits']['file_bytes'] or files[path].count(b'\n')>10000):
            c.fail('RULE_DEPENDENCY_LIMIT','依赖材料每份最多256KiB、10,000行；未截断后继续猜版本。',409)
    model = _models(value)
    roots = {name.split(".")[0] for name in [*model["sinks"], *model["preserving_apis"], *model["safe_apis"], *model["request_imports"]]}
    roots.update(model["framework_modules"])
    shadows = {}
    for module in roots - {"builtins"}:
        for path in (module + ".py", module + "/__init__.py"):
            if path in files:
                shadows[module] = {"dependency_path": path, "dependency_sha256": c.digest(files[path])}
                break
    project_index = {}
    return {"schema": "experience-project-review/1", "recipe_id": RECIPE_ID,
        "recipe_sha256": c.digest(c.encoded(value)), "files": [_analyze(files[p], p, value, shadows, _dependency(p,files), files, project_index) for p in sorted(files) if p.lower().endswith(('.py','.pyw'))],
        "dependency_evidence": [{'path':p,'source_sha256':c.digest(raw),'role':'dependency_material','installed':False} for p,raw in sorted(files.items()) if p.endswith('requirements.txt')],
        "engine_reuse":{"mode":"E_function_boundary_with_M_AST_body","native":False,"formal_frontend_called":False,"dependency_manifest":dependency_manifest()},
        "source_execution": False, "security_confirmation": False,
        "limits": {"files": 128, "bytes": 4*1024*1024, "file_bytes": value["limits"]["file_bytes"], "dependency_lines":10000, "ast_nodes_per_file": value["limits"]["ast_nodes"]},
        "coverage_notice": "固定Python请求反序列化静态配方；gaps限本方法sink及来源切片，泛语言unknown另保coverage_limitations；依赖仅声明不是已安装，跨文件包装未知，不执行源码。"}
