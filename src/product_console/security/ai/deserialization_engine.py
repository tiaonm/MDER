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
from pathlib import Path
import tokenize

from .. import contracts as c

RECIPE_ID = "python-request-deserialization/0.1.0-rc1"
_ROOT = Path(__file__).resolve().parents[4]
_HOME = _ROOT / "rules/python-request-deserialization/0.1.0-rc1"


def recipe():
    """返回新配方独立副本；实际模型文件摘要必须与配方记录一致。"""
    value = json.loads((_HOME / "recipe.json").read_bytes())
    _models(value)
    return value


def _models(value):
    """只读固定位置的模型字节，不允许配方传任意文件路径或可执行回调。"""
    raw = (_HOME / "function-models.json").read_bytes()
    ref = value.get("function_models_ref", {})
    if ref != {"path": "rules/python-request-deserialization/0.1.0-rc1/function-models.json", "sha256": c.digest(raw)}:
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
    if left.kind in {"input", "constant"} and right.kind in {"input", "constant"} and sources:
        return Value("input", sources=sources)
    return Value("unknown", sources=sources)


class Analyzer:
    """单文件有界抽象解释；函数分开分析，不真实调用包装函数或外部库。"""
    def __init__(self, raw, path, value, project_shadows=None):
        self.raw, self.path, self.rule = raw, path, value
        self.sha = c.digest(raw)
        self.models = _models(value)
        self.project_shadows = project_shadows
        self.bindings = [{"path": path, "source_sha256": self.sha,
            "import_scope": "single_file_no_project_search_path_context" if project_shadows is None else "provided_project_files_only_no_runtime_sys_path"}]
        self.text, self.tree = _parse(raw, value["limits"])
        self.offsets = []
        offset = 3 if raw.startswith(b"\xef\xbb\xbf") else 0
        for line in self.text.splitlines(keepends=True):
            self.offsets.append(offset)
            offset += len(line.encode("utf8"))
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

    def gap(self, reason, node=None):
        """同原因同原位去重，不把不同位置的真实缺口合并或清零。"""
        row = {"reason": reason, **(self.point(node, "gap") if node else {"path": self.path, "source_sha256": self.sha})}
        key = c.digest(c.encoded(row))
        if key not in self.gap_seen:
            self.gap_seen.add(key)
            self.gaps.append(row)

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
                    return Value(kind, sources=({**self.point(node, "request_input"), "source_precision": base.data},))
            if base.kind in {"request", "input", "container", "local_file", "constant"}:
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
                return Value("input", sources=base.sources)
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
            if callee.kind == "shadow_api":
                self.gap("project_local_module_shadows_registered_model", node)
                return Value("unknown", sources=tuple(s for value in all_values for s in value.sources))
            if callee.kind == "method":
                base, method = callee.data
                if base.kind == "container" and method in self.models["container_read_methods"]:
                    return Value("input", sources=base.sources)
                request_methods = self.models["request_methods"]["flask" if str(base.data).startswith("flask.") else "django"]
                if base.kind == "request" and method in request_methods:
                    return Value(request_methods[method], sources=({**self.point(node, "request_input"), "source_precision": base.data},))
                if base.kind == "input" and method in self.models["preserve_methods"]:
                    return Value("input", sources=base.sources + (self.point(node, "preserving_transform"),))
                if base.kind == "constant" and method in self.models["constant_preserve_methods"]:
                    return base
                if base.kind == "local_file" and method == "read":
                    return base
                if base.kind == "input":
                    self.gap("unmodeled_input_method", node)
                    return Value("unknown", sources=base.sources)
            if callee.kind == "api":
                api = callee.data
                if api in self.models["safe_apis"]:
                    if api in self.models["safe_result_preserving"]:
                        spec = self.models["safe_result_preserving"][api]
                        value = args[0] if args else kws.get(spec["keyword"], UNKNOWN)
                        return Value(spec["kind"], sources=value.sources + ((self.point(node, "safe_parser_result_preserves_origin"),) if value.sources else ()))
                    if api in self.models["local_serializing_apis"]:
                        value = args[0] if args else kws.get("obj", UNKNOWN)
                        return Value("locally_serialized", value)
                    return UNKNOWN
                transforms = self.models["preserving_apis"]
                if api in transforms:
                    spec = transforms[api]
                    value = args[spec["argument"]] if len(args) > spec["argument"] else kws.get(spec["keyword"], UNKNOWN)
                    if expanded:
                        self.gap("expanded_transform_arguments", node)
                        return Value("unknown", sources=value.sources)
                    return Value(value.kind, value.data, value.sources + ((self.point(node, "preserving_transform"),) if value.sources else ()))
                if api == "builtins.open":
                    return Value("local_file")
                if api in self.models["sinks"]:
                    spec = self.models["sinks"][api]
                    value = args[0] if args else next((kws[k] for k in spec["input_keywords"] if k in kws), UNKNOWN)
                    if expanded:
                        self.gap("expanded_sink_arguments", node)
                        return UNKNOWN
                    if api in self.models["local_deserializing_apis"] and value.kind == "locally_serialized":
                        # 本地pickle.dumps封装不等于请求原始pickle字节；解包只恢复原值来源。
                        return value.data
                    policy = spec["loader_policy"]
                    if policy == "select":
                        loader = args[1] if len(args) > 1 else kws.get("Loader", UNKNOWN)
                        if loader.kind == "api" and loader.data in self.models["safe_loaders"]:
                            return Value("container", sources=value.sources + ((self.point(node, "safe_parser_result_preserves_origin"),) if value.sources else ()))
                        if not (loader.kind == "api" and loader.data in self.models["unsafe_loaders"]):
                            self.gap("missing_loader_version_unknown" if len(args) < 2 and "Loader" not in kws else "loader_identity_or_version_unknown", node)
                            return UNKNOWN
                    self.sink(node, api, value)
                    return UNKNOWN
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
        self.candidates.append({"rule_id": RECIPE_ID, "path": self.path, "source_sha256": self.sha,
            **{k: point[k] for k in ("start_line", "end_line", "start_byte", "end_byte")},
            "evidence": evidence, "destination": api, "classification": "candidate_only", "review_required": True,
            "source_precision": "framework_shaped_not_route_confirmed" if any(
                str(e.get("source_precision", "")).startswith("django.") for e in evidence) else "import_bound_request_not_route_confirmed",
            "conditions": ["确认实际HTTP入口、输入完整性验证、库版本、调用权限及部署隔离。",
                "Base64及字节编码不是来源认证；本轮未执行反序列化或证明实际影响。"]})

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
                if exception_entries is not None and self._may_raise(node):
                    exception_entries.append(deepcopy(current))
                next_states.extend(self._statement(node, current, exception_entries))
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
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            self.imports(node, env)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            env[node.name] = Value("function", node.name)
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
            self.expr(node.value, env)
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
            for item in node.items:
                value = self.expr(item.context_expr, env)
                if item.optional_vars:
                    self.assign(item.optional_vars, value, env)
            return self._paths(node.body, env, exception_entries)
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.While, ast.Match)):
            if any(isinstance(n, ast.Name) and (env.get(n.id, UNKNOWN).sources or env.get(n.id, UNKNOWN).kind == "request") for n in ast.walk(node)):
                self.gap("unsupported_control_flow", node)
            for name in _locals(type("Scope", (), {"body": [node]})()):
                env[name] = UNKNOWN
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
        self.class_ids = {id(node) for node in self.tree.body if isinstance(node, ast.ClassDef)}
        # 普通类方法可使用同一模块导入与显式request形参；不猜self字段/继承关系。
        for cls in (node for node in self.tree.body if isinstance(node, ast.ClassDef)):
            functions.extend(node for node in cls.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)))
            if any(isinstance(node, ast.ClassDef) for node in cls.body):
                self.gap("nested_class_context_not_analyzed", cls)
        self.function_ids = {id(node) for node in functions}
        module, _ = self.block(self.tree.body, {})
        for node in functions:
            env = deepcopy(module)
            for name in _locals(node):
                env[name] = UNKNOWN
            args = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
            if node.args.vararg:
                args.append(node.args.vararg)
            if node.args.kwarg:
                args.append(node.args.kwarg)
            for arg in args:
                env[arg.arg] = Value("request", "django.framework_shaped_parameter") if self.django and arg.arg == "request" else UNKNOWN
            self.block(node.body, env)
            if any(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) for n in node.body):
                self.gap("nested_function_context_not_analyzed", node)
        return self.output()

    def output(self):
        """与旧配方共享结果结构，语义及recipe身份保持独立。"""
        return {"schema": "experience-source-review/1", "recipe_id": RECIPE_ID,
            "recipe_sha256": c.digest(c.encoded(self.rule)), "path": self.path, "source_sha256": self.sha,
            "candidates": self.candidates, "gaps": self.gaps, "binding_evidence": self.bindings,
            "source_execution": False, "security_confirmation": False}


def _analyze(source, path, recipe_value, project_shadows=None):
    """单文件求值及内部项目索引入口，不接外部路径或执行上下文。"""
    value = validate_recipe(recipe_value)
    c.relative_path(path)
    if type(source) is not bytes:
        c.fail("RULE_SOURCE_BYTES", "源码必须是原始字节。")
    try:
        if not path.lower().endswith((".py", ".pyw")):
            raise ValueError("unsupported_language")
        return Analyzer(source, path, value, project_shadows).run()
    except (ValueError, RecursionError) as exc:
        return {"schema": "experience-source-review/1", "recipe_id": RECIPE_ID,
            "recipe_sha256": c.digest(c.encoded(value)), "path": path, "source_sha256": c.digest(source),
            "candidates": [], "gaps": [{"reason": str(exc) if isinstance(exc, ValueError) else "analysis_recursion_limit",
                "path": path, "source_sha256": c.digest(source)}], "binding_evidence": [],
            "source_execution": False, "security_confirmation": False}


def analyze(source, path, recipe_value):
    """单文件没有项目importpath上下文；此限制随binding_evidence显式保存。"""
    return _analyze(source, path, recipe_value)


def analyze_project(files, recipe_value):
    """同一获准快照的至多128文件/4MiB；不读外部邻居、不假造跨文件闭包。"""
    value = validate_recipe(recipe_value)
    if type(files) is not dict or len(files) > 128 or any(type(k) is not str or type(v) is not bytes for k, v in files.items()) or sum(len(v) for v in files.values()) > 4*1024*1024:
        c.fail("RULE_PROJECT_LIMIT", "反序列化资料最多128文件、总4MiB。", 409)
    model = _models(value)
    roots = {name.split(".")[0] for name in [*model["sinks"], *model["preserving_apis"], *model["safe_apis"], *model["request_imports"]]}
    roots.update(model["framework_modules"])
    shadows = {}
    for module in roots - {"builtins"}:
        for path in (module + ".py", module + "/__init__.py"):
            if path in files:
                shadows[module] = {"dependency_path": path, "dependency_sha256": c.digest(files[path])}
                break
    return {"schema": "experience-project-review/1", "recipe_id": RECIPE_ID,
        "recipe_sha256": c.digest(c.encoded(value)), "files": [_analyze(files[p], p, value, shadows) for p in sorted(files)],
        "source_execution": False, "security_confirmation": False,
        "limits": {"files": 128, "bytes": 4*1024*1024, "file_bytes": value["limits"]["file_bytes"], "ast_nodes_per_file": value["limits"]["ast_nodes"]},
        "coverage_notice": "固定Python请求反序列化静态配方；跨文件包装和未知绑定保留缺口，不执行源码或证明部署行为。"}
