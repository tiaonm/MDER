"""D153增量配方：复用v3求值/E边界，只修调用签名与目标minor相关语义。

源码始终作为字节/AST材料处理，不导入目标、不调用反序列化器。宿主解释器
版本不是目标版本；.python-version只作为获准快照中的声明证据，绝不写成安装事实。
"""
from copy import deepcopy
import ast
import json
from pathlib import Path, PurePosixPath
import re

from .. import contracts as c
from . import deserialization_engine_v3 as v3

Value = v3.Value
UNKNOWN = v3.UNKNOWN
RECIPE_ID = "python-request-deserialization/0.4.0-rc1"
_HOME = Path(__file__).resolve().parents[4] / "rules/python-request-deserialization/0.4.0-rc1"
_SUPPORTED = {"3.12", "3.14"}


def _models(value):
    """只允许新包固定模型原字节；不让外部规则选择文件或执行代码。"""
    raw = (_HOME / "function-models.json").read_bytes()
    expected = {"path": "rules/python-request-deserialization/0.4.0-rc1/function-models.json", "sha256": c.digest(raw)}
    if value.get("function_models_ref") != expected:
        c.fail("RULE_MODEL_CHANGED", "新反序列化函数模型与冻结摘要不符。", 409)
    return json.loads(raw)


def recipe():
    """返回独立0.4配方；旧配方和模块全局身份不修改。"""
    result = json.loads((_HOME / "recipe.json").read_bytes())
    _models(result)
    return result


def validate_recipe(value):
    """沿用固定完整配方准入，不容忍静默改字段或附带可执行内容。"""
    if type(value) is not dict or c.encoded(value) != c.encoded(recipe()):
        c.fail("RULE_RECIPE", "反序列化规则不是本版本完整登记配方。", 409)
    return deepcopy(value)


def _runtime(path, files):
    """只认最近祖先的完整单条声明；坏近层遮蔽父层，绝不取宿主版本补缺失。"""
    result = {"schema": "python-runtime-declaration/1", "status": "not_provided", "minor": None,
        "installed": False, "deployment_verified": False, "basis": "nearest_ancestor_dot_python_version", "evidence": []}
    parent = PurePosixPath(path).parent
    selected = None
    while True:
        name = str(parent / ".python-version")
        if name in files:
            selected = name
            break
        if str(parent) == ".":
            break
        parent = parent.parent
    if selected is None:
        return result
    raw = files[selected]
    ref = {"role": "declared_python_runtime", "path": selected, "source_sha256": c.digest(raw), "installed": False}
    result["selected_path"] = selected
    if len(raw) > 4096:
        result.update(status="material_limit", evidence=[ref])
        return result
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeError:
        result.update(status="invalid_encoding", evidence=[ref])
        return result
    offset = 3 if raw.startswith(b"\xef\xbb\xbf") else 0
    evidence = []
    for number, line in enumerate(text.splitlines(keepends=True), 1):
        body = line.rstrip("\r\n")
        if body.strip():
            evidence.append({**ref, "declaration": body.strip(), "start_line": number, "end_line": number,
                "start_byte": offset, "end_byte": offset + len(body.encode("utf8"))})
        offset += len(line.encode("utf8"))
    result["evidence"] = evidence or [ref]
    if len(evidence) != 1:
        result["status"] = "conflicting_or_incomplete"
        return result
    declared = evidence[0]["declaration"]
    match = re.fullmatch(r"(\d+)\.(\d+)(?:\.(\d+))?", declared)
    if not match:
        result["status"] = "invalid_declaration"
        return result
    minor = match[1] + "." + match[2]
    if minor not in _SUPPORTED:
        result["status"] = "unsupported_declared"
        return result
    result.update(status="exact_declared", minor=minor)
    return result


class Analyzer(v3.Analyzer):
    """继承v3的控制流/文件堆/Value/E桥接；仅接管两种准确API调用。"""
    def __init__(self, raw, path, value, project_shadows=None, dependency=None, project_files=None, project_index=None):
        # 母类构造只读旧模型进行AST初始化；之后在本实例上换新模型，绝不改旧模块全局。
        super().__init__(raw, path, v3.recipe(), project_shadows, dependency, project_files, project_index)
        self.rule, self.models = value, _models(value)
        self.runtime_resolution = _runtime(path, project_files or {})

    def _pure_api(self, node, env):
        """不求值的身份探测，仅覆盖无动态接收者的Name/Attribute链。"""
        if isinstance(node, ast.Name):
            bound = env.get(node.id, Value("api", "builtins." + node.id) if node.id in {"bytes", "str", "open"} else UNKNOWN)
            return bound if bound.kind == "api" else UNKNOWN
        if isinstance(node, ast.Attribute):
            base = self._pure_api(node.value, env)
            return Value("api", base.data + "." + node.attr) if base.kind == "api" else UNKNOWN
        return UNKNOWN

    def _call_values(self, node, env, depth):
        """正式求值callee先于参数，各一次；展开表达式也求值，但不猜展开成员。"""
        self.steps += 1
        if depth > self.rule["limits"]["expr_depth"] or self.steps > 100000:
            raise ValueError("analysis_step_limit")
        callee = self.expr(node.func, env, depth + 1)
        args = [self.expr(arg.value if isinstance(arg, ast.Starred) else arg, env, depth + 1) for arg in node.args]
        kws = [(kw.arg, self.expr(kw.value, env, depth + 1)) for kw in node.keywords]
        expanded = any(isinstance(arg, ast.Starred) for arg in node.args) or any(key is None for key, _ in kws)
        return callee, args, kws, expanded

    def _binding_error(self, node, api, reason):
        """签名绑定失败与输入类型失败分开存证，均只改变抽象控制，不真实调用。"""
        self.limitations.append({**self.point(node, "definite_argument_binding_error"), "reason": reason,
            "api": api, "exception": "TypeError", "runtime_resolution": deepcopy(self.runtime_resolution),
            "scope": "registered_3_12_and_3_14_signature_not_runtime_verification"})
        raise v3.DefiniteRaise("TypeError", node)

    def definite_raise(self, name, node, reason, value):
        """保留准确类型/原位与目标声明，不再泛称全部Python3或借宿主版本。"""
        self.limitations.append({**self.point(node, "definite_exception"), "reason": reason,
            "exception": name, "input_type": value.value_type, "runtime_resolution": deepcopy(self.runtime_resolution),
            "scope": "registered_supported_minor_API_semantics_not_runtime_verification"})
        raise v3.DefiniteRaise(name, node)

    def _version_gap(self, node, reason):
        """缺minor是本方法不可闭合的证据，不可通过普通限制投影或unknown删除。"""
        row = {**self.point(node, "gap"), "reason": reason, "runtime_resolution": deepcopy(self.runtime_resolution)}
        key = c.digest(c.encoded(row))
        if key not in self.gap_seen:
            self.gap_seen.add(key)
            self.gaps.append(row)

    def expr(self, node, env, depth=0):
        """仅准确API由新模型处理；动态callee及其它语法仍由原求值器求值一次。"""
        api = self._pure_api(node.func, env) if isinstance(node, ast.Call) else UNKNOWN
        if api.kind != "api" or api.data not in {"pickle.loads", "builtins.bytes.fromhex"}:
            return super().expr(node, env, depth)
        callee, args, kws, expanded = self._call_values(node, env, depth)
        values = args + [value for _, value in kws]
        sources = tuple(row for value in values for row in value.sources)
        if expanded:
            self.invalidate_files(values, env)
            self.gap("expanded_sink_arguments" if api.data == "pickle.loads" else "expanded_transform_arguments", node)
            return Value("unknown", sources=sources)
        keys = [key for key, _ in kws]
        if api.data == "pickle.loads":
            # data是位置专用，四个配置项仅keyword；错误data=不能混成bytes/text输入错误。
            allowed = set(self.models["call_signatures"]["pickle.loads"]["keyword_only"])
            if len(args) != 1 or len(set(keys)) != len(keys) or any(key not in allowed for key in keys):
                self._binding_error(node, api.data, "pickle_loads_argument_binding_error")
            value = args[0]
            if value.kind == "local_file":
                self.definite_raise("TypeError", node, "pickle_loads_rejects_file_object", value)
            if value.value_type != "unknown" and value.value_type not in self.models["sink_input_types"]["pickle.loads"]:
                self.definite_raise("TypeError", node, "definite_type_error_before_deserialization", value)
            if value.kind == "locally_serialized":
                return value.data
            self.sink(node, api.data, value)
            return UNKNOWN
        # fromhex的string也位置专用；先完成参数求值/签名校验再讨论minor与输入类型。
        if len(args) != 1 or kws:
            self._binding_error(node, api.data, "bytes_fromhex_argument_binding_error")
        value = args[0]
        minor = self.runtime_resolution["minor"]
        if value.value_type == "bytes" and minor == "3.12":
            self.definite_raise("TypeError", node, "fromhex_requires_text_for_declared_3_12", value)
        if value.value_type == "bytes" and minor not in _SUPPORTED:
            self._version_gap(node, "fromhex_runtime_minor_unknown")
            return Value("unknown", sources=value.sources + (self.point(node, "version_sensitive_transform"),))
        if value.value_type not in {"bytes", "text"}:
            self._version_gap(node, "fromhex_argument_type_unknown")
            return Value("unknown", sources=value.sources + (self.point(node, "version_sensitive_transform"),))
        if value.kind == "constant" and not ((value.value_type == "text" and type(value.data) is str) or
                (value.value_type == "bytes" and type(value.data) is bytes)):
            # 母版的通用类型转换可能只更新类型而保留原data；不能拿旧data当转换后字面量。
            self._version_gap(node, "fromhex_literal_representation_unknown")
            return Value("unknown", sources=value.sources + (self.point(node, "version_sensitive_transform"),))
        if value.kind == "constant" and type(value.data) in {str, bytes}:
            # 仅解析良性字面量的hex语法，不导入目标或调用任何反序列化器。
            # 3.14对非ASCII bytes是ValueError；宿主ASCII解码异常不能原样冒充目标异常。
            try:
                text = value.data.decode("ascii") if type(value.data) is bytes else value.data
                decoded = bytes.fromhex(text)
            except (UnicodeError, ValueError):
                self.definite_raise("ValueError", node, "fromhex_literal_invalid_hex", value)
            return Value("constant", decoded, value_type="bytes")
        self.limitations.append({**self.point(node, "conditional_conversion"), "reason": "fromhex_valid_ASCII_hex_required",
            "runtime_resolution": deepcopy(self.runtime_resolution), "scope": "normal_completion_branch_only_not_runtime_success"})
        return Value(value.kind, sources=value.sources + (self.point(node, "preserving_transform"),), value_type="bytes")

    def output(self):
        """保持共享报告结构，独立身份及minor证据在新条目中可追溯。"""
        result = super().output()
        result.update(recipe_id=RECIPE_ID, recipe_sha256=c.digest(c.encoded(self.rule)),
            runtime_condition=deepcopy(self.rule["runtime_condition"]), runtime_resolution=deepcopy(self.runtime_resolution))
        result["binding_error_evidence"] = [row for row in self.limitations if row.get("role") == "definite_argument_binding_error"]
        for candidate in result["candidates"]:
            candidate["rule_id"] = RECIPE_ID
            candidate["conditions"] = ["仅按本包登记的3.12/3.14 API语义；版本敏感操作依获准目标声明，声明不是实际部署验证。"] + [
                item for item in candidate["conditions"] if not item.startswith("本方法按注册Python3")]
        return result


def _analyze(source, path, value, project_shadows=None, dependency=None, project_files=None, project_index=None):
    """构造继承实例而非改母类全局；失败仍带runtime解析状态，不能退回空成功。"""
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
            "candidates": [], "gaps": [{"reason": str(exc) if isinstance(exc, ValueError) else "analysis_recursion_limit",
                "path": path, "source_sha256": c.digest(source)}], "coverage_limitations": [], "binding_evidence": [],
            "runtime_resolution": _runtime(path, project_files or {}), "runtime_condition": deepcopy(value["runtime_condition"]),
            "binding_error_evidence": [], "type_evidence": [], "e_summary_evidence": [],
            "source_execution": False, "security_confirmation": False}


def analyze(source, path, recipe_value):
    """单文件未提供目标版本材料，版本敏感模型必须以unknown处理。"""
    return _analyze(source, path, validate_recipe(recipe_value))


def analyze_project(files, recipe_value):
    """仅消费至多128文件/4MiB快照；.python-version与requirements各保独立来源。"""
    value = validate_recipe(recipe_value)
    if type(files) is not dict or len(files) > 128 or any(type(k) is not str or type(v) is not bytes for k, v in files.items()) or sum(map(len, files.values())) > 4*1024*1024:
        c.fail("RULE_PROJECT_LIMIT", "反序列化资料最多128文件、总4MiB。", 409)
    files = dict(files)
    for path in files:
        c.relative_path(path)
        if path.endswith("requirements.txt") and (len(files[path]) > value["limits"]["file_bytes"] or files[path].count(b"\n") > 10000):
            c.fail("RULE_DEPENDENCY_LIMIT", "依赖材料每份最多256KiB、10,000行。", 409)
    models = _models(value)
    roots = {name.split(".")[0] for name in [*models["sinks"], *models["preserving_apis"], *models["safe_apis"], *models["request_imports"]]}
    roots.update(models["framework_modules"])
    shadows = {}
    for module in roots - {"builtins"}:
        for path in (module + ".py", module + "/__init__.py"):
            if path in files:
                shadows[module] = {"dependency_path": path, "dependency_sha256": c.digest(files[path])}
                break
    index = {}
    return {"schema": "experience-project-review/1", "recipe_id": RECIPE_ID, "recipe_sha256": c.digest(c.encoded(value)),
        "files": [_analyze(files[path], path, value, shadows, v3._dependency(path, files), files, index)
            for path in sorted(files) if path.lower().endswith((".py", ".pyw"))],
        "runtime_evidence": [{"role": "runtime_declaration_material", "path": path, "source_sha256": c.digest(raw), "bytes": len(raw), "installed": False}
            for path, raw in sorted(files.items()) if PurePosixPath(path).name == ".python-version"],
        "dependency_evidence": [{"path": path, "source_sha256": c.digest(raw), "role": "dependency_material", "installed": False}
            for path, raw in sorted(files.items()) if path.endswith("requirements.txt")],
        "engine_reuse": {"mode": "v3_inheritance_E_function_boundary_with_M_AST_body", "native": False,
            "formal_frontend_called": False, "dependency_manifest": v3.dependency_manifest()},
        "limits": {"files": 128, "bytes": 4*1024*1024, "file_bytes": value["limits"]["file_bytes"], "runtime_declaration_bytes": 4096,
            "dependency_lines": 10000, "ast_nodes_per_file": value["limits"]["ast_nodes"]},
        "coverage_notice": "目标minor仅来源于获准.python-version声明；不是宿主版本或已安装事实。未知版本/身份/展开保缺口，候选不证明真实影响。",
        "source_execution": False, "security_confirmation": False}
