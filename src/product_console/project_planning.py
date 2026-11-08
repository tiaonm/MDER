# 质量侧静态画像与候选计划：只读已导入字节，声明、可靠预期和实际执行分别保留。
# 本文件字节参与规则身份，注释也会改变摘要；不把旧版分析或验收移给当前工作树。
"""Source-bound project profiles and candidate test plans, without code execution."""
from __future__ import annotations

import ast
from copy import deepcopy
import json
from pathlib import Path
import re
import tomllib

from . import local_projects as lp
from .project_environments import EnvironmentRepository, save_record, read_record
from .store import StoreError


RULE_VERSION = "d17-static-project-plan/v1"
SCHEMA = "d17-project-planning/v1"
FIELDS = {"expected_source_sha256", "expected_project_version", "expected_revision", "expected_environment_revision"}
LIMITS = {"python_files": 60, "file_bytes": 262144, "python_bytes": 2097152,
          "ast_nodes": 20000, "test_definitions": 200, "entries": 100, "scenarios": 12,
          "references_per_item": 20, "revisions": 50}
NAME = re.compile(r"^revision-([0-9]{6})\.json$")
RECORD_FIELDS = {"schema", "rule_version", "rule_sha256", "workspace", "import_id", "project_id",
    "project_version", "source_sha256", "environment_revision", "environment_snapshot", "revision",
    "created_at", "analysis", "previous_sha256", "key_sha256", "request_sha256"}
LOADED_RULE_SHA = lp.digest(Path(__file__).read_bytes())


# 以稳定产品错误码表达输入、版本或原件缺口，不把读取失败当作无测试。
def fail(code, message, status=400):
    raise StoreError(code, message, status)


# 调用时重核规则字节与加载时一致，防止同一进程混用新旧源码。
def rule_sha():
    current = lp.digest(Path(__file__).read_bytes())
    if current != LOADED_RULE_SHA:
        fail("PLANNING_RULE_CHANGED", "画像规则文件已变化，请按新版本正常重启后再形成计划。", 409)
    return current


# 展示用声明文本折叠空白并限长，不将声明内容执行或解析为业务规则。
def text(value, maximum=180):
    if type(value) is not str:
        return None
    return " ".join(value.split())[:maximum]


# 来源位置同时绑定清单路径和原SHA；文件扩展名等线索可只有文件级引用。
def reference(entry, node=None, kind="file", line=None):
    start = line if line is not None else getattr(node, "lineno", 1)
    end = max(start, getattr(node, "end_lineno", start))
    return {"path": entry["path"], "sha256": entry["sha256"], "line": start,
            "end_line": end, "kind": kind}


# 遍历当前函数体但不进入内层函数／类；辅助函数的assert不能冒充当前测试的断言。
def scoped_nodes(function):
    """Nested helper definitions are separate scopes, not test assertions."""
    pending = list(reversed(function.body))
    while pending:
        node = pending.pop()
        yield node
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            pending.extend(reversed(list(ast.iter_child_nodes(node))))


# 有界静态读取与AST分析，不import目标、不做pytest收集；定义数与参数化声明不等于实际用例分母。
# 超预算、语法或编码不支持逐文件留警告，缺业务规则不由函数名／路由名补成预期。
def analyze(root, record):
    """A bounded syntactic inventory. No imports, collection or source evaluation."""
    folder = lp.LocalProjectRepository(root, None)._folder(record["id"]) / "source"
    files = {item["path"]: item for item in record["files"]}
    facts, entries, definitions, warnings = [], [], [], []
    parsed, attempted, byte_count, total_definitions, total_assertions, parameterized = 0, 0, 0, 0, 0, 0
    python_files = sorted(name for name in files if name.endswith(".py"))
    parsed_test_files, fixture_refs, data_refs = set(), [], []

    # 事实／材料声明分类型保存来源；每项最多展示20条引用，不因此称完整覆盖。
    def fact(identifier, label, value, sources, classification="static_fact"):
        facts.append({"id": identifier, "label": label, "value": str(value), "classification": classification,
                      "sources": sources[:LIMITS["references_per_item"]]})

    if python_files:
        fact("python", "源码形态", f"文件清单含 {len(python_files)} 份Python源码；未加载或运行。",
             [reference(files[python_files[0]], kind="file_extension")])
    metadata_name = "pyproject.toml"
    if metadata_name in files:
        entry = files[metadata_name]
        try:
            raw = lp.ordinary(folder / metadata_name).read_bytes()
            metadata = tomllib.loads(raw.decode("utf-8-sig"))
            project = metadata.get("project", {})
            if type(project) is not dict:
                raise ValueError("project section")
            lines = raw.decode("utf-8-sig").splitlines()
            metadata_source = reference(entry, kind="project_metadata")
            metadata_source["end_line"] = max(1, len(lines))
            for field, label in (("name", "项目声明名称"), ("description", "项目材料说明"), ("requires-python", "声明的Python要求")):
                value = text(project.get(field))
                if value:
                    fact("project-" + field, label, value, [deepcopy(metadata_source)], "material_declaration")
            declared = project.get("dependencies", [])
            if type(declared) is list:
                # Show package identities, not arbitrary source URLs or commands.
                names = []
                for value in declared[:20]:
                    match = re.match(r"[A-Za-z0-9][A-Za-z0-9_.-]*", value) if type(value) is str else None
                    if match:
                        names.append(match.group(0))
                if declared:
                    fact("dependencies", "声明的直接依赖", "、".join(names) if names else "声明存在，格式需核对",
                         [deepcopy(metadata_source)], "material_declaration")
        except (OSError, ValueError, TypeError, UnicodeError, RecursionError):
            warnings.append("pyproject.toml未能按支持的数据格式读取；未据此推断项目要求。")

    for name in python_files:
        entry = files[name]
        if (attempted >= LIMITS["python_files"] or entry["bytes"] > LIMITS["file_bytes"]
                or byte_count + entry["bytes"] > LIMITS["python_bytes"]):
            warnings.append(name + "：超出本轮静态解析预算，内容未纳入判断。")
            continue
        try:
            raw = lp.ordinary(folder / name).read_bytes()
            attempted += 1
            byte_count += len(raw)
            tree = ast.parse(raw.decode("utf-8-sig"))
            nodes = list(ast.walk(tree))
            if len(nodes) > LIMITS["ast_nodes"]:
                raise ValueError("node budget")
        except (OSError, SyntaxError, ValueError, UnicodeError, RecursionError, MemoryError):
            warnings.append(name + "：语法、编码或结构不在当前解析范围；未推断其测试与入口。")
            continue
        parsed += 1
        test_file = Path(name).name.startswith("test_") or Path(name).name.endswith("_test.py")
        if test_file:
            parsed_test_files.add(name)
        for node in nodes:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                modules = [item.name for item in node.names] if isinstance(node, ast.Import) else [node.module or ""]
                if any(module == "sqlite3" or module.startswith("sqlite3.") for module in modules):
                    data_refs.append(reference(entry, node, "import_declaration"))
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            decorators = [item.func if isinstance(item, ast.Call) else item for item in node.decorator_list]
            if any(isinstance(item, ast.Attribute) and item.attr == "fixture" for item in decorators):
                fixture_refs.append(reference(entry, node, "fixture_declaration"))
            if test_file and node.name.startswith("test_"):
                total_definitions += 1
                assertions = [reference(entry, item, "assertion") for item in scoped_nodes(node) if isinstance(item, ast.Assert)]
                total_assertions += len(assertions)
                is_parameterized = any(isinstance(item, ast.Attribute) and item.attr == "parametrize" for item in decorators)
                parameterized += int(is_parameterized)
                if len(definitions) < LIMITS["test_definitions"]:
                    definitions.append({"name": node.name, "source": reference(entry, node, "test_declaration"),
                        "assertion_count": len(assertions), "assertion_sources": assertions[:LIMITS["references_per_item"]],
                        "parameterized_declaration": is_parameterized})
            if not test_file:
                for decorator in node.decorator_list:
                    if (isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute)
                            and decorator.func.attr in {"route", "get", "post", "put", "delete", "patch"}
                            and decorator.args and isinstance(decorator.args[0], ast.Constant)
                            and type(decorator.args[0].value) is str and len(entries) < LIMITS["entries"]):
                        entries.append({"name": node.name, "kind": "route_declaration",
                            "sources": [reference(entry, decorator, "route_declaration")]})
                        break

    if definitions:
        fact("tests", "已有测试声明", f"静态识别 {total_definitions} 个测试函数声明、{total_assertions} 处assert语句；实际收集数量未核。",
             [item["source"] for item in definitions])
    if entries:
        fact("entries", "入口线索", f"观察到 {len(entries)} 处路由形式的装饰器声明；完整注册与实际地址待核。",
             [item["sources"][0] for item in entries])
    if fixture_refs:
        fact("fixtures", "测试辅助声明", "存在fixture形式的测试辅助声明；初始化、清理及外部依赖尚未执行核验。", fixture_refs)
    if data_refs:
        fact("data", "存储线索", "代码包含sqlite3导入声明；实际连接、数据归属和运行配置待确认。", data_refs)
    html_files = sorted(name for name in files if Path(name).suffix.lower() in {".html", ".htm"})
    if html_files:
        fact("html", "页面材料", f"文件清单含 {len(html_files)} 份HTML页面材料；未加载页面或执行脚本。",
             [reference(files[html_files[0]], kind="file_extension")])
    docs = sorted(name for name in files if Path(name).name.lower().startswith(("readme", "requirements")))
    if docs:
        fact("documents", "说明材料", "存在项目说明或依赖材料，独立业务规则及适用性仍需核实。",
             [reference(files[name], kind="material_file") for name in docs])
    if not facts:
        first = next(iter(files.values()))
        fact("files", "导入材料", f"已核验 {len(files)} 份文件；当前规则不足以据此确认业务形态。", [reference(first)])
    if total_definitions > len(definitions):
        warnings.append("测试声明展示已达200项上界，其余声明未逐项列出；不据此声称覆盖完整。")
    if len(entries) == LIMITS["entries"]:
        warnings.append("入口展示已达100项上界，完整入口集合仍待核对。")

    unknowns = [
        {"id": "business", "label": "业务规则与核心任务", "reason": "材料或代码声明不能独立证明用户期望和完整业务不变量。", "required_material": "具名需求、核心用户任务、输入与预期结果及适用版本。"},
        {"id": "identity", "label": "角色与数据", "reason": "没有从符号名称推定真实角色、账号权限或测试数据。", "required_material": "允许使用的角色/账号引用、测试数据及初始化和清理规则。"},
        {"id": "coverage", "label": "实际覆盖与用例分母", "reason": "未执行测试收集；函数声明、参数化和断言位置不等于实际用例数量或业务覆盖。", "required_material": "实际收集结果、需求到用例的对应关系及未覆盖项复核。"},
        {"id": "runtime", "label": "依赖与外部条件", "reason": "未安装或启动项目，无法据清单判断依赖兼容、外部服务或隔离就绪。", "required_material": "依赖核验、运行配置、外部服务需求及本次资源与收尾记录。"}]
    # actual_cases明确为null／not_run；缺实际收集事实时不能填0，声明数也不能作通过分母。
    inventory = {"file_count": len(parsed_test_files), "definition_count": total_definitions,
        "assertion_count": total_assertions, "parameterized_definition_count": parameterized,
        "actual_cases": None, "collection_status": "not_run", "definitions": definitions}
    scenarios = []
    common_conditions = ["目标绑定本次源文件快照与有效环境修订。", "先核依赖兼容、本次隔离及导入源码执行接线。",
        "账号/数据和外部服务有明确适用范围；执行前冻结预算、停止和清理规则。"]
    # 候选说明测什么、理由、预期来源和执行条件，状态固定未执行；有assert依据也不代表需求完整。
    def scenario(identifier, title, dimension, priority, what, reason, expected, refs, inputs, unknown):
        scenarios.append({"id": identifier, "title": title, "dimension": dimension, "priority": priority,
            "what": what, "selection_reason": reason, "expected": expected,
            "expected_status": "existing_assertions" if refs else "needs_confirmation",
            "expected_sources": refs[:LIMITS["references_per_item"]], "input_sources": inputs[:LIMITS["references_per_item"]],
            "conditions": list(common_conditions), "evidence_required": ["本次目标和环境版本。", "实际操作/执行日志与结果原件。", "失败、未执行与实际停止/清理记录。"],
            "unknowns": unknown, "status": "not_executed", "execution_ready": False})
    grouped = {}
    for item in definitions:
        grouped.setdefault(item["source"]["path"], []).append(item)
    for index, (path, members) in enumerate(sorted(grouped.items())):
        if index >= 8:
            warnings.append("已有测试计划按最多8份文件列示，其余仍需规划复核。")
            break
        refs = [source for item in members for source in item["assertion_sources"]]
        scenario("existing-" + str(index + 1), "复用 " + path + " 的测试声明", "已有测试回归", 1,
            f"核对该文件的 {len(members)} 个已列示测试声明及其实际收集、执行结果。",
            "当前快照已有具名测试材料，优先保留作者编写的回归预期并核实际行为。",
            "以所列当前源码assert语句作为已有回归预期来源；其独立业务适用性仍待确认。" if refs else "尚未找到本轮可识别的assert语句；需确认其他预期来源后再判定。",
            refs, [item["source"] for item in members],
            ["静态定义数不是实际用例数；参数化、动态收集和插件行为未核。", "已有断言不能证明需求完整或测试必然有效。"])
    if entries:
        scenario("contract-candidate", "补充入口与接口契约场景", "接口与功能", 2,
            "核已观察入口的输入、返回结构、错误语义及核心用户流程，再确认补充用例。",
            "当前代码有入口声明，但尚无可靠的需求到测试覆盖对应；需确认已有测试是否遗漏适用场景。",
            "需要版本化接口契约或具名业务规则；不从路由或函数名猜测正确返回值。", [],
            [item["sources"][0] for item in entries], ["实际入口集合和业务覆盖关系待确认。", "尚缺可用于新增用例的独立预期来源。"])
    if data_refs:
        scenario("data-candidate", "补充数据正确性与恢复场景", "数据与可靠性", 2,
            "确认数据创建、修改、失败恢复和重复操作应满足的关系，再补充适用用例。",
            "材料中有存储使用线索，需核数据规则和初始化/清理责任。",
            "需要已确认的数据不变量与恢复规则；未设定未经确认的一致性阈值。", [], data_refs,
            ["业务数据关系、失败预期与恢复要求尚未提供。"])
    if html_files and not definitions:
        scenario("page-candidate", "确认页面加载与核心交互场景", "交互与功能", 2,
            "先明确目标浏览器、核心操作、输入和页面/数据变化，再形成可验证场景。",
            "材料包含页面文件，但没有识别到本轮支持的测试声明；仍保留规划出口。",
            "需要用户任务、交互预期和支持环境；不从页面标题、按钮文字猜测业务正确性。", [],
            [reference(files[name], kind="material_file") for name in html_files], ["独立业务预期、浏览器运行条件及交互驱动尚未就绪。"])
    # 没有已有测试也保留需求候选出口，不把缺测试误写为无需测试。
    if not scenarios:
        scenario("requirements-candidate", "明确核心任务并补充适用用例", "需求与功能", 2,
            "先收集项目用途、入口、关键输入和可接受结果，再选择适用测试方法。",
            "当前材料不足以识别可复用测试；缺少原有测试不应关闭规划入口。",
            "需要需求、契约或人工确认规则；当前不生成通过判据。", [], [reference(next(iter(files.values())))],
            ["尚缺具名需求、适用测试方法及可靠预期来源。"])
    scenario("lifecycle-candidate", "确认执行失败、停止与收尾场景", "可靠性与环境", 3,
        "在执行接通后，按冻结规则核失败、期限、取消及实际收尾中的适用路径。",
        "真实结果依赖可解释的执行与收尾；环境配置和计划保存不能代替这些事实。",
        "需要确认平台侧执行规则和目标自身恢复语义；分别冻结预期，不由计划文本证明已满足。", [], [],
        ["本次执行资源尚未创建；平台与目标的恢复责任需分别核对。"])
    return {"rule_version": RULE_VERSION,
        "profile": {"facts": facts, "entries": entries, "test_inventory": inventory, "unknowns": unknowns,
            "analysis_limits": {"limits": deepcopy(LIMITS), "python_files_found": len(python_files),
                "python_files_parsed": parsed, "python_files_attempted": attempted, "python_bytes_read": byte_count,
                "python_files_not_parsed": len(python_files) - parsed, "warnings": warnings,
                "statement": "只核支持的静态声明；未导入代码、执行测试收集或推断完整业务覆盖。"}},
        "plan": {"scenarios": scenarios[:LIMITS["scenarios"]], "common_gaps": [item["reason"] for item in unknowns],
            "statement": "产品候选计划，尚未执行；已有断言与待确认规则分别列示，保存不开放执行。"}}


# 只读公开字段投影，不带内部幂等键／前驱链字段，返回深拷贝避免污染已存内容。
def public(value):
    if value is None:
        return None
    return {key: deepcopy(value[key]) for key in ("revision", "created_at", "source_sha256", "project_id",
        "project_version", "environment_revision", "environment_snapshot", "rule_version", "rule_sha256", "analysis")}


# 画像与计划修订只追加，绑定源码、项目登记和环境版本，独立于实际执行结果。
class PlanningRepository:
    # 导入及环境身份核对复用同一环境仓库，计划写入独立runtime/d17目录。
    def __init__(self, root, store):
        self.root, self.store = Path(root).resolve(), store
        self.environments = EnvironmentRepository(root, store)
        self.base = self.root / "runtime/d17/planning"

    # 先经导入仓库校验标识，再核普通目录，避免把任意路径当计划ID。
    def _folder(self, import_id):
        self.environments.imports._folder(import_id)
        return lp.ordinary(self.base / import_id)

    # 逐版核连续序号、前驱SHA、规则身份及本次重算分析，不能只凭记录边车摘要自洽就接受。
    # 环境引用要能回到对应配置原件；execution_ready固定false，不借保存记录证明运行条件。
    def _records(self, import_id, record, analysis):
        values, previous = [], None
        try:
            configs, _ = self.environments._records(import_id, record)
            configurations = {item["revision"]: item for item in configs}
            for path in sorted(self._folder(import_id).glob("revision-*.json")):
                if not NAME.fullmatch(path.name) or len(values) >= LIMITS["revisions"]:
                    raise ValueError("revision name or count")
                value = read_record(path)
                if (set(value) != RECORD_FIELDS or value["schema"] != SCHEMA
                        or value["rule_version"] != RULE_VERSION or value["rule_sha256"] != rule_sha()
                        or type(value["revision"]) is not int or value["revision"] != len(values) + 1
                        or path.name != f'revision-{value["revision"]:06d}.json'
                        or value["workspace"] != self.store.workspace or value["import_id"] != import_id
                        or value["project_id"] != record["project_id"] or value["source_sha256"] != record["source_sha256"]
                        or type(value["project_version"]) is not int or value["project_version"] < 1
                        or type(value["environment_revision"]) is not int or value["environment_revision"] < 0
                        or value["previous_sha256"] != previous or type(value["created_at"]) is not str
                        or lp.encoded(value["analysis"]) != lp.encoded(analysis)
                        or not all(type(value[field]) is str and re.fullmatch(r"[0-9a-f]{64}", value[field])
                                   for field in ("key_sha256", "request_sha256"))):
                    raise ValueError("planning binding or semantics")
                snapshot = value["environment_snapshot"]
                if type(snapshot) is not dict or set(snapshot) != {"configuration_revision", "configuration_sha256", "execution_ready", "reason"}:
                    raise ValueError("environment snapshot fields")
                if (type(snapshot["configuration_revision"]) is not int
                        or snapshot["configuration_revision"] != value["environment_revision"]
                        or snapshot["execution_ready"] is not False or snapshot["reason"] != "环境条件仍需执行前核对；本计划未启动项目。"):
                    raise ValueError("environment snapshot semantics")
                configuration = configurations.get(value["environment_revision"])
                expected = lp.digest(lp.encoded(configuration)) if configuration else None
                if snapshot["configuration_sha256"] != expected or bool(configuration) != (value["environment_revision"] > 0):
                    raise ValueError("environment snapshot reference")
                values.append(value)
                previous = lp.digest(lp.encoded(value))
        except (OSError, ValueError, KeyError, TypeError, AttributeError, StoreError):
            fail("PLANNING_RECORD_CHANGED", "画像或计划记录无法完整校验，请保留原件核查。", 409)
        return values

    # 只读回核可触发静态重算，但不会保存新版本或启动项目；历史版与当前绑定状态分开显示。
    def get(self, import_id, revision=None):
        with lp.LOCK:
            record, subject = self.environments._subject(import_id)
            analysis = analyze(self.root, record)
            values = self._records(import_id, record, analysis)
            environment = self.environments.get(import_id)
            if revision is not None and (type(revision) is not int or not 1 <= revision <= len(values)):
                fail("PLANNING_REVISION", "所选画像与计划版本不存在。", 404)
            selected = values[revision - 1] if revision else values[-1] if values else None
            return {"current_revision": len(values), "project_version": subject["row_version"],
                "source_sha256": record["source_sha256"], "environment_revision": environment["configuration_revision"],
                "selected_revision": selected["revision"] if selected else 0,
                "binding_current": bool(selected and selected["project_version"] == subject["row_version"]
                    and selected["environment_revision"] == environment["configuration_revision"]
                    and (environment["binding_current"] or not environment["config"])),
                "current": public(selected), "history": [{key: value[key] for key in ("revision", "created_at", "environment_revision")} for value in values],
                "execution_ready": False}

    # 源码／项目／计划／环境四项版本一起核，重放同幂等键返回原记录，不因网络重发重复加版本。
    def generate(self, import_id, payload, key):
        if type(payload) is not dict or set(payload) != FIELDS:
            fail("PLANNING_FIELDS", "请仅提交当前项目、源文件、环境和计划版本。")
        for field, minimum in (("expected_project_version", 1), ("expected_revision", 0), ("expected_environment_revision", 0)):
            if type(payload[field]) is not int or payload[field] < minimum:
                fail("PLANNING_VERSION", "项目、环境和计划版本须为有效整数。")
        if type(payload["expected_source_sha256"]) is not str or not re.fullmatch(r"[0-9a-f]{64}", payload["expected_source_sha256"]):
            fail("PLANNING_SOURCE", "请提供当前导入快照摘要。")
        key_sha, request_sha = self.environments._key(key, "planning:" + import_id, payload)
        with lp.LOCK:
            record, subject = self.environments._subject(import_id)
            analysis = analyze(self.root, record)
            values = self._records(import_id, record, analysis)
            replay = self.environments._replay(values, key_sha, request_sha)
            if replay:
                return public(replay)
            environment = self.environments.get(import_id)
            if (payload["expected_source_sha256"] != record["source_sha256"]
                    or payload["expected_project_version"] != subject["row_version"]
                    or payload["expected_revision"] != len(values)
                    or payload["expected_environment_revision"] != environment["configuration_revision"]):
                fail("PLANNING_VERSION_CONFLICT", "项目、环境或计划已变化，请刷新后重新形成计划。", 409)
            if len(values) >= LIMITS["revisions"]:
                fail("PLANNING_HISTORY_LIMIT", "画像与计划已达50版上界，请保留原件并安排维护。", 409)
            configs, _ = self.environments._records(import_id, record)
            value = {"schema": SCHEMA, "rule_version": RULE_VERSION, "rule_sha256": rule_sha(),
                "workspace": self.store.workspace, "import_id": import_id, "project_id": record["project_id"],
                "project_version": subject["row_version"], "source_sha256": record["source_sha256"],
                "environment_revision": environment["configuration_revision"],
                "environment_snapshot": {"configuration_revision": environment["configuration_revision"],
                    "configuration_sha256": lp.digest(lp.encoded(configs[-1])) if configs else None,
                    "execution_ready": False, "reason": "环境条件仍需执行前核对；本计划未启动项目。"},
                "revision": len(values) + 1, "created_at": lp.utc(), "analysis": analysis,
                "previous_sha256": lp.digest(lp.encoded(values[-1])) if values else None,
                "key_sha256": key_sha, "request_sha256": request_sha}
            save_record(self._folder(import_id) / f'revision-{value["revision"]:06d}.json', value)
            return public(value)


# GET只读可选历史修订；POST生成需幂等键并与停止准入锁协调，不接额外查询参数。
def project_planning_routes(handler, path, query):
    base = "/api/project-planning/"
    if not path.startswith(base):
        return False
    import_id = path.removeprefix(base)
    repository = PlanningRepository(handler.server.root, handler.server.store)
    if handler.command == "GET":
        if set(query) - {"revision"} or "revision" in query and (len(query["revision"]) != 1 or not query["revision"][0].isdigit()):
            fail("PLANNING_QUERY", "仅支持指定一个画像与计划版本。")
        revision = int(query["revision"][0]) if "revision" in query else None
        handler.send_json(200, repository.get(import_id, revision))
        return True
    if handler.command == "POST":
        if query:
            fail("PLANNING_QUERY", "保存计划不接受额外查询参数。")
        payload = handler.read_body(maximum=65536)
        with handler.server.execution_admission_lock:
            if handler.server.stopping:
                fail("STOPPING", "控制台正在停止，请稍后形成计划。", 503)
            value = repository.generate(import_id, payload, handler.headers.get("Idempotency-Key"))
        handler.send_json(200, value)
        return True
    fail("PLANNING_ROUTE", "画像与计划接口不存在。", 404)
