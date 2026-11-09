"""D157 rc2受限JS静态配方门面：只消费内存原字节，不加载目标模块或执行目标JS。

规则、模型和依赖可用性分开：recipe可读不代表Acorn已供应；availability仅读文件。
真正分析共享同一个5秒期限，解析失败/预算停止/清理未知不提交迟到候选。
"""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import time
import ctypes

from .. import contracts as c
from security_engine.semantics.limits import Budget, Bounds, BudgetStop
from security_engine.experience_js import parser


RECIPE_ID = 'javascript-request-flow/0.3.0-rc2'
ROOT = Path(__file__).resolve().parents[4]
PACKAGE = ROOT / 'rules/javascript-request-flow/0.3.0-rc2'
SUFFIXES = ('.js', '.mjs', '.cjs', '.jsx')
_PRIVATE = ('__init__.py', 'flow.py')
_LIMITS = {'file_bytes': 262144, 'project_bytes': 4194304, 'project_files': 128,
           'ast_nodes': 200000, 'expr_depth': 64, 'wall_milliseconds': 5000}


def _models(rule):
    """有限模型语义不变，仅新包版本/来源身份；不从任意路径加载或执行模型。"""
    raw = (PACKAGE / 'function-models.json').read_bytes()
    digest = sha256(raw).hexdigest()
    if rule.get('function_models_ref') != {'path':
            'rules/javascript-request-flow/0.3.0-rc2/function-models.json', 'sha256': digest}:
        c.fail('RULE_MODEL_CHANGED', 'rc2固定模型身份不符。', 409)
    value = json.loads(raw)
    old_raw = (ROOT / 'rules/javascript-request-flow/0.3.0-rc1/function-models.json').read_bytes()
    if sha256(old_raw).hexdigest() != '87febcbcd144e6e813df341c40b9df372026b409a0f9b52b1b95eb2f2fdff69d':
        c.fail('RULE_MODEL_CHANGED', '只读rc1函数模型发生变化。', 409)
    expected = json.loads(old_raw)
    expected.update(version='0.3.0-rc2',
        origin='E0026_D157_r2_same_finite_models_with_lexical_owner_fix_not_independent_evaluation')
    if type(value) is not dict or value != expected or set(value['sinks']) != set(rule['sink_models']):
        c.fail('RULE_MODEL_CHANGED', 'rc2只允许已绑定有限模型，不接受额外执行字段。', 409)
    return value, digest


def recipe():
    """环境缺件时仍可读配方；执行前提不得从metadata存在倒推。"""
    value = json.loads((PACKAGE / 'recipe.json').read_bytes())
    expected = {'schema', 'id', 'version', 'language', 'analyzer', 'limits', 'source_models',
                'sink_models', 'function_models_ref', 'semantics', 'source_execution', 'security_confirmation'}
    if (type(value) is not dict or set(value) != expected or value.get('id') != 'javascript-request-flow'
            or value.get('schema') != 'experience-rule-recipe/1'
            or value.get('version') != '0.3.0-rc2' or value.get('language') != 'javascript'
            or value.get('analyzer') != 'bounded-js-request-crossfile/3-r2' or value.get('limits') != _LIMITS
            or value.get('source_execution') is not False or value.get('security_confirmation') is not False
            or value.get('semantics') != 'conditional_candidate_only'):
        c.fail('RULE_RECIPE', '不是完整JS固定DSL。', 409)
    _models(value)
    return value


def validate_recipe(value):
    if type(value) is not dict or c.encoded(value) != c.encoded(recipe()):
        c.fail('RULE_RECIPE', 'JS配方字段/身份不符，不能附带执行指令。', 409)
    return deepcopy(value)


def dependency_paths():
    """准确声明新delta及旧算法实物；旧成绩不作为新能力验收。"""
    from .javascript_flow_engine_v3 import dependency_paths as previous_dependencies
    names = ['src/security_engine/experience_js_v3_r2/' + name for name in _PRIVATE]
    names += ['src/product_console/security/ai/javascript_flow_engine_v3.py',
        'rules/javascript-request-flow/0.3.0-rc1/recipe.json',
        'rules/javascript-request-flow/0.3.0-rc1/function-models.json',
        'rules/javascript-request-flow/0.3.0-rc1/corpus.json']
    return tuple(sorted(set(names + list(previous_dependencies()))))


def source_memory():
    """仅观察本机物理可用内存，不启停程序/服务；未知不能冒充满足4GiB。

    这是每次源码派parser前的资源门，不属于availability制品就绪语义。
    单元夹具可验证拒门，但不能以模拟高内存绕过真实源码派发限制。
    """
    minimum = 4 * 1024 ** 3
    result = {'minimum_bytes': minimum, 'available_bytes': None,
              'status': 'unknown', 'method': 'GlobalMemoryStatusEx'}
    try:
        class MemoryStatus(ctypes.Structure):
            _fields_ = [('length', ctypes.c_uint32), ('load', ctypes.c_uint32),
                ('total_phys', ctypes.c_uint64), ('avail_phys', ctypes.c_uint64),
                ('total_page', ctypes.c_uint64), ('avail_page', ctypes.c_uint64),
                ('total_virtual', ctypes.c_uint64), ('avail_virtual', ctypes.c_uint64),
                ('avail_extended', ctypes.c_uint64)]
        status = MemoryStatus()
        status.length = ctypes.sizeof(status)
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        query = kernel.GlobalMemoryStatusEx
        query.argtypes, query.restype = [ctypes.POINTER(MemoryStatus)], ctypes.c_int
        if query(ctypes.byref(status)):
            result['available_bytes'] = int(status.avail_phys)
            result['status'] = 'ready' if status.avail_phys >= minimum else 'below_minimum'
        else:
            result['error_code'] = ctypes.get_last_error()
    except (AttributeError, OSError, ValueError) as error:
        result['reason'] = type(error).__name__
    return result


def availability():
    """只读固定本地文件/manifest；绝不派发Node、网络、安装或运行自检。

    ready仅说明本机固定制品存在并核hash，不是源码能力/实际Node执行验收。
    dependency_refs仅列确实存在且读到字节的件；不存在者单列missing_paths。
    """
    refs, missing, read_error = [], [], None
    names = list(dependency_paths()) + [
        'rules/javascript-request-flow/0.3.0-rc2/' + name
        for name in ('recipe.json', 'function-models.json', 'corpus.json')]
    for name in sorted(set(names)):
        path = ROOT / name
        if not path.is_file() or path.is_symlink() or not path.resolve().is_relative_to(ROOT.resolve()):
            missing.append(name)
            continue
        try:
            if path.stat().st_size > 2 * 1024 * 1024:
                read_error = 'dependency_file_budget'
                missing.append(name)
                continue
            raw = path.read_bytes()
        except OSError:
            read_error = 'dependency_unreadable'
            missing.append(name)
            continue
        refs.append({'path': name, 'bytes': len(raw), 'sha256': sha256(raw).hexdigest()})
    result = {'schema': 'javascript-engine-availability/1', 'ready': False,
        'reason': None, 'dependency_refs': refs, 'missing_paths': missing,
        'readiness_scope': 'fixed_local_artifacts_integrity_not_analysis_acceptance',
        'runtime_execution_verified': False, 'source_execution': False,
        'node_path': parser.NODE_PATH, 'node_present': Path(parser.NODE_PATH).is_file()}
    if missing:
        result['reason'] = read_error or ('parser_dependency_missing' if any(name.startswith('tools/vendor/')
            for name in missing) else 'engine_dependency_missing')
        return result
    if not result['node_present']:
        result['reason'] = 'node_binary_missing'
        result['missing_paths'].append(parser.NODE_PATH)
        return result
    try:
        recipe()
        # 与真正派parser前使用同一完整制品门；metadata/tgz损坏不能只拦UI而仍能直接分析。
        failure = parser.artifact_failure()
        if failure is not None:
            result['reason'] = failure.reason
            return result
    except (KeyError, ValueError, OSError, TypeError, RecursionError, c.StoreError) as error:
        result['reason'] = str(error)[:200] or 'dependency_identity_unknown'
        return result
    result.update(ready=True, reason=None)
    return result


def _failure(path, raw, rule, reason, detail=''):
    # 没有AST不能编造失败表达式跨度；0字节file anchor明确不是表达式定位。
    point = {'path': path, 'source_sha256': sha256(raw).hexdigest(), 'start_byte': 0,
             'end_byte': 0, 'start_line': 1, 'end_line': 1, 'role': 'diagnostic_anchor'}
    gap = {**point, 'reason': reason, 'detail': detail[:8192], 'review_required': True,
           'location_precision': 'file_anchor_without_AST', 'source_execution': False,
           'security_confirmation': False}
    return {'schema': 'experience-source-review/1', 'recipe_id': RECIPE_ID,
        'recipe_sha256': c.digest(c.encoded(rule)), 'path': path, 'source_sha256': point['source_sha256'],
        'candidates': [], 'gaps': [gap], 'coverage_limitations': [], 'e_summary_evidence': [],
        'source_execution': False, 'security_confirmation': False}


def analyze_project(files, value):
    """只允许当前内存快照；解析/链接/E求值共用期限，不回磁盘补目标或包。"""
    started = time.monotonic()
    deadline = started + _LIMITS['wall_milliseconds'] / 1000
    rule = validate_recipe(value)
    if (type(files) is not dict or len(files) > _LIMITS['project_files']
            or any(type(path) is not str or type(raw) is not bytes for path, raw in files.items())
            or sum(map(len, files.values())) > _LIMITS['project_bytes']):
        c.fail('RULE_PROJECT_LIMIT', 'JS快照须为最多128文件/4MiB原字节map。', 409)
    files = dict(files)
    for path, raw in files.items():
        c.relative_path(path)
        # 非JS上下文也属于提交快照，不能绕过配方每文件256KiB上限。
        if len(raw) > _LIMITS['file_bytes']:
            c.fail('RULE_PROJECT_LIMIT', 'JS快照每文件须不超过256KiB（含只读上下文）。', 409)
    sources = {path: raw for path, raw in files.items() if path.lower().endswith(SUFFIXES)}
    contexts = [{'role': 'provided_context_not_executed', 'path': path, 'bytes': len(raw),
                 'source_sha256': sha256(raw).hexdigest()} for path, raw in sorted(files.items()) if path not in sources]
    result = {'schema': 'experience-project-review/1', 'recipe_id': RECIPE_ID,
        'recipe_sha256': c.digest(c.encoded(rule)), 'files': [], 'cross_file_evidence': [],
        'analysis_scope': {'submitted': False, 'project_wall_ms': 5000, 'native_acceptance': False,
            'source_count': len(sources), 'parser_dependency': 'acorn/8.15.0',
            'runtime_resolution': 'provided_static_root_not_Node_runtime_resolution'},
        'context_evidence': contexts, 'parser_receipts': [],
        'source_execution': False, 'security_confirmation': False}
    if not sources:
        result['analysis_scope']['reason'] = 'no_javascript_sources'
        return result
    memory = source_memory()
    if memory['status'] != 'ready':
        reason = 'host_memory_below_4gib' if memory['status'] == 'below_minimum' else 'host_memory_unknown'
        result['files'] = [_failure(path, raw, rule, reason, json.dumps(memory, ensure_ascii=False))
                           for path, raw in sorted(sources.items())]
        result['analysis_scope']['reason'] = reason
        return result
    batch = parser.parse_project(sources, deadline=deadline)
    result['parser_receipts'] = batch.receipts
    # 原字节回执可由M留存；这里只返回有限摘要，不把stdout AST/源全文放进报告。
    result['parser_output_refs'] = [{'stream': name, 'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}
        for name, raw in (('stdout', batch.stdout), ('stderr', batch.stderr))]
    failures = {path: _failure(path, sources[path], rule, error.reason, error.detail)
                for path, error in batch.errors.items() if path in sources}
    if not batch.trees:
        result['files'] = [failures.get(path) or _failure(path, raw, rule, 'parser_result_missing')
                           for path, raw in sorted(sources.items())]
        result['analysis_scope']['reason'] = 'parser_unavailable_or_failed'
        return result
    try:
        from security_engine.experience_js.origins import Origins
        from security_engine.experience_js.linker import Linker
        from security_engine.experience_js_v3_r2.flow import Project
        if time.monotonic() >= deadline:
            raise BudgetStop('job_deadline')
        models, model_sha = _models(rule)
        valid = {path: sources[path] for path in batch.trees}
        origins = Origins(valid)
        linker = Linker(files, batch.trees, deadline=deadline)
        remaining = max(1, min(5000, int((deadline - time.monotonic()) * 1000)))
        if time.monotonic() >= deadline:
            raise BudgetStop('job_deadline')
        budget = Budget(Bounds(wall_ms=remaining, files=128, file_bytes=262144,
            inventory_bytes=4194304, parse_work_bytes=4194304, nodes=200000),
            initial_inventory=tuple((path, sha256(raw).hexdigest(), len(raw)) for path, raw in sorted(valid.items())),
            initial_parse_bytes=sum(map(len, sources.values())))
        # 旧Project构造器封闭绑定rc1模型。明确用原模型完成原构造校验，再把
        # 本版已验证且语义相同的模型/摘要交给新实例；不改旧模块globals。
        old_model_raw = (ROOT / 'rules/javascript-request-flow/0.3.0-rc1/function-models.json').read_bytes()
        project = Project(valid, batch.trees, linker, origins, json.loads(old_model_raw),
                          budget=budget, model_sha=sha256(old_model_raw).hexdigest())
        project.models, project.model_sha = models, model_sha
        analyzed = project.run()
        # report身份属于实际新配方，继承核心不是把旧成绩挪给新版本。
        for row in analyzed['files']:
            row['recipe_id'] = RECIPE_ID
            for candidate in row['candidates']:
                candidate['recipe_id'] = RECIPE_ID
        if time.monotonic() >= deadline:
            raise BudgetStop('job_deadline')
        rows = {row['path']: row for row in analyzed['files']}
        rows.update(failures)
        for row in rows.values():
            row['recipe_sha256'] = result['recipe_sha256']
        result['files'] = [rows.get(path) or _failure(path, sources[path], rule, 'analysis_file_not_submitted')
                           for path in sorted(sources)]
        result['cross_file_evidence'] = analyzed['cross_file_evidence']
        result['analysis_scope'].update(analyzed['analysis_scope'])
        result['analysis_scope']['partial_parser_failures'] = len(failures)
        result['analysis_scope']['project_wall_ms'] = 5000
        result['analysis_scope']['parser_realized'] = 'fixed_acorn_not_regex_or_manual_AST'
    except (BudgetStop, ValueError, RecursionError) as error:
        reason = 'js_analysis_' + (error.reason if isinstance(error, BudgetStop) else str(error))
        result['files'] = [_failure(path, raw, rule, reason) for path, raw in sorted(sources.items())]
        result['cross_file_evidence'] = []
        result['analysis_scope'].update(submitted=False, reason=reason)
    return result


def analyze(raw, path, value):
    c.relative_path(path)
    if type(raw) is not bytes or not path.lower().endswith(SUFFIXES):
        c.fail('RULE_SOURCE', '单文件入口只接受JS原字节与已支持后缀。', 409)
    result = analyze_project({path: raw}, value)
    return result['files'][0]
