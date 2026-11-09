"""封闭的版本化规则配方目录；新增配方不修改旧分析器或接受任意Python插件。

旧配方身份严格沿用旧文件SHA。新配方分别绑定自己的算法、数据和实际共享
契约依赖，草稿/评价/运行按自身配方派发，不能借新默认覆盖旧历史。
"""
from copy import deepcopy
from pathlib import Path

from .. import contracts as c
from . import rule_engine as legacy

DEFAULT_ID = legacy.RECIPE_ID
DESERIALIZATION_ID = 'python-request-deserialization/0.1.0-rc1'
DESERIALIZATION_V2_ID = 'python-request-deserialization/0.2.0-rc1'
DESERIALIZATION_V3_ID = 'python-request-deserialization/0.3.0-rc1'
DESERIALIZATION_V4_ID = 'python-request-deserialization/0.4.0-rc1'
DESERIALIZATION_V5_ID = 'python-request-deserialization/0.5.0-rc1'
JS_FLOW_ID = 'javascript-request-flow/0.1.0-rc1'
JS_FLOW_V2_ID = 'javascript-request-flow/0.2.0-rc1'
JS_FLOW_V3_ID = 'javascript-request-flow/0.3.0-rc1'
JS_FLOW_V3_R2_ID = 'javascript-request-flow/0.3.0-rc2'
# 新旧JS配方同时登记；历史来源不会因选择新版而被改写成新版分析。
JS_FLOW_IDS = frozenset((JS_FLOW_ID, JS_FLOW_V2_ID, JS_FLOW_V3_ID, JS_FLOW_V3_R2_ID))
# V2/V3/rc2实际继承的数据逐件放行；rc2确实读取的rc1语料也单列，不开放旧包整树。
# 这些仍参与本版identity，不复用/硬编码旧implementation摘要来隐藏M接线变化。
JS_SHARED_DATA = frozenset({'rules/javascript-request-flow/0.1.0-rc1/function-models.json',
                            'rules/javascript-request-flow/0.1.0-rc1/recipe.json',
                            'rules/javascript-request-flow/0.2.0-rc1/function-models.json',
                            'rules/javascript-request-flow/0.2.0-rc1/recipe.json',
                            'rules/javascript-request-flow/0.3.0-rc1/function-models.json',
                            'rules/javascript-request-flow/0.3.0-rc1/recipe.json',
                            'rules/javascript-request-flow/0.3.0-rc1/corpus.json'})
ROOT = Path(__file__).resolve().parents[4]
PACKAGE = 'rules/python-request-deserialization/0.1.0-rc1'
IDS = (DEFAULT_ID, DESERIALIZATION_ID, DESERIALIZATION_V2_ID, DESERIALIZATION_V3_ID, DESERIALIZATION_V4_ID, DESERIALIZATION_V5_ID, JS_FLOW_ID, JS_FLOW_V2_ID, JS_FLOW_V3_ID, JS_FLOW_V3_R2_ID)


def is_js_flow(value):
    """只识别已登记的准确版本，不由language、前缀或可执行模块名称猜方法。"""
    return (value if type(value) is str else full_id(value)) in JS_FLOW_IDS


def experience_scope(row):
    """旧经验只授权旧配方；新机制必须在审核版显式登记，不能由语言或模型推断。"""
    if 'rule_recipe_ids' not in row:
        return [DEFAULT_ID]
    values = row['rule_recipe_ids']
    if (type(values) is not list or not values or len(values) > len(IDS) or
        any(type(value) is not str or value not in IDS for value in values) or len(set(values)) != len(values)):
        c.fail('RULE_RECIPE_SCOPE', '经验只允许非空、不重复的已登记准确规则配方范围。', 409)
    return list(values)


def full_id(value):
    """只从闭合对象的id/version取标识；类型错误不回落到默认方法。"""
    if type(value) is not dict or type(value.get('id')) is not str or type(value.get('version')) is not str:
        c.fail('RULE_RECIPE', '规则配方须包含准确id/version。', 409)
    return value['id'] + '/' + value['version']


def module(identity=None):
    """版本逐项封闭分派，不从请求拼接模块路径；缺新包不改用旧引擎。"""
    identity = DEFAULT_ID if identity is None else identity
    if type(identity) is not str or identity not in IDS:
        c.fail('RULE_RECIPE', '当前规则配方未登记，未切换为其他方法。', 409)
    if identity == DEFAULT_ID:
        return legacy
    try:
        if identity == JS_FLOW_V3_R2_ID:
            # 工厂调用点环境修订须准确选择rc2；rc1及旧结果继续只读，缺件不替代派发。
            from . import javascript_flow_engine_v3_r2
            return javascript_flow_engine_v3_r2
        if identity == JS_FLOW_V3_ID:
            # 数据子对象修订是准确新配方；缺件时不能暗中借旧0.2返回结果。
            from . import javascript_flow_engine_v3
            return javascript_flow_engine_v3
        if identity == JS_FLOW_V2_ID:
            from . import javascript_flow_engine_v2
            return javascript_flow_engine_v2
        if identity == JS_FLOW_ID:
            from . import javascript_flow_engine
            return javascript_flow_engine
        if identity == DESERIALIZATION_V5_ID:
            from . import deserialization_engine_v5
            return deserialization_engine_v5
        if identity == DESERIALIZATION_V4_ID:
            from . import deserialization_engine_v4
            return deserialization_engine_v4
        if identity == DESERIALIZATION_V3_ID:
            from . import deserialization_engine_v3
            return deserialization_engine_v3
        if identity == DESERIALIZATION_V2_ID:
            from . import deserialization_engine_v2
            return deserialization_engine_v2
        from . import deserialization_engine
    except ImportError:
        c.fail('RULE_METHOD_UNAVAILABLE', '所选版本化规则包尚不可用，未执行旧方法替代。', 503)
    return deserialization_engine


def recipe(identity=None):
    """返回算法自身提供的完整配方副本，不共享可变配置。"""
    return deepcopy(module(identity).recipe())


def validate(value):
    """由准确配方的分析器校验完整DSL，未知或跨包字段不得被忽略。"""
    return module(full_id(value)).validate_recipe(value)


def identity(value=None):
    """新身份绑定每项实际制品；旧identity保持D148前的原始计算约定。"""
    value = recipe() if value is None else validate(value)
    analyzer = module(full_id(value))
    if full_id(value) == DEFAULT_ID:
        return c.digest(Path(legacy.__file__).read_bytes())
    if is_js_flow(value):
        # JS身份只绑定自己的真实算法、模型/解析器及M接线；不借Python方法的历史成绩。
        names = {Path(analyzer.__file__).relative_to(ROOT).as_posix(),
            'src/product_console/security/contracts.py',
            'src/product_console/security/ai/recipe_registry.py',
            'src/product_console/security/ai/rule_lifecycle.py',
            'src/product_console/security/ai/packaged_analysis.py',
            'src/product_console/security/ai/static_feedback.py',
            'src/product_console/security/ai/js_evidence_projection.py'}
        for relative in analyzer.dependency_paths():
            c.relative_path(relative)
            if relative not in JS_SHARED_DATA and not relative.startswith(('src/security_engine/', 'src/engine_protocol/',
                    'src/product_console/security/ai/', 'tools/vendor/acorn-8.15.0/')):
                c.fail('RULE_JS_DEPENDENCY', 'JS依赖不在固定源码或解析器制品范围内。', 409)
            names.add(relative)
        names.update('rules/javascript-request-flow/' + value['version'] + '/' + name
                     for name in ('recipe.json', 'function-models.json', 'corpus.json'))
        members = []
        for name in sorted(names):
            raw = (ROOT / name).read_bytes()
            members.append({'path': name, 'bytes': len(raw), 'sha256': c.digest(raw)})
        return c.digest(c.encoded({'schema': 'experience-rule-implementation/2',
            'recipe_id': full_id(value), 'members': members}))
    paths = [Path(analyzer.__file__), ROOT / 'src/product_console/security/contracts.py']
    package = PACKAGE
    if full_id(value) in {DESERIALIZATION_V2_ID, DESERIALIZATION_V3_ID, DESERIALIZATION_V4_ID, DESERIALIZATION_V5_ID}:
        package = 'rules/python-request-deserialization/' + value['version']
        # 新版身份也绑定材料选择/评价接线；只增加此分支，旧版摘要算法不变。
        paths += [Path(__file__), Path(__file__).with_name('rule_lifecycle.py'),
                  Path(__file__).with_name('rule_datasets.py')]
    if full_id(value) in {DESERIALIZATION_V3_ID, DESERIALIZATION_V4_ID, DESERIALIZATION_V5_ID}:
        from . import e_summary_bridge
        if full_id(value) in {DESERIALIZATION_V4_ID, DESERIALIZATION_V5_ID}:
            # 新版继承冻结旧求值器；母版原字节也须入摘要，不以继承隐藏依赖变化。
            paths.append(Path(__file__).with_name('deserialization_engine_v3.py'))
            # 母类构造仍核0.3配方/模型；这两件也是实际依赖，不得只绑定继承文件。
            paths += [ROOT / 'rules/python-request-deserialization/0.3.0-rc1' / name
                      for name in ('recipe.json', 'function-models.json')]
        paths.append(Path(e_summary_bridge.__file__))
        paths += [Path(__file__).with_name('experience.py'), Path(__file__).with_name('routes.py')]
        # 摘要不是只挂E名称：实际绑定所有获准纯E依赖，不借原生旧成绩。
        for relative in e_summary_bridge.dependency_paths():
            c.relative_path(relative)
            if not relative.startswith(('src/security_engine/', 'src/engine_protocol/')):
                c.fail('RULE_E_DEPENDENCY', 'E摘要依赖不在固定工程模块范围内。', 409)
            paths.append(ROOT / relative)
    if full_id(value) == DESERIALIZATION_V5_ID:
        # 跨文件版实际继承V4并使用私有E组件；每个依赖原字节均参与新版身份。
        paths.append(Path(__file__).with_name('deserialization_engine_v4.py'))
        paths += [ROOT / 'rules/python-request-deserialization/0.4.0-rc1' / name
                  for name in ('recipe.json', 'function-models.json')]
        paths += [ROOT / relative for relative in analyzer.dependency_paths()]
        paths.append(Path(__file__).with_name('static_feedback.py'))
    paths += [ROOT / package / name for name in ('recipe.json', 'function-models.json', 'corpus.json')]
    members = []
    for path in paths:
        raw = path.read_bytes()
        members.append({'path': path.relative_to(ROOT).as_posix(), 'bytes': len(raw), 'sha256': c.digest(raw)})
    return c.digest(c.encoded({'schema': 'experience-rule-implementation/2',
        'recipe_id': full_id(value), 'members': sorted(members, key=lambda row: row['path'])}))


def internal_corpus(value):
    """只登记新包的版本化内部语料；旧语料/冻结摘要仍由旧生命周期常量维护。"""
    value = validate(value)
    if is_js_flow(value):
        relative = 'rules/javascript-request-flow/' + value['version'] + '/corpus.json'
        raw = (ROOT / relative).read_bytes()
        return {'path': relative, 'sha256': c.digest(raw), 'bytes': len(raw)}
    if full_id(value) not in {DESERIALIZATION_ID, DESERIALIZATION_V2_ID, DESERIALIZATION_V3_ID, DESERIALIZATION_V4_ID, DESERIALIZATION_V5_ID}:
        c.fail('RULE_CORPUS_METHOD', '此入口仅返回新反序列化包的内部语料。', 409)
    package = PACKAGE if full_id(value) == DESERIALIZATION_ID else 'rules/python-request-deserialization/' + value['version']
    relative = package + '/corpus.json'
    raw = (ROOT / relative).read_bytes()
    return {'path': relative, 'sha256': c.digest(raw), 'bytes': len(raw)}


def catalog():
    """目录读取不执行源码；缺新增包时旧默认仍可查看，并显式显示不可用。"""
    rows = []
    for name in IDS:
        try:
            value = recipe(name)
            availability = None
            if is_js_flow(name):
                # 配方可读不等于解析器就绪；缺制品时页面只读历史，不默认派发。
                availability = module(name).availability()
                if type(availability) is not dict or type(availability.get('ready')) is not bool:
                    c.fail('RULE_JS_AVAILABILITY', 'JS可用性回执缺失或类型不符。', 503)
            rows.append({'id': name, 'recipe': value, 'recipe_sha256': c.digest(c.encoded(value)),
                'ready': availability['ready'] if availability is not None else True,
                'language': value['language'],
                **({'availability': availability, 'reason': availability.get('reason')} if availability is not None else {})})
        except (ImportError, OSError, c.StoreError):
            if name == DEFAULT_ID:
                raise
            rows.append({'id': name, 'recipe': None, 'recipe_sha256': None, 'ready': False,
                'language': 'javascript' if is_js_flow(name) else 'python', 'reason': 'versioned_package_not_ready'})
    return rows


def analyze(source, path, value):
    """单文件分派只消费已批准字节；函数模型不是可执行回调。"""
    checked = validate(value)
    return module(full_id(checked)).analyze(source, path, checked)


def analyze_project(files, value):
    """项目分派保留每个方法自己的预算和unknown，不混合旧新候选。"""
    checked = validate(value)
    return module(full_id(checked)).analyze_project(files, checked)


def supports_dependency_materials(recipe_or_sha):
    """只让准确新版接依赖原件；旧资料摘要/未知摘要不能借可选字段扩范围。"""
    if type(recipe_or_sha) is dict:
        return full_id(validate(recipe_or_sha)) in {DESERIALIZATION_V2_ID, DESERIALIZATION_V3_ID, DESERIALIZATION_V4_ID, DESERIALIZATION_V5_ID}
    if type(recipe_or_sha) is not str:
        return False
    try:
        # 个别新包尚未就绪不能破坏旧资料原件的读取，也不能以旧摘要替代新摘要。
        for name in (DESERIALIZATION_V2_ID, DESERIALIZATION_V3_ID, DESERIALIZATION_V4_ID, DESERIALIZATION_V5_ID):
            try:
                if recipe_or_sha == c.digest(c.encoded(recipe(name))):
                    return True
            except (ImportError, OSError, c.StoreError):
                continue
        return False
    except (ImportError, OSError, c.StoreError):
        return False



def supports_runtime_materials(recipe_or_sha):
    """.python-version只向准确0.4/0.5开放；摘要不明或包缺失不回落为宽松接收。"""
    if type(recipe_or_sha) is dict:
        return full_id(validate(recipe_or_sha)) in {DESERIALIZATION_V4_ID, DESERIALIZATION_V5_ID}
    if type(recipe_or_sha) is not str:
        return False
    try:
        return any(recipe_or_sha == c.digest(c.encoded(recipe(name)))
                   for name in (DESERIALIZATION_V4_ID, DESERIALIZATION_V5_ID))
    except (ImportError, OSError, c.StoreError):
        return False


def supports_project_context(value):
    """项目多源能力与外部数据集材料权限分开，JS不能借此打开Python资料入口。"""
    return is_js_flow(value) or supports_dependency_materials(value)


def cross_file_method(value):
    """只有明确登记的两类方法能输出跨文件证据，不按标签或语言猜测。"""
    return full_id(value) == DESERIALIZATION_V5_ID or is_js_flow(value)


def intake_kind(path, value):
    """声明输入角色而非检测结论；requirements只提供版本声明，不算源码检测分母。"""
    c.relative_path(path)
    if is_js_flow(value):
        return 'source' if Path(path).suffix.lower() in {'.js', '.mjs', '.cjs'} else None
    if Path(path).suffix.lower() in {'.py', '.pyw'}:
        return 'source'
    if Path(path).name == '.python-version' and supports_runtime_materials(value):
        return 'dependency'
    if supports_dependency_materials(value) and Path(path).name == 'requirements.txt':
        return 'dependency'
    return None
