"""D146接续生产者：只重绑实际方法，不修改旧源码、标签或未执行保留集。"""
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
HOME = ROOT / 'runtime/d146'
OLD_BINDING_SHA = 'e2825821093776a6ffcea7fb2cdd6e70075919337c3f7f4f85f53e3f9761511c'
VERSION = '0.36.0rc2'
ROLES = {'primary': ('e0017-i3', 'e-development-mechanisms/0.2.4-rc1'),
         'compat15': ('e0017-i3-compat15', 'e-development-mechanisms/0.2.3-rc1'),
         'compat14': ('e0017-i3-compat14', 'e-development-mechanisms/0.2.2-rc1'),
         'compat13': ('e0017-i3-compat13', 'e-development-mechanisms/0.2.1-rc1')}


def load_base():
    """从已验绑定取准确旧生产者，不搜索其他副本或复制一套材料逻辑。"""
    path = ROOT / 'runtime/d145/actual-binding.json'; raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != OLD_BINDING_SHA:
        raise ValueError('D146_OLD_BINDING_CHANGED')
    relative = 'tests/verification/d145/prepare.py'
    row, = [r for r in json.loads(raw)['files'] if r['path'] == relative]
    body = (ROOT / relative).read_bytes()
    if len(body) != row['bytes'] or hashlib.sha256(body).hexdigest() != row['sha256']:
        raise ValueError('D146_OLD_PREPARE_CHANGED')
    spec = importlib.util.spec_from_file_location('_d146_prepare_base', ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    exec(compile(body, str(ROOT / relative), 'exec'), module.__dict__)
    module.HOME, module.VERSION, module.ROLES = HOME, VERSION, dict(ROLES)
    return module


def rebind_scope(base, path, role, methods):
    original = base.document(path)
    result = {**deepcopy(original), **base.scope_base(role, methods),
              'original_scope_ref': base.ref(path)}
    # 新组成不能借旧方法成绩；项目输入、case和XML的实际字节完全沿旧材料。
    if result['projects'] != original['projects']:
        raise ValueError('D146_OLD_CASES_CHANGED')
    return result


def map_explicit_group_language(material):
    """CR-E0017-02：仅补显式组语言，文件与case的Job逻辑路径绝不加前缀。"""
    value = deepcopy(material)
    if value.get('schema') != 'e0016-native-materials/1' or type(value.get('groups')) is not list:
        raise ValueError('D146_AUTHOR_MATERIAL_SCHEMA')
    for group in value['groups']:
        if group.get('language') != 'python' or type(group.get('files')) is not list:
            raise ValueError('D146_EXPLICIT_GROUP_LANGUAGE_REQUIRED')
        for row in group['files']:
            if 'language' in row and row['language'] != group['language']:
                raise ValueError('D146_GROUP_FILE_LANGUAGE_CONFLICT')
            row['language'] = group['language']
    return value


def new_author_scope(base, native_ref, methods):
    original = base.document(base.checked(native_ref))
    mapped = map_explicit_group_language(original)
    # 先沿原严格门验证全部资料，再写派生输入；不自动修标签、范围或源码内容。
    from verification.d145.model_schema import validate_material
    validate_material(mapped)
    path = HOME / 'new-models/explicit-language-material.json'; base.put(path, mapped)
    result = base.new_model_scope(path, methods)
    result['model_author_material_ref'] = native_ref
    result['material_mapping'] = {'method': 'explicit-group-language/1',
        'source_bytes_changed': False, 'case_expectations_changed': False,
        'job_path_prefix_added': False, 'groups_merged': False}
    return result


def independent_scope(base, methods, engine_manifest_ref):
    """D145未执行的保留集仍可首评，须在任何新输出前绑定本次准确算法。"""
    old_run_path = ROOT / 'runtime/d145/run-20261107-192613-615005/result.json'
    old_run = base.document(old_run_path)
    if any(p['id'] == 'independent' for p in old_run['phases']):
        raise ValueError('D146_HOLDOUT_ALREADY_EXECUTED')
    material_path = ROOT / 'runtime/d145/independent-materials.json'
    material = base.document(material_path)
    if material['engine_executions'] != 0 or material['materials_or_labels_sent_to_E'] is not False:
        raise ValueError('D146_HOLDOUT_EXPOSED')
    result = rebind_scope(base, ROOT / 'runtime/d145/independent/evaluation-scope.json', 'primary', methods)
    result['prior_unused_seal_ref'] = base.ref(ROOT / 'runtime/d145/independent-seal.json')
    seal = {'schema': 'd146-unused-holdout-final-seal/1',
        'frozen_at': datetime.now(timezone.utc).isoformat(),
        'engine_manifest_ref': engine_manifest_ref, 'method_ref': methods['primary'],
        'materials_ref': base.ref(material_path), 'oracle_proposal_ref': material['oracle_proposal_ref'],
        'prior_execution_exclusion_ref': base.ref(old_run_path),
        'new_engine_outputs_read': False, 'materials_sent_to_E': False,
        'independent_accuracy_accepted': False}
    path = HOME / 'independent-seal.json'
    if path.exists():
        before = base.document(path)
        if {k: v for k, v in before.items() if k != 'frozen_at'} != {k: v for k, v in seal.items() if k != 'frozen_at'}:
            raise ValueError('D146_EXISTING_SEAL_CHANGED')
    else:
        base.put(path, seal)
    result['final_seal_ref'] = base.ref(path)
    return result


def main(engine_manifest_path):
    base = load_base(); methods = base.method_refs()
    manifest_path = Path(engine_manifest_path); manifest_ref = base.ref(manifest_path)
    manifest = base.document(manifest_path)
    # 本轮只批准语义算法另版，规则/模型精确字节不迁移或重写。
    pack = manifest.get('explicit_pack', {})
    if (pack.get('identity') != ROLES['primary'][1]
            or pack.get('rule_canonical_sha256') != 'ddf0cc68c96ff58c8359d4399a7644cac76882508b2cf8bfd31ff9a8bbd0a1ec'
            or pack.get('model_canonical_sha256') != '939ac3361ea43d1ca1aff37f99c0ea1532d7ccc89135734e90354c341ef94190'):
        raise ValueError('D146_CATALOGUE_CHANGED_REQUIRES_EXPLICIT_REVISION')
    scopes = {'targeted': rebind_scope(base, ROOT / 'runtime/d145/targeted/evaluation-scope.json', 'primary', methods),
              'e0016-models': rebind_scope(base, ROOT / 'runtime/d145/new-models/evaluation-scope.json', 'primary', methods)}
    for role in ('compat15', 'compat14', 'compat13'):
        # 保留原D142用例来源及typed谓词语义，不把D145“未执行”替换成已通过。
        scopes[role] = base.old_model_scope(role, methods)
    native = manifest.get('native_materials')
    if native is not None:
        scopes['new-models'] = new_author_scope(base, native, methods)
        # 发出时的协调请求是历史事实；保留原notes，不把它当作运行或准入通过。
        if manifest.get('native_expectation_notes') is not None:
            scopes['new-models']['notes_ref'] = manifest['native_expectation_notes']
    scopes['independent'] = independent_scope(base, methods, manifest_ref)
    order = ['targeted'] + (['new-models'] if 'new-models' in scopes else []) + [
        'e0016-models', 'compat15', 'compat14', 'compat13', 'full-effect', 'independent']
    refs = {}
    for name, scope in scopes.items():
        path = HOME / name / 'evaluation-scope.json'; base.put(path, scope); refs[name] = base.ref(path)
    phases = []
    for name in order:
        key = 'targeted' if name == 'full-effect' else name; scope = scopes[key]
        row = {'id': name, 'kind': 'reference_reuse' if name == 'full-effect' else 'reference'
               if name in ('targeted', 'independent') else 'model',
               'scope_ref': refs[key], 'revision': scope['primary_revision'],
               'rule_pack': base.document(base.checked(scope['method_ref']))['rule_pack']}
        for field in ('original_scope_ref', 'notes_ref'):
            if field in scope:
                row[field] = scope[field]
        if name == 'targeted':
            row['target_requirements_ref'] = base.ref(ROOT / 'runtime/d145/target-requirements.json')
        if name == 'full-effect':
            row['reuse_phase'] = 'targeted'
        phases.append(row)
    plan = {'schema': 'd146-phase-plan/1', 'version': VERSION, 'budget': dict(base.BUDGET),
        'phases': phases, 'engine_manifest_ref': manifest_ref, 'method_refs': methods,
        'carry_budget_ref': base.ref(HOME / 'carry-budget.json'),
        'old_D145_result_ref': base.ref(ROOT / 'runtime/d145/run-20261107-192613-615005/result.json'),
        'target_requirements_ref': base.ref(ROOT / 'runtime/d145/target-requirements.json'),
        'python_before_other_targets': True, 'old_results_preserved': True}
    base.put(HOME / 'phase-plan.json', plan)
    return plan


if __name__ == '__main__':
    sys.path[:0] = [str(ROOT / 'src'), str(ROOT / 'tests'), str(ROOT)]
    import argparse
    parser = argparse.ArgumentParser(); parser.add_argument('--engine-manifest', required=True)
    args = parser.parse_args(); print(json.dumps(main(args.engine_manifest), ensure_ascii=False))
