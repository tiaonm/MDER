"""D146集中修复的第二批输入：另绑E18，保留原材料及预算，不执行分析。"""
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import uuid


ROOT = Path(__file__).resolve().parents[4]
HOME = ROOT / 'runtime/d146/r2'
VERSION = '0.36.0rc3'
PARENT = ('tests/verification/d146/prepare.py',
          '7f74bd45a6ba9fde734716b47aca97b03de72c3509d1d08bb660052b498e5549')
ROLES = {'primary': ('e0018-i3', 'e-development-mechanisms/0.2.4-rc1'),
         **{'compat' + n: ('e0018-i3-compat' + n, 'e-development-mechanisms/' + p)
            for n, p in (('15', '0.2.3-rc1'), ('14', '0.2.2-rc1'), ('13', '0.2.1-rc1'))}}
PRIOR_BINDING = ('runtime/d146/actual-binding.json',
    'acde2811ec1b483fc54745a55e4c7d1d6873e281d64d3d06d2baa12f3f4c2e59')


def require(ok, code):
    if not ok:
        raise ValueError('D146_R2_PREPARE_' + code)


def load_base():
    """在独立模块实例复用已冻结生产者；只改实例配置，不改旧文件。"""
    path = ROOT / PARENT[0]
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == PARENT[1], 'PARENT_CHANGED')
    spec = importlib.util.spec_from_file_location('_d146_r2_prepare_' + uuid.uuid4().hex, path)
    producer = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), 'exec'), producer.__dict__)
    producer.ROOT, producer.HOME, producer.VERSION, producer.ROLES = ROOT, HOME, VERSION, dict(ROLES)
    base = producer.load_base()
    return producer, base


def rebind(base, path, methods, role='primary'):
    """新方法不能借旧成绩；源码、XML、分母、case及旧notes逐项原样保留。"""
    original = base.document(path)
    result = {**deepcopy(original), **base.scope_base(role, methods), 'original_scope_ref': base.ref(path)}
    require(result['projects'] == original['projects'], 'PROJECTS_CHANGED')
    require(result.get('expected_case_count') == original.get('expected_case_count'), 'DENOMINATOR_CHANGED')
    return result


def historical_runs(base):
    """只收原批真实顶层run；排除新r2和run-native执行目录，避免重复计量。"""
    result = []
    for name in ('d145', 'd146'):
        for directory in sorted((ROOT / 'runtime' / name).glob('run-*')):
            if re.fullmatch(r'run-\d{8}-\d{6}-[0-9a-f]{6}', directory.name):
                result.append((directory, base.document(directory / 'result.json')))
    require(len(result) == 3, 'PRIOR_RUN_SET_CHANGED')
    return result


def carry(base):
    """从先行意图及实际wall原件生产连续账，不能手写新起始数字抹掉失败成本。"""
    roots = [ROOT / 'runtime/d145', ROOT / 'runtime/d146']
    paths = {path for root in roots for path in root.rglob('*.intent.json')
             if path.parent.name == 'management' and not path.is_relative_to(HOME)}
    runs = historical_runs(base)
    walls = [directory / 'wall-accounting.json' for directory, _ in runs]
    seconds = sum(base.document(path)['seconds'] for path in walls)
    require(len(paths) == 31 and seconds == 72.35899999993853, 'PRIOR_SPENT_CHANGED')
    for _directory, result in runs:
        require(result.get('resources_released') is True and result.get('evidence_saved') is True,
                'PRIOR_RESOURCES_NOT_CLOSED')
        require(not any(p.get('id') == 'independent' for p in result.get('phases', [])),
                'HOLDOUT_ALREADY_ATTEMPTED')
    return {'schema': 'd146-r2-carry-budget/1', 'source_homes': ['runtime/d145', 'runtime/d146'],
        'excluded_homes': ['runtime/d146/r2'], 'frozen_Docker_commands': len(paths),
        'frozen_wall_seconds': seconds, 'intent_refs': [base.ref(p) for p in sorted(paths)],
        'wall_refs': [base.ref(p) for p in walls],
        'closed_result_refs': [base.ref(p / 'result.json') for p, _ in runs],
        'maximum_Docker_cumulative': 1600, 'cleanup_reserve': 120,
        'maximum_wall_cumulative_seconds': 14400, 'reset_allowed': False}


def independent(base, methods, engine_ref, runs):
    """旧保留集从未执行；新方法必须在首次输出之前再封存身份，不向E泄露标签。"""
    material_path = ROOT / 'runtime/d145/independent-materials.json'
    material = base.document(material_path)
    require(material.get('engine_executions') == 0
            and material.get('materials_or_labels_sent_to_E') is False, 'HOLDOUT_EXPOSED')
    for name in ('d145', 'd146'):
        require(not list((ROOT / 'runtime' / name).glob('run-native-independent-*')),
                'HOLDOUT_NATIVE_DIRECTORY_EXISTS')
    scope = rebind(base, ROOT / 'runtime/d146/independent/evaluation-scope.json', methods)
    seal = {'schema': 'd146-r2-unused-holdout-final-seal/1',
        'frozen_at': datetime.now(timezone.utc).isoformat(), 'engine_manifest_ref': engine_ref,
        'method_ref': methods['primary'], 'materials_ref': base.ref(material_path),
        'oracle_proposal_ref': material['oracle_proposal_ref'],
        'prior_unused_seal_ref': base.ref(ROOT / 'runtime/d146/independent-seal.json'),
        'prior_result_refs': [base.ref(p / 'result.json') for p, _ in runs],
        'new_engine_outputs_read': False, 'materials_sent_to_E': False,
        'independent_accuracy_accepted': False}
    path = HOME / 'independent-seal.json'
    # 日期不是允许覆盖的理由；已有封存必须精确复用第一次时间及其他字节。
    if path.exists():
        before = base.document(path)
        seal['frozen_at'] = before.get('frozen_at')
    base.put(path, seal)
    scope['final_seal_ref'] = base.ref(path)
    return scope


def main(engine_manifest_path):
    producer, base = load_base()
    require(base.ref(ROOT / PRIOR_BINDING[0])['sha256'] == PRIOR_BINDING[1], 'PRIOR_BINDING_CHANGED')
    require(not (HOME / 'actual-binding.json').exists() and not list(HOME.glob('run-*')),
            'FROZEN_OR_EXECUTED')
    methods = base.method_refs()
    manifest_path = Path(engine_manifest_path).resolve()
    require(manifest_path.is_relative_to(ROOT.resolve()), 'ENGINE_MANIFEST_OUTSIDE_ROOT')
    manifest, engine_ref = base.document(manifest_path), base.ref(manifest_path)
    pack = manifest.get('explicit_pack', {})
    require((pack.get('identity'), pack.get('rule_canonical_sha256'), pack.get('model_canonical_sha256')) ==
        (ROLES['primary'][1], 'ddf0cc68c96ff58c8359d4399a7644cac76882508b2cf8bfd31ff9a8bbd0a1ec',
         '939ac3361ea43d1ca1aff37f99c0ea1532d7ccc89135734e90354c341ef94190'), 'PACK_CHANGED')
    base.put(HOME / 'carry-budget.json', carry(base))
    scopes = {name: rebind(base, ROOT / old, methods, role) for name, old, role in (
        ('targeted', 'runtime/d146/targeted/evaluation-scope.json', 'primary'),
        ('e0017-models', 'runtime/d146/new-models/evaluation-scope.json', 'primary'),
        ('e0016-models', 'runtime/d146/e0016-models/evaluation-scope.json', 'primary'),
        *((n, 'runtime/d146/' + n + '/evaluation-scope.json', n)
          for n in ('compat15', 'compat14', 'compat13')))}
    if manifest.get('native_materials') is not None:
        scopes['new-models'] = producer.new_author_scope(base, manifest['native_materials'], methods)
        if manifest.get('native_expectation_notes') is not None:
            scopes['new-models']['notes_ref'] = manifest['native_expectation_notes']
    scopes['independent'] = independent(base, methods, engine_ref, historical_runs(base))
    refs = {}
    for name, scope in scopes.items():
        path = HOME / name / 'evaluation-scope.json'
        base.put(path, scope)
        refs[name] = base.ref(path)
    order = ['targeted'] + (['new-models'] if 'new-models' in scopes else []) + [
        'e0017-models', 'e0016-models', 'compat15', 'compat14', 'compat13', 'full-effect', 'independent']
    phases = []
    for name in order:
        key = 'targeted' if name == 'full-effect' else name
        scope = scopes[key]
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
    plan = {'schema': 'd146-r2-phase-plan/1', 'version': VERSION, 'budget': dict(base.BUDGET),
        'phases': phases, 'engine_manifest_ref': engine_ref, 'method_refs': methods,
        'carry_budget_ref': base.ref(HOME / 'carry-budget.json'),
        'prior_D146_result_ref': base.ref(ROOT / 'runtime/d146/run-20261107-201917-843c3b/result.json'),
        'target_requirements_ref': base.ref(ROOT / 'runtime/d145/target-requirements.json'),
        'python_before_other_targets': True, 'old_results_preserved': True}
    base.put(HOME / 'phase-plan.json', plan)
    return plan


if __name__ == '__main__':
    sys.path[:0] = [str(ROOT / 'src'), str(ROOT / 'tests'), str(ROOT)]
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('--engine-manifest', required=True)
    print(json.dumps(main(parser.parse_args().engine_manifest), ensure_ascii=False))
