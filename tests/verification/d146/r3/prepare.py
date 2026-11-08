"""第三批集中修复输入：另绑E19与精确API映射，原资料、判据及历史均不回写。"""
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
HOME = ROOT / 'runtime/d146/r3'
VERSION = '0.36.0rc4'
PARENT = ('tests/verification/d146/r2/prepare.py',
          '1f5da71bbc70ed33e585201a63c98e5324e00aeef0a6d9f30380c85d2a00a81d')
PRIOR_BINDING_SHA = '19a95030a3190cc479cd2188c8d26d43e40caca958c984bf81dc6a01cd217ffc'
ROLES = {'primary': ('e0019-i3', 'e-development-mechanisms/0.2.4-rc1'),
    **{'compat' + n: ('e0019-i3-compat' + n, 'e-development-mechanisms/' + pack)
       for n, pack in (('15', '0.2.3-rc1'), ('14', '0.2.2-rc1'), ('13', '0.2.1-rc1'))}}
RUN = re.compile(r'run-\d{8}-\d{6}-[0-9a-f]{6}')


def require(ok, code):
    if not ok:
        raise ValueError('D146_R3_PREPARE_' + code)


def load_base():
    """只在私有模块实例改配置；保留旧生产逻辑和准确文件摘要，不改父文件。"""
    path = ROOT / PARENT[0]
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == PARENT[1], 'PARENT_CHANGED')
    spec = importlib.util.spec_from_file_location('_d146_r3_prepare_' + uuid.uuid4().hex, path)
    previous = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), 'exec'), previous.__dict__)
    previous.ROOT, previous.HOME, previous.VERSION, previous.ROLES = ROOT, HOME, VERSION, dict(ROLES)
    producer, base = previous.load_base()
    return previous, producer, base


def historical_runs(base):
    """按目录身份去重纳入R2历史；新R3运行绝不能再次进固定carry。"""
    directories = {p for name in ('d145', 'd146') for p in (ROOT / 'runtime' / name).rglob('run-*')
        if p.is_dir() and RUN.fullmatch(p.name) and not p.is_relative_to(HOME)}
    require(len(directories) == 4, 'PRIOR_RUN_SET_CHANGED')
    return [(p, base.document(p / 'result.json')) for p in sorted(directories)]


def carry(base):
    """把失败与资源阻断的实际先行意图、墙钟、清理回执全部纳入连续账。"""
    intents = {p for name in ('d145', 'd146') for p in (ROOT / 'runtime' / name).rglob('*.intent.json')
        if p.parent.name == 'management' and not p.is_relative_to(HOME)}
    runs = historical_runs(base)
    walls = [p / 'wall-accounting.json' for p, _ in runs]
    seconds = sum(base.document(p)['seconds'] for p in walls)
    require(len(intents) == 42 and seconds == 100.70200000004843, 'PRIOR_SPENT_CHANGED')
    for _p, value in runs:
        require(value.get('resources_released') is True and value.get('evidence_saved') is True,
                'PRIOR_RESOURCES_NOT_CLOSED')
        require(not any(phase.get('id') == 'independent' for phase in value.get('phases', [])),
                'HOLDOUT_ALREADY_ATTEMPTED')
    return {'schema': 'd146-r3-carry-budget/1', 'source_homes': ['runtime/d145', 'runtime/d146'],
        'excluded_homes': ['runtime/d146/r3'], 'frozen_Docker_commands': len(intents),
        'frozen_wall_seconds': seconds, 'intent_refs': [base.ref(p) for p in sorted(intents)],
        'wall_refs': [base.ref(p) for p in walls],
        'closed_result_refs': [base.ref(p / 'result.json') for p, _ in runs],
        'maximum_Docker_cumulative': 1600, 'cleanup_reserve': 120,
        'maximum_wall_cumulative_seconds': 14400, 'reset_allowed': False}


def independent(previous, base, methods, engine_ref, runs):
    """未使用保留集另封新方法，旧封存只作来源；不沿用任何旧效果成绩。"""
    material_path = ROOT / 'runtime/d145/independent-materials.json'
    material = base.document(material_path)
    require(material.get('engine_executions') == 0
        and material.get('materials_or_labels_sent_to_E') is False, 'HOLDOUT_EXPOSED')
    require(not any(p for name in ('d145', 'd146') for p in (ROOT / 'runtime' / name).rglob('run-native-independent-*')
                    if not p.is_relative_to(HOME)), 'HOLDOUT_NATIVE_DIRECTORY_EXISTS')
    scope = previous.rebind(base, ROOT / 'runtime/d146/r2/independent/evaluation-scope.json', methods)
    seal_path = HOME / 'independent-seal.json'
    seal = {'schema': 'd146-r3-unused-holdout-final-seal/1',
        'frozen_at': datetime.now(timezone.utc).isoformat(), 'engine_manifest_ref': engine_ref,
        'method_ref': methods['primary'], 'materials_ref': base.ref(material_path),
        'oracle_proposal_ref': material['oracle_proposal_ref'],
        'prior_unused_seal_ref': base.ref(ROOT / 'runtime/d146/r2/independent-seal.json'),
        'prior_result_refs': [base.ref(p / 'result.json') for p, _ in runs],
        'new_engine_outputs_read': False, 'materials_sent_to_E': False,
        'independent_accuracy_accepted': False}
    if seal_path.exists():
        seal['frozen_at'] = base.document(seal_path).get('frozen_at')
    base.put(seal_path, seal)
    scope['final_seal_ref'] = base.ref(seal_path)
    # 新API映射只用于原开发两项目，不渗入独立评价的预期与分母。
    require('api_mapping_contract_ref' not in scope, 'HOLDOUT_MAPPING_LEAK')
    return scope


def main(engine_manifest_path):
    previous, producer, base = load_base()
    require(base.ref(ROOT / 'runtime/d146/r2/actual-binding.json')['sha256'] == PRIOR_BINDING_SHA,
            'PRIOR_BINDING_CHANGED')
    require(not (HOME / 'actual-binding.json').exists() and not list(HOME.glob('run-*')),
            'FROZEN_OR_EXECUTED')
    methods = base.method_refs()
    path = Path(engine_manifest_path).resolve()
    require(path.is_relative_to(ROOT.resolve()), 'ENGINE_MANIFEST_OUTSIDE_ROOT')
    manifest, engine_ref = base.document(path), base.ref(path)
    pack = manifest.get('explicit_pack', {})
    require((pack.get('identity'), pack.get('rule_canonical_sha256'), pack.get('model_canonical_sha256')) ==
        (ROLES['primary'][1], 'ddf0cc68c96ff58c8359d4399a7644cac76882508b2cf8bfd31ff9a8bbd0a1ec',
         '939ac3361ea43d1ca1aff37f99c0ea1532d7ccc89135734e90354c341ef94190'), 'PACK_CHANGED')
    base.put(HOME / 'carry-budget.json', carry(base))
    scopes = {name: previous.rebind(base, ROOT / old, methods, role) for name, old, role in (
        ('targeted', 'runtime/d146/r2/targeted/evaluation-scope.json', 'primary'),
        ('e0018-models', 'runtime/d146/r2/new-models/evaluation-scope.json', 'primary'),
        ('e0017-models', 'runtime/d146/r2/e0017-models/evaluation-scope.json', 'primary'),
        ('e0016-models', 'runtime/d146/r2/e0016-models/evaluation-scope.json', 'primary'),
        *((n, 'runtime/d146/r2/' + n + '/evaluation-scope.json', n)
          for n in ('compat15', 'compat14', 'compat13')))}
    from verification.d146.r3.api_mapping import contract_reference
    api_ref = contract_reference(ROOT)
    scopes['targeted']['api_mapping_contract_ref'] = api_ref
    if manifest.get('native_materials') is not None:
        scopes['new-models'] = producer.new_author_scope(base, manifest['native_materials'], methods)
        if manifest.get('native_expectation_notes') is not None:
            scopes['new-models']['notes_ref'] = manifest['native_expectation_notes']
    scopes['independent'] = independent(previous, base, methods, engine_ref, historical_runs(base))
    refs = {}
    for name, scope in scopes.items():
        path = HOME / name / 'evaluation-scope.json'
        base.put(path, scope)
        refs[name] = base.ref(path)
    order = ['targeted'] + (['new-models'] if 'new-models' in scopes else []) + [
        'e0018-models', 'e0017-models', 'e0016-models', 'compat15', 'compat14', 'compat13', 'full-effect', 'independent']
    phases = []
    for name in order:
        key = 'targeted' if name == 'full-effect' else name
        scope = scopes[key]
        row = {'id': name, 'kind': 'reference_reuse' if name == 'full-effect' else 'reference'
            if name in ('targeted', 'independent') else 'model', 'scope_ref': refs[key],
            'revision': scope['primary_revision'],
            'rule_pack': base.document(base.checked(scope['method_ref']))['rule_pack']}
        for field in ('original_scope_ref', 'notes_ref'):
            if field in scope:
                row[field] = scope[field]
        if name == 'targeted':
            row['target_requirements_ref'] = base.ref(ROOT / 'runtime/d145/target-requirements.json')
        if name == 'full-effect':
            row['reuse_phase'] = 'targeted'
        phases.append(row)
    plan = {'schema': 'd146-r3-phase-plan/1', 'version': VERSION, 'budget': dict(base.BUDGET),
        'phases': phases, 'engine_manifest_ref': engine_ref, 'method_refs': methods,
        'carry_budget_ref': base.ref(HOME / 'carry-budget.json'), 'api_mapping_contract_ref': api_ref,
        'prior_D146_result_ref': base.ref(ROOT / 'runtime/d146/r2/run-20261107-210647-e3353e/result.json'),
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
