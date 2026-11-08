"""E20材料生产：原项目和分母另绑新方法，不复制引擎、不读取独立正文生成预期。"""
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[4]
sys.path[:0] = [str(ROOT), str(ROOT / 'src'), str(ROOT / 'tests')]
from verification.d146.engine_continuation_v1 import runner

SOURCE = ('tests/verification/d146/r3/prepare.py', 'd142989bcb940f2e06fa91aaed602a380cb4a8c1d16cede201f092e9329b4cd8')
RULE_SHA = 'ddf0cc68c96ff58c8359d4399a7644cac76882508b2cf8bfd31ff9a8bbd0a1ec'
MODEL_SHA = '939ac3361ea43d1ca1aff37f99c0ea1532d7ccc89135734e90354c341ef94190'
OLD_GROUPS = {'targeted': 'targeted', 'e0019-models': 'new-models', 'e0018-models': 'e0018-models',
    'e0017-models': 'e0017-models', 'e0016-models': 'e0016-models',
    'compat15': 'compat15', 'compat14': 'compat14', 'compat13': 'compat13', 'independent': 'independent'}


def load_base(root=ROOT):
    """材料HOME只在私有生产链修改；执行HOME仍R3，由协调器而非本生产器持有。"""
    root = Path(root).resolve(); resource = runner.resource_module(root)
    current = resource.private_module(root, *SOURCE)
    current.ROOT, current.HOME, current.VERSION, current.ROLES = root, root / runner.STORE_REL, runner.VERSION, dict(runner.ROLES)
    previous, producer, base = current.load_base()
    for module in (previous, producer, base):
        module.ROOT, module.HOME, module.VERSION, module.ROLES = root, current.HOME, runner.VERSION, dict(runner.ROLES)
    return resource, previous, producer, base


def method_inputs(root, methods, resource):
    runner.require(type(methods) is dict and set(methods) == set(runner.ROLES), 'METHOD_ROLES')
    for role, row in methods.items():
        value = json.loads(resource.checked_ref(root, row).read_bytes())
        runner.require((value.get('revision'), value.get('rule_pack')) == runner.ROLES[role], 'METHOD_IDENTITY')
    return deepcopy(methods)


def put(base, path, value):
    base.put(path, value)
    return base.ref(path)


def independent_seal(root, base, scope, methods, engine_ref):
    """只核未执行标记及另封方法身份；已有oracle/source引用保持，正文不打开。"""
    home = Path(root) / runner.HOME_REL
    results = []
    for directory in home.glob('run-*'):
        if not directory.is_dir() or not re.fullmatch(r'run-\d{8}-\d{6}-[0-9a-f]{6}', directory.name):
            continue
        path = directory / 'result.json'
        runner.require(path.is_file(), 'PRIOR_RESULT_MISSING')
        value = base.document(path)
        runner.require(not any(row.get('id') == 'independent' for row in value.get('phases', [])), 'HOLDOUT_ALREADY_EXECUTED')
        results.append(base.ref(path))
    runner.require(not list(home.glob('run-native-independent-*')), 'HOLDOUT_NATIVE_EXISTS')
    prior_seal = base.document(base.checked(scope['final_seal_ref']))
    seal = {'schema': 'd146-e20-unused-holdout-seal/1', 'frozen_at': datetime.now(timezone.utc).isoformat(),
        'engine_manifest_ref': engine_ref, 'method_ref': methods['primary'], 'prior_unused_seal_ref': scope['final_seal_ref'],
        'materials_ref': scope['materials_ref'], 'oracle_proposal_ref': prior_seal['oracle_proposal_ref'],
        'prior_R3_result_refs': sorted(results, key=lambda row: row['path']),
        'new_engine_outputs_read': False, 'materials_sent_to_E': False,
        'independent_accuracy_accepted': False}
    path = Path(root) / runner.STORE_REL / 'independent-seal.json'
    if path.exists():
        seal['frozen_at'] = base.document(path)['frozen_at']
    scope['final_seal_ref'] = put(base, path, seal)
    return scope


def main(engine_manifest_ref, method_refs, *, root=ROOT):
    """没有实际manifest与四角色ref就拒绝；不得按未来版本拼装虚假摘要或空模型组。"""
    root = Path(root).resolve(); resource, previous, producer, base = load_base(root)
    runner.require(not (root / runner.BINDING_REL).exists(), 'ALREADY_FROZEN')
    methods = method_inputs(root, method_refs, resource)
    manifest = json.loads(resource.checked_ref(root, engine_manifest_ref).read_bytes())
    approval_ref = resource.reference(root, root / runner.STORE_REL / 'approved-increment.json')
    approval = json.loads(resource.checked_ref(root, approval_ref).read_bytes())
    runner.require(approval.get('manifest') == engine_manifest_ref and approval.get('archive') == manifest.get('archive'), 'APPROVAL_IDENTITY')
    pack = manifest.get('explicit_pack', {})
    runner.require((pack.get('identity'), pack.get('rule_canonical_sha256'), pack.get('model_canonical_sha256')) ==
                   (runner.PACK, RULE_SHA, MODEL_SHA), 'PACK_CHANGED')
    parent_ref = manifest.get('parent', {}).get('native_composition', {})
    runner.require((parent_ref.get('bytes'), parent_ref.get('sha256')) == (62393,
        '14866e1b1197ce32626e40149b43da603274252bc8e7822dba34c1a82b1b7151'), 'ENGINE_PARENT')
    scopes = {}
    for name, old_name in OLD_GROUPS.items():
        role = name if name.startswith('compat') else 'primary'
        original = root / runner.HOME_REL / old_name / 'evaluation-scope.json'
        scope = previous.rebind(base, original, methods, role)
        # 精确旧源码对象与标签引用应由rebind保持，版本/方法/来源引用另版表达。
        old = base.document(original)
        runner.require(scope['projects'] == old['projects'] and scope['expected_case_count'] == old['expected_case_count'], 'OLD_DENOMINATOR_CHANGED')
        scopes[name] = scope
    mapper = resource.private_module(root, *runner.MAPPING_SOURCE)
    api_ref = mapper.contract_reference(root)
    mapper.load_contract(root, api_ref)
    scopes['targeted']['api_mapping_contract_ref'] = api_ref
    runner.require('api_mapping_contract_ref' not in scopes['independent'], 'HOLDOUT_MAPPING_LEAK')
    if manifest.get('native_materials') is not None:
        scopes['new-models'] = producer.new_author_scope(base, manifest['native_materials'], methods)
        if manifest.get('native_expectation_notes') is not None:
            scopes['new-models']['notes_ref'] = manifest['native_expectation_notes']
    scopes['independent'] = independent_seal(root, base, scopes['independent'], methods, engine_manifest_ref)
    rows = {}
    for name, scope in scopes.items():
        rows[name] = put(base, root / runner.STORE_REL / name / 'evaluation-scope.json', scope)
    phases = []
    for name in runner.PHASES:
        if name == 'new-models' and name not in scopes: continue
        key = 'targeted' if name == 'full-effect' else name; scope = scopes[key]
        phase = {'id': name, 'kind': 'reference_reuse' if name == 'full-effect' else 'reference'
            if name in ('targeted', 'independent') else 'model', 'scope_ref': rows[key],
            'revision': scope['primary_revision'], 'rule_pack': runner.METHODS[name][1]}
        for field in ('original_scope_ref', 'notes_ref'):
            if field in scope: phase[field] = scope[field]
        if name == 'full-effect': phase['reuse_phase'] = 'targeted'
        if name == 'targeted': phase['target_requirements_ref'] = scope['target_requirements_ref']
        phases.append(phase)
    prior = resource.reference(root, root / runner.PRIOR_RESOURCE[0])
    runner.require(prior['sha256'] == runner.PRIOR_RESOURCE[1], 'PRIOR_RESOURCE_IDENTITY')
    task_inputs_ref = resource.reference(root, root / runner.STORE_REL / 'task-inputs.json')
    task_inputs = json.loads(resource.checked_ref(root, task_inputs_ref).read_bytes())
    runner.require(task_inputs.get('schema') == 'd146-e20-task-inputs/1'
        and task_inputs.get('method_refs') == methods, 'TASK_INPUTS_METHODS')
    plan = {'schema': 'd146-e20-phase-plan/1', 'version': runner.VERSION, 'budget': dict(base.BUDGET),
        'phases': phases, 'engine_manifest_ref': engine_manifest_ref, 'method_refs': methods,
        'approved_increment_ref': approval_ref, 'task_inputs_ref': task_inputs_ref,
        'carry_budget_ref': resource.reference(root, root / runner.HOME_REL / 'carry-budget.json'),
        'prior_resource_binding_ref': prior, 'api_mapping_contract_ref': api_ref,
        'target_requirements_ref': scopes['targeted']['target_requirements_ref'],
        'python_before_other_targets': True, 'old_results_preserved': True}
    put(base, root / runner.PLAN_REL, plan)
    return plan


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(); parser.add_argument('--engine-manifest-ref', required=True)
    parser.add_argument('--method-refs', required=True); args = parser.parse_args()
    print(json.dumps(main(json.loads(Path(args.engine_manifest_ref).read_bytes()), json.loads(Path(args.method_refs).read_bytes())), ensure_ascii=False))
