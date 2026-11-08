"""新修订的真实定向、旧包复验及隔离保留集准备；不执行引擎或目标。"""
from copy import deepcopy
from pathlib import Path, PurePosixPath
import hashlib
import json
import sys
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[3]
HOME = ROOT / 'runtime/d145'
WORKSPACE = '5f32a1881c97b9a2c8bde43261c948ac6419941cceb60df9f9c29a6ebf85dff0'
VERSION = '0.36.0rc1'
BUDGET = {'docker_commands_maximum': 1600, 'cleanup_reserve': 120,
          'wall_seconds_maximum': 14400, 'host_minimum_bytes': 4294967296,
          'C_reserve_bytes': 2147483648, 'D_reserve_bytes': 2147483648,
          'file_deadline_ms': 5000}
ROLES = {'primary': ('e0016-i3', 'e-development-mechanisms/0.2.4-rc1'),
         'compat15': ('e0016-i3-compat15', 'e-development-mechanisms/0.2.3-rc1'),
         'compat14': ('e0016-i3-compat14', 'e-development-mechanisms/0.2.2-rc1'),
         'compat13': ('e0016-i3-compat13', 'e-development-mechanisms/0.2.1-rc1')}
OLD_SCOPES = {'compat15': 'runtime/d142/mechanisms/evaluation-scope.json',
              'compat14': 'runtime/d142/compatibility/evaluation-scope.json',
              'compat13': 'runtime/d142/models/evaluation-scope.json'}


def require(value, code):
    if not value:
        raise ValueError('D145_PREPARE_' + code)


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False).encode('utf-8')


def document(path):
    return json.loads(Path(path).read_text(encoding='utf-8-sig'))


def ref(path):
    path = Path(path).resolve(); raw = path.read_bytes()
    require(path.is_relative_to(ROOT.resolve()), 'REF_ROOT')
    return {'path': path.relative_to(ROOT).as_posix(), 'bytes': len(raw),
            'sha256': hashlib.sha256(raw).hexdigest()}


def checked(row):
    require(type(row) is dict and set(row) == {'path', 'bytes', 'sha256'}, 'REF_SHAPE')
    path = ROOT / relative(row['path'])
    require(ref(path) == row, 'REF_CHANGED')
    return path


def relative(name):
    require(type(name) is str and name and ':' not in name and '\\' not in name
            and not name.startswith('/') and all(p not in ('', '.', '..') for p in name.split('/'))
            and PurePosixPath(name).as_posix() == name, 'RELATIVE')
    return name


def put(path, value):
    path = Path(path); path.parent.mkdir(parents=True, exist_ok=True)
    raw = value if isinstance(value, bytes) else encoded(value)
    if path.exists():
        # 准备阶段可复用相同原字节；身份不同必须另版，不能覆盖半途制品或旧预期。
        require(path.read_bytes() == raw, 'EXISTING_OUTPUT_CHANGED')
        return
    with path.open('xb') as stream:
        stream.write(raw)


def method_refs():
    """只有四份准确实际安装记录齐全才生成计划，不用占位摘要。"""
    out = {}
    for role, (revision, pack) in ROLES.items():
        path = HOME / role / 'candidate-install.json'; value = document(path)
        require(value['revision'] == revision and value['rule_pack'] == pack
                and value['admission'] == 'engineering_only'
                and value['production_admission'] is False, 'METHOD_IDENTITY')
        out[role] = ref(path)
    return out


def scope_base(role, methods):
    revision, _ = ROLES[role]
    return {'schema': 'd145-native-phase-scope/1', 'version': VERSION,
            'workspace': WORKSPACE, 'primary_revision': revision,
            'method_ref': methods[role], 'budget': deepcopy(BUDGET),
            'platform_import': False, 'source_capacity_change': False,
            'target_starts': 0, 'model_calls': 0, 'production_admission': False}


def regression_dataset(old_ref, name):
    """仅更改新版资料用途；旧标签、位置、来源内容及原数据集不回写。"""
    original = document(checked(old_ref)); value = deepcopy(original)
    value['id'] = 'd145-regression-' + name
    value['name'] = name + '开发回归（D144原预期）'
    value['separation'] = {'purpose': 'regression', 'used_for_development': True,
        'declaration': '用户明确批准将D144首次资料用于修订。旧oracle与原结果不回写；'
                       '本副本只改用途与身份，不能再称新未见评价。'}
    require(value['files'] == original['files'] and value['cases'] == original['cases'], 'EXPECTED_CHANGED')
    path = HOME / 'development-datasets' / (name + '.json'); put(path, value)
    return ref(path)


def target_scope(methods):
    old_path = ROOT / 'runtime/d144/evaluation-scope.json'; old = document(old_path)
    value = {**deepcopy(old), **scope_base('primary', methods)}
    value.update(data_use='development_regression', original_scope_ref=ref(old_path),
                 material_use_transition_ref=ref(HOME / 'material-use-transition.json'))
    approval = document(HOME / 'config-evidence/approval.json')
    checked(approval['new_ref'])
    for project in value['projects']:
        project['dataset_ref'] = regression_dataset(project['dataset_ref'], project['name'])
        project['auxiliary_files'] = []
        if project['name'] == 'dsvpwa':
            project['auxiliary_files'] = [{'path': approval['target_relative_path'],
                'bytes': approval['new_ref']['bytes'], 'sha256': approval['new_ref']['sha256'],
                'source_ref': approval['new_ref']}]
    value['target_requirements_ref'] = ref(HOME / 'target-requirements.json')
    value['auxiliary_contract_ref'] = ref(HOME / 'auxiliary-contract.json')
    return value


def old_model_scope(role, methods):
    path = ROOT / OLD_SCOPES[role]; old = document(path)
    value = {**deepcopy(old), **scope_base(role, methods),
             'original_scope_ref': ref(path), 'data_use': 'development_regression'}
    # 独立scope可以换运行身份，绝不能改旧源码集合或原用例语义。
    require(value['projects'] == old['projects'], 'OLD_CASES_CHANGED')
    if role == 'compat14':
        value['notes_ref'] = ref(ROOT / '交付文档/引擎窗口/E0014_通用语义修订/native-expectation-notes.json')
    return value


def new_model_scope(material_path, methods):
    """只处理E明确的良性原字节；配置资料与可解析源码分列。"""
    material = document(material_path)
    from verification.d145.model_schema import validate_material
    # 原判定器的结构错误在写入和容器派发前暴露，不耗真实分析预算。
    validate_material(material)
    require(material.get('source_execution') is False and material.get('native_executed') is False
            and material.get('not_independent_holdout') is True, 'MATERIAL_PURPOSE')
    projects, all_ids = [], set()
    for group in material['groups']:
        name = relative(group['name']); files, aux, known = [], [], set()
        for raw, is_aux in [(row, False) for row in group['files']] + [(row, True) for row in group.get('context_files', [])]:
            path = relative(raw['path']); body = raw['content'].encode('utf-8')
            require(path.casefold() not in known and len(body) == raw['bytes']
                    and hashlib.sha256(body).hexdigest() == raw['sha256'], 'MATERIAL_BYTES')
            known.add(path.casefold())
            dest = HOME / 'new-models/sources' / name / path; put(dest, body)
            row = {'path': path, 'bytes': len(body), 'sha256': raw['sha256'], 'source_ref': ref(dest)}
            if is_aux:
                require(path.lower().endswith('.xml') and len(body) <= 65536, 'CONTEXT_XML')
                # path是作者材料ID；同组可以有多份不同内容的同逻辑配置。
                # 只有case隔离后才映射为真正Job路径，不能将它们拼成一份快照。
                row['logical_path'] = relative(raw['logical_path'])
                aux.append(row)
            else:
                require(raw['language'] in ('python', 'javascript') and len(body) <= 262144, 'MATERIAL_LANGUAGE')
                files.append({**row, 'language': raw['language']})
        cases = deepcopy(group['cases']); source_names = {x['path'] for x in files}; aux_names = {x['path'] for x in aux}
        for case in cases:
            require(case['id'] not in all_ids and case['path'] in source_names, 'MODEL_CASE')
            require(set(case['case_files']) <= source_names and case['path'] in case['case_files'], 'CASE_SOURCE_SET')
            require(set(case.get('case_context_files', [])) <= aux_names, 'CASE_CONTEXT_SET')
            all_ids.add(case['id'])
        projects.append({'name': name, 'files': sorted(files, key=lambda x: x['path']),
                         'auxiliary_files': sorted(aux, key=lambda x: x['path']), 'model_cases': cases})
    return {**scope_base('primary', methods), 'projects': projects, 'expected_case_count': len(all_ids),
            'model_material_ref': ref(material_path), 'data_use': 'development_regression'}


def independent_scope(methods, engine_manifest_ref):
    path = HOME / 'independent-materials.json'; material = document(path)
    require(material['state'] == 'prepared_not_finally_sealed' and material['final_engine_binding'] is None,
            'INDEPENDENT_PROPOSAL_STATE')
    require(material['engine_executions'] == 0 and not material['materials_or_labels_sent_to_E'], 'HOLDOUT_EXPOSED')
    projects = []
    for original in material['projects']:
        p = deepcopy(original); p['source_identity_ref'] = p.pop('identity_ref'); p['auxiliary_files'] = []
        p['files'] = sorted(p['files'], key=lambda x: x['path']); projects.append(p)
    scope = {**scope_base('primary', methods), 'projects': projects,
             'expected_case_count': sum(p['summary']['cases'] for p in projects),
             'data_use': 'independent_first_evaluation', 'materials_ref': ref(path)}
    # 最终seal将引擎制品与先前提案共同绑定；不覆盖提案的null状态或事后改标签。
    seal = {'schema': 'd145-holdout-final-seal/1',
        'frozen_at': datetime.now(timezone.utc).isoformat(), 'engine_manifest_ref': engine_manifest_ref,
        'method_ref': methods['primary'], 'materials_ref': ref(path),
        'oracle_proposal_ref': material['oracle_proposal_ref'], 'new_engine_outputs_read': False,
        'materials_sent_to_E': False, 'independent_accuracy_accepted': False}
    seal_path = HOME / 'independent-seal.json'
    if seal_path.exists():
        prior = document(seal_path)
        require({k: v for k, v in prior.items() if k != 'frozen_at'}
                == {k: v for k, v in seal.items() if k != 'frozen_at'}, 'EXISTING_SEAL_CHANGED')
    else:
        put(seal_path, seal)
    return scope


def main(material_path, engine_manifest_ref):
    methods = method_refs(); scopes = {'targeted': target_scope(methods),
        'new-models': new_model_scope(material_path, methods),
        **{role: old_model_scope(role, methods) for role in OLD_SCOPES},
        'independent': independent_scope(methods, engine_manifest_ref)}
    identities = {}
    for phase, scope in scopes.items():
        path = HOME / phase / 'evaluation-scope.json'; put(path, scope); identities[phase] = ref(path)
    phases = [{'id': 'targeted', 'kind': 'reference', 'scope_ref': identities['targeted'],
               'target_requirements_ref': ref(HOME / 'target-requirements.json')}]
    phases += [{'id': name, 'kind': 'model', 'scope_ref': identities[name]}
               for name in ('new-models', 'compat15', 'compat14', 'compat13')]
    phases.append({'id': 'full-effect', 'kind': 'reference_reuse', 'scope_ref': identities['targeted'], 'reuse_phase': 'targeted'})
    phases.append({'id': 'independent', 'kind': 'reference', 'scope_ref': identities['independent']})
    for phase in phases:
        scope = scopes['targeted' if phase['id'] == 'full-effect' else phase['id']]
        phase.update(revision=scope['primary_revision'], rule_pack=document(checked(scope['method_ref']))['rule_pack'])
        if 'original_scope_ref' in scope:
            phase['original_scope_ref'] = scope['original_scope_ref']
        if 'notes_ref' in scope:
            phase['notes_ref'] = scope['notes_ref']
    plan = {'schema': 'd145-phase-plan/1', 'version': VERSION, 'budget': BUDGET, 'phases': phases,
            'engine_manifest_ref': engine_manifest_ref, 'method_refs': methods,
            'old_D144_result_ref': ref(ROOT / 'runtime/d144/run-20261107-181939-98607e/result.json'),
            'all_old_results_preserved': True}
    put(HOME / 'phase-plan.json', plan)
    return plan
