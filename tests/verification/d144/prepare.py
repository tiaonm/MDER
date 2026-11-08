"""先封存独立源码预期；只读取原字节，不导入目标、不运行分析引擎。"""
from pathlib import Path
import base64
import hashlib
import json
import sys
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests'):
    sys.path.insert(0, str(ROOT / part))
from product_console.security.engine_evaluation import validate_dataset_manifest, dataset_public_view

HOME = ROOT / 'runtime/d144'
WORKSPACE = '5f32a1881c97b9a2c8bde43261c948ac6419941cceb60df9f9c29a6ebf85dff0'
BUDGET = {'docker_commands_maximum': 80, 'cleanup_reserve': 40,
          'wall_seconds_maximum': 3600, 'host_minimum_bytes': 4294967296,
          'C_reserve_bytes': 2147483648, 'D_reserve_bytes': 2147483648,
          'file_deadline_ms': 5000}


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def ref(path):
    path = Path(path)
    raw = path.read_bytes()
    return {'path': path.relative_to(ROOT).as_posix(), 'bytes': len(raw),
            'sha256': hashlib.sha256(raw).hexdigest()}


def put(path, value):
    # 准备制品只新增，不覆盖先前冻结的预期或失败。
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                separators=(',', ':'), allow_nan=False).encode('utf-8'))


def contract_case(row):
    """作者来源类别映射到既有契约的待审核类别，不冒充受信人工审核。"""
    if row['oracle']['kind'] not in {'independent_static_source_review', 'independent_source_gap_review'}:
        raise ValueError('D144_ORACLE_KIND_UNRECOGNIZED')
    # 新建字典保留提案原字节；正/负/缺口、位置和解释一概不改。
    return {**{k: v for k, v in row.items() if k not in ('project', 'oracle')},
            'oracle': {**row['oracle'], 'kind': 'operator_review_required'}}


def main():
    if list(HOME.glob('run-*')):
        raise ValueError('D144_ORACLE_CANNOT_BE_CREATED_AFTER_EXECUTION')
    proposed = read(HOME / 'holdout-private/oracle-proposal.json')
    if not isinstance(proposed, list) or len(proposed) != 20:
        raise ValueError('D144_EXACT_TWENTY_PREDECLARED_CASES_REQUIRED')
    projects = []
    for name, license_name in [('dsvpwa', 'MIT'), ('nodebazaar', 'BSD-3-Clause')]:
        directory = HOME / 'holdout-private' / name
        identity = read(directory / 'identity.json')
        rows, files = [], []
        for source in identity['sources']:
            path = ROOT / source['path']
            if ref(path) != source:
                raise ValueError('D144_SOURCE_CHANGED')
            relative = path.relative_to(directory / 'source').as_posix()
            raw = path.read_bytes()
            row = {'path': relative, 'bytes': len(raw), 'sha256': source['sha256'],
                   'language': 'python' if relative.endswith('.py') else 'javascript'}
            rows.append({**row, 'source_ref': source})
            if raw:
                files.append({**row, 'content_base64': base64.b64encode(raw).decode('ascii'),
                    'origin': {'url': f"https://github.com/{identity['repository']}/blob/{identity['revision']}/{relative}",
                               'revision': identity['revision'], 'license': license_name}})
        cases = [contract_case(row) for row in proposed if row['project'] == name]
        if len(cases) != 10:
            raise ValueError('D144_TEN_CASES_PER_PROJECT_REQUIRED')
        dataset = {'schema': 'security-engine-evaluation-dataset/1', 'workspace': WORKSPACE,
            'id': 'd144-' + name + '-frozen-first-evaluation', 'name': name + '固定源码预期（首次未调规则）',
            'files': sorted(files, key=lambda row: row['path']), 'cases': cases,
            'separation': {'purpose': 'holdout', 'used_for_development': False,
                'declaration': '本项目历史记录及源码重复已另核；冻结引擎后首次用于此范围。'
                    '本轮不改规则、不将材料给E调优。源码预期先于任何本引擎输出固定。'
                    '角色分离静态复核不冒充外部人工审核；没有受信审核时正式准确率仍为null。'}}
        checked = validate_dataset_manifest(dataset, workspace=WORKSPACE)
        put(directory / 'dataset.json', dataset)
        put(directory / 'dataset-public.json', dataset_public_view(checked))
        projects.append({'name': name, 'repository': identity['repository'],
            'revision': identity['revision'], 'files': sorted(rows, key=lambda row: row['path']),
            'dataset_ref': ref(directory / 'dataset.json'), 'public_ref': ref(directory / 'dataset-public.json'),
            'source_identity_ref': ref(directory / 'identity.json'), 'archive_ref': identity['archive']})
    scope = {'schema': 'd134-independent-scope/1', 'version': 'independent-source-evaluation/0.2.0-rc1',
        'primary_revision': 'e0015-i3', 'workspace': WORKSPACE,
        'method_ref': ref(ROOT / 'runtime/d142/primary/candidate-install.json'),
        'baseline_ref': ref(HOME / 'method-before-new-sources.json'), 'projects': projects,
        'budget': BUDGET, 'expected_case_count': 20, 'platform_import': False,
        'source_capacity_change': False, 'source_identity': 'non_platform_source_identity',
        'old_group_docker_consumed_for_audit': 568, 'old_group_scope_or_budget_inherited': False,
        'target_starts': 0, 'model_calls': 0, 'production_admission': False,
        'coverage_limits': ['只评价登记的服务端应用源码，不是全部归档或所有漏洞。',
            '四族全部预登记正例保留；不能把未支持入口/API从分母删除。',
            '未标注额外候选另列待核，partial/unknown不是安全或已确认漏洞。',
            '显式可能风险单列，不算已证明API绑定；正式准确率需受信审核。']}
    put(HOME / 'evaluation-scope.json', scope)
    put(HOME / 'oracle-seal.json', {'schema': 'd144-oracle-before-engine-output/1',
        'frozen_at': datetime.now(timezone.utc).isoformat(), 'method_ref': scope['method_ref'],
        'method_before_sources_ref': scope['baseline_ref'], 'scope_ref': ref(HOME / 'evaluation-scope.json'),
        'proposal_ref': ref(HOME / 'holdout-private/oracle-proposal.json'),
        'review_ref': ref(HOME / 'holdout-private/oracle-review.md'),
        'independence_ref': ref(HOME / 'independence-audit.json'),
        'oracle_kind_mapping': {'independent_static_source_review': 'operator_review_required',
                               'independent_source_gap_review': 'operator_review_required'},
        'cases': 20, 'expected_counts': {kind: sum(row['expected'] == kind for row in proposed)
                                      for kind in ('positive', 'normal', 'gap')},
        'engine_runs_before_seal': 0, 'rules_or_models_changed': False})
    print(json.dumps({'prepared': True, 'projects': len(projects), 'cases': 20,
                      'oracle_seal': ref(HOME / 'oracle-seal.json')}, ensure_ascii=False))


if __name__ == '__main__':
    main()
