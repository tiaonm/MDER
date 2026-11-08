"""仅为两原SQL正例登记具体SQLite cursor API；原判据与新解释分列。"""
from copy import deepcopy
import hashlib
import importlib.util
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[4]
sys.path[:0] = [str(ROOT), str(ROOT / 'src'), str(ROOT / 'tests')]
from engine_protocol.rules import RuleCandidate, validate_span
from product_console.local_projects import ordinary
from product_console.security import contracts as c
from product_console.security.adapters.osv import strict_json

CONTRACT_PATH = 'tests/verification/d146/r3/api-contract.json'
CONTRACT_SHA = '3efdaddd4beba285d531cc1f54d9e6e1eb9eeb29ff6d4eb04d4d3ddc666b273a'
METHOD = 'sqlite-cursor-acceptance/0.1.0-rc1'
_CACHE = {}


def require(value, code):
    if not value:
        raise ValueError('D146_R3_API_' + code)


def read_ref(root, row):
    """只读精确普通路径原件；调用方不能用同名文件或自行刷新SHA替代冻结输入。"""
    c.fields(row, {'path', 'bytes', 'sha256'})
    name = c.relative_path(row['path']); root = ordinary(Path(root)).resolve()
    path = ordinary(root / name)
    require(path.resolve().is_relative_to(root) and path.is_file(), 'REFERENCE_PATH')
    raw = path.read_bytes()
    require(type(row['bytes']) is int and len(raw) == row['bytes'] and hashlib.sha256(raw).hexdigest() == row['sha256'], 'REFERENCE_CHANGED')
    return raw


def contract_reference(root=ROOT):
    raw = ordinary(Path(root) / CONTRACT_PATH).read_bytes()
    require(hashlib.sha256(raw).hexdigest() == CONTRACT_SHA, 'CONTRACT_CHANGED')
    return {'path': CONTRACT_PATH, 'bytes': len(raw), 'sha256': CONTRACT_SHA}


def load_contract(root=ROOT, contract_ref=None):
    expected = contract_reference(root)
    require(contract_ref is None or contract_ref == expected, 'CONTRACT_REFERENCE')
    contract = strict_json(read_ref(root, expected))
    require(contract['version'] == METHOD, 'METHOD')
    for key in ('parent_composition_ref', 'requirements_ref', 'dataset_ref', 'rules_ref', 'models_ref', 'legacy_comparator_ref'):
        read_ref(root, contract[key])
    return contract, expected


def legacy(root=ROOT):
    """准确旧比较器只在独立实例执行；不修改其precise_candidate或公共全局。"""
    contract, _ = load_contract(root)
    raw = read_ref(root, contract['legacy_comparator_ref'])
    key = str(Path(root).resolve())
    if key not in _CACHE:
        path = Path(root) / contract['legacy_comparator_ref']['path']
        spec = importlib.util.spec_from_file_location('_d146_r3_frozen_api_comparator', path)
        module = importlib.util.module_from_spec(spec)
        exec(compile(raw, str(path), 'exec'), module.__dict__)
        module.ROOT = Path(root).resolve(); _CACHE[key] = module
    return _CACHE[key]


def _context(project, report, normalized, requirements, contract, root):
    # 原件逐SHA固定；调用参数是已解析JSON，不能拿紧凑编码与旧带空格原字节直接比较。
    original_requirements = strict_json(read_ref(root, contract['requirements_ref']))
    require(c.encoded(requirements) == c.encoded(original_requirements), 'ORIGINAL_REQUIREMENTS')
    require(project.get('dataset_ref') == report.get('dataset_ref') == contract['dataset_ref'], 'DATASET_IDENTITY')
    require(report.get('evidence_verified') is True and report.get('file_deadline_ms') == 5000, 'ORIGINAL_EVIDENCE_NOT_VERIFIED')
    method, analysis = report['method'], normalized['project_analysis']
    require(method.get('rule_pack_sha256') == normalized.get('rule_pack_sha256') == contract['rules_ref']['sha256']
            and method.get('model_pack_sha256') == normalized.get('model_pack_sha256') == contract['models_ref']['sha256']
            and normalized.get('rule_pack') == contract['rule_pack'], 'PACK_IDENTITY')
    require(method.get('composition_sha256') == normalized.get('composition_sha256') == analysis.get('composition_sha256')
            and report.get('task_id') == normalized.get('task_id') == analysis.get('task_id')
            and report.get('source_identity') == normalized.get('snapshot_id') == analysis.get('snapshot_id')
            and report.get('workspace') == analysis.get('workspace'), 'JOB_IDENTITY')
    revision = method.get('engine_revision')
    if revision == contract['replay_revision']:
        require(method['composition_sha256'] == contract['parent_composition_ref']['sha256'], 'REPLAY_COMPOSITION')
    else:
        require(revision == contract['live_revision'], 'REVISION')
        # 新真实执行还必须是已登记的准确新组成，并直接承接本合同父；不靠标签改旧结果。
        from product_console.security.native_candidate import load
        installed, directory, _, _ = load(root, revision)
        manifest = strict_json((directory / 'composition-manifest.json').read_bytes())
        require(installed['composition_sha256'] == method['composition_sha256']
                and manifest['parent_composition_sha256'] == contract['parent_composition_ref']['sha256'], 'LIVE_COMPOSITION')
    models = strict_json(read_ref(root, contract['models_ref']))
    sink = [row for row in models['models'] if row['id'] == contract['sink_model_id']]
    require(len(sink) == 1 and sink[0]['targets'] == [contract['additional_api']] and sink[0]['role'] == 'sink'
            and sink[0]['rule'] == 'native.sql' and sink[0]['condition'] == 'query_text' and sink[0]['argument'] == 0, 'REGISTERED_SINK_MODEL')
    return analysis


def _mapped_candidate(candidate, case, project, report, normalized, contract, analysis, root):
    """新增接受必须具备准确API/模型、同原位公开绑定及有原字节的来源链。"""
    if (candidate.get('rule_id') != contract['rule_id'] or candidate.get('sink_model') !=
            {'id': contract['sink_model_id'], 'target': contract['additional_api']}):
        return False
    try:
        RuleCandidate.parse({key: value for key, value in candidate.items() if key not in ('engine', 'raw_ref')})
        require(candidate['workspace'] == report['workspace'] and candidate['snapshot_id'] == report['source_identity']
                and all(candidate[key] == normalized[key] for key in ('rule_pack_sha256', 'model_pack_sha256')), 'CANDIDATE_IDENTITY')
        model = candidate['source_model']; prefix = contract['source_target_prefix']
        require(model.get('id') == contract['source_model_id'] and type(model.get('target')) is str
                and (model['target'] == prefix or model['target'].startswith(prefix + '.')), 'SOURCE_MODEL')
        require(re.fullmatch('source:[0-9a-f]{64}', candidate['source_token'] or ''), 'SOURCE_TOKEN')
        dataset = strict_json(read_ref(root, contract['dataset_ref']))
        label, = [row for row in dataset['cases'] if row['id'] == case['case_id']]
        require(label['expected'] == case['expected'] == 'positive' and label['mechanism'] == contract['rule_id'], 'CASE_LABEL')
        sink = candidate['sink_location']
        require(sink['path'] == label['path'] and label['start_line'] <= sink['span']['start_line'] <= label['end_line'], 'CASE_REGION')
        calls = [row for row in analysis['calls'] if row.get('path') == sink['path'] and row.get('span') == sink['span']]
        require(len(calls) == 1 and calls[0].get('resolution') == 'model_bound'
                and calls[0].get('target_api') == contract['additional_api'] and calls[0].get('model_id') == contract['sink_model_id'], 'EXACT_PUBLIC_BOUND_CALL')
        files = {row['path']: row for row in project['files']}; checked = {}
        def location(value):
            entry = files[value['path']]
            if entry['path'] not in checked:
                checked[entry['path']] = read_ref(root, entry['source_ref'])
            raw = checked[entry['path']]; span = value['span']
            require(value['bytes'] == entry['bytes'] and value['sha256'] == entry['sha256'], 'LOCATION_SOURCE')
            validate_span(span, entry, raw)
            require((span['workspace_id'], span['project_id'], span['snapshot_id']) ==
                    (report['workspace'], analysis['project_id'], report['source_identity']), 'LOCATION_JOB')
        location(sink); location(candidate['input_location'])
        require(candidate['source'] == {key: files[sink['path']][key] for key in ('path', 'bytes', 'sha256')}, 'CANDIDATE_SOURCE')
        paths = candidate['evidence']['paths']
        require(type(paths) is list and bool(paths), 'SOURCE_PATH_EMPTY')
        for route in paths:
            require(route and route[0]['operation'] == 'rule_source'
                    and route[0]['location'] == candidate['input_location']
                    and contract['models_ref']['sha256'] in route[0]['model_refs'], 'SOURCE_PATH_START')
            for step in route:
                location(step['location'])
            last = route[-1]['location']['span']
            require(last['path'] == sink['path'] and sink['span']['start_byte'] <= last['start_byte']
                    < last['end_byte'] <= sink['span']['end_byte'], 'SOURCE_PATH_TO_ARGUMENT')
        return legacy(root).precise_candidate(candidate, analysis, [contract['additional_api']])
    except (KeyError, TypeError, ValueError):
        return False


def target_observations(project, report, normalized, requirements, *, phase, root=ROOT, contract_ref=None):
    """可替换新私有协调器同名入口；旧行只读，新解释显式保留legacy成绩。"""
    old = legacy(root)
    rows = old.target_observations(project, report, normalized, requirements)
    contract, reference = load_contract(root, contract_ref)
    if phase not in contract['phases'] or project.get('name') != contract['project']:
        return rows
    analysis = _context(project, report, normalized, requirements, contract, root)
    cases = {row['case_id']: row for row in report['cases']}
    candidates = {row['id']: row for row in normalized['observations']}
    for row in rows:
        if row['case_id'] not in contract['case_ids'] or row['expected'] != 'positive':
            continue
        case = cases[row['case_id']]
        extra = [identity for identity in case['candidate_ids'] if _mapped_candidate(
            candidates[identity], case, project, report, normalized, contract, analysis, root)]
        row['legacy_observation_matches'] = row['observation_matches']
        row['legacy_accurate_candidate_ids'] = deepcopy(row['accurate_candidate_ids'])
        row['accurate_candidate_ids'] = sorted(set(row['accurate_candidate_ids']) | set(extra))
        row['observation_matches'] = bool(row['accurate_candidate_ids'])
        row['api_mapping'] = {'method': METHOD, 'contract_ref': reference, 'phase': phase,
            'additional_api': contract['additional_api'], 'newly_accepted_candidate_ids': extra,
            'original_api_identity_preserved': True, 'historical_result_rewritten': False,
            'formal_outcome_preserved': True, 'security_confirmation': False}
    return rows
