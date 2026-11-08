"""D145只读参考/模型判据：显式64源边界，旧语义谓词与当前运行身份分别固定。"""
from copy import deepcopy
import hashlib
import importlib.util
from pathlib import Path
import sys
from verification.d145 import model_schema

ROOT = Path(__file__).resolve().parents[3]
for _part in ('', 'src', 'tests'):
    sys.path.insert(0, str(ROOT / _part))
from engine_protocol.rules import RuleJob
from engine_protocol.project import unbundle, validate_bound
from product_console.local_projects import ordinary
from product_console.security import contracts as c
from product_console.security.adapters.osv import strict_json
from product_console.security.engine_evaluation import validate_dataset_manifest
from product_console.security.native_adapter import NativeAdapter

MAX_SOURCE_FILES = 64
VERSION = 'fixed-source-reference-readback/0.2.0-rc1'
FROZEN = {
    'report': ('tests/verification/d134/report.py', '184f1d612a3c03cc16b756de19d1a81730964e7edaa0ab34cea7cd2e8fcc8e8c'),
    'models': ('tests/verification/d140/acceptance.py', 'b8481c21f994f08f76ee81704783f48fe84c3442c6e6e35fed42dcc013f37d10'),
    'possible': ('tests/verification/d143/possible_checks.py', '105a66eac866f0f8028111192dc5e559f410f84bb0aa31bfd066932d48144071')}
_CACHE = {}


def require(value, code):
    if not value:
        raise ValueError('D145_COMPARE_' + code)


def frozen(name):
    relative, expected = FROZEN[name]
    path = ROOT / relative
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == expected, 'FROZEN_PREDICATE_CHANGED')
    if name not in _CACHE:
        spec = importlib.util.spec_from_file_location('_d145_frozen_' + name, path)
        module = importlib.util.module_from_spec(spec)
        exec(compile(raw, str(path), 'exec'), module.__dict__)
        _CACHE[name] = module
    _CACHE[name].ROOT = ROOT
    return _CACHE[name]


def read(*args, **kwargs):
    return frozen('report').read(*args, **kwargs)


def ref(*args, **kwargs):
    return frozen('report').ref(*args, **kwargs)


def checked_ref(*args, **kwargs):
    return frozen('report').checked_ref(*args, **kwargs)


def _management(*args, **kwargs):
    return frozen('report')._management(*args, **kwargs)


# 下方复制准确旧compare_project逻辑；只有支持源个数上限另版为64，其余公开协议/原件门保持。

def compare_project(directory, project, workspace):
    """只有真实绑定原件可作参考；未知、未审、截断或部分静态均不补成正常或已确认问题。"""
    directory = ordinary(Path(directory))
    dataset = strict_json(checked_ref(project['dataset_ref']))
    checked = validate_dataset_manifest(dataset, workspace=workspace)
    request = strict_json(read(directory / 'request.json', 4 * 1024 * 1024))
    job = strict_json(read(directory / 'job/job.json', 4 * 1024 * 1024)); RuleJob.parse(job)
    require(request.get('workspace') == workspace and job['workspace'] == workspace
            and request.get('source_identity_kind') == 'non_platform_source_identity'
            and request.get('platform_registered') is False, 'SOURCE_ROLE_OR_WORKSPACE')
    require(not any(k in request for k in ('index_state', 'observed_status')), 'FAKE_PLATFORM_STATE')
    spec = request['specification']
    require(request['id'] == job['task_id'] and request['snapshot']['id'] == job['snapshot_id']
            and job['snapshot_id'].startswith('d134-source-') and spec['project_id'] == job['project_id']
            and spec['inputs'] == job['files'] and spec['selected_rules'] == job['selected_rules'],
            'JOB_REQUEST_BINDING')
    for name in ('composition_sha256', 'rule_pack_sha256', 'model_pack_sha256'):
        require(spec[name] == job[name], 'METHOD_BINDING')
    files = project['files']
    require(type(files) is list and 1 <= len(files) <= MAX_SOURCE_FILES, 'INPUT_SET')
    expected = [{k: row[k] for k in ('path', 'bytes', 'sha256', 'language')} for row in files]
    require(expected == spec['inputs'], 'INPUT_SET')
    # 配置仅进入完整清单，不冒充支持源码；其字节/摘要同样属于本次方法输入。
    auxiliary = project.get('auxiliary_files', [])
    inventory = sorted([{k: row[k] for k in ('path', 'bytes', 'sha256')}
                        for row in files + auxiliary], key=lambda row: row['path'])
    require(spec['project_inventory'] == inventory and spec['project_source_sha256'] == c.digest(c.encoded(inventory)),
            'SOURCE_INVENTORY')
    source_bytes = {}
    for row in files + auxiliary:
        raw = checked_ref(row['source_ref'])
        require(len(raw) == row['bytes'] and c.digest(raw) == row['sha256'], 'SOURCE_REF_IDENTITY')
        actual = read(directory / 'job/source' / c.relative_path(row['path']), 2 * 1024 * 1024)
        require(actual == raw, 'SOURCE_BYTES_CHANGED'); source_bytes[row['path']] = raw
    dataset_files = {row['path']: row for row in checked['manifest']['files']}
    require(set(dataset_files) <= set(source_bytes), 'DATASET_OUTSIDE_JOB')
    for row in checked['manifest']['files']:
        entry = next(item for item in expected if item['path'] == row['path'])
        require(all(row[key] == entry[key] for key in ('path', 'bytes', 'sha256', 'language')),
                'DATASET_SOURCE_CHANGED')
    stdout, stderr = read(directory / 'stdout.json'), read(directory / 'stderr.log', 4 * 1024 * 1024)
    reader = lambda entry: source_bytes[entry['path']]
    # 沿生产协议重新解包、位置/工件闭包核对与适配；不import项目源码。
    raw_result, analysis = unbundle(strict_json(stdout))
    # 固定时限仍由实际scanner监督；读回不能接受改成更宽值的结果配置。
    require(type(raw_result.get('limits')) is dict
            and type(raw_result['limits'].get('file_ms')) is int
            and raw_result['limits']['file_ms'] == 5000, 'FILE_DEADLINE_CHANGED')
    validate_bound(analysis, job, reader, inventory)
    parsed = NativeAdapter().parse({'stdout': stdout, 'request': request, 'reader': reader})
    saved = strict_json(read(directory / 'normalized.json'))
    require(c.encoded(saved) == c.encoded(parsed), 'NORMALIZED_CHANGED')
    require(c.encoded(strict_json(read(directory / 'project-analysis.json'))) == c.encoded(analysis),
            'PROJECT_ANALYSIS_CHANGED')
    receipt = strict_json(read(directory / 'container-receipt.json', 1024 * 1024))
    require(receipt.get('task_id') == request['id'] and receipt.get('request_sha256') == c.digest(c.encoded(request))
            and receipt.get('schema') == 'security-native-container-receipt/v1', 'RECEIPT_BINDING')
    require(all(receipt.get(key) is True for key in ('create_intent', 'container_exit_observed', 'container_removed',
                'helpers_exit_confirmed', 'exit_confirmed', 'capture_complete'))
            and type(receipt.get('exit_code')) is int and receipt['exit_code'] == 0
            and receipt.get('cleanup_state') == 'released_evidence_retained'
            and receipt.get('error') is None and receipt.get('stop_reason') is None, 'EXECUTION_NOT_CLOSED')
    helper_count = _management(directory, request, receipt, stdout, stderr)
    result_ref = ref(directory / 'normalized.json')
    coverage = {row['path']: (i, row) for i, row in enumerate(parsed['file_coverage'])}
    require(set(coverage) == {row['path'] for row in files}
            and len(coverage) == len(parsed['file_coverage']), 'COVERAGE_MISSING')
    gaps = analysis['gaps']
    global_complete = (parsed['analysis_state'] == analysis['processing_state'] == 'complete'
        and not gaps and not parsed['tool_errors']
        and all(row['state'] == 'complete' and not row['reasons'] for _, row in coverage.values()))
    cases, assigned = [], set()
    for case in checked['manifest']['cases']:
        matches = [(i, row) for i, row in enumerate(parsed['observations']) if row['source']['path'] == case['path']
                   and row['rule_id'] == case['mechanism'] and case['start_line'] <= row['start']['line'] <= case['end_line']]
        assigned.update(row['id'] for _, row in matches)
        index, covered = coverage[case['path']]
        reasons = []
        if not global_complete: reasons.append('global_closure_incomplete')
        if covered['state'] != 'complete' or covered['reasons']: reasons.append('source_processing_incomplete')
        if case['mechanism'] not in spec['selected_rules']: reasons.append('rule_not_selected')
        if case['oracle']['kind'] == 'operator_review_required': reasons.append('oracle_review_required')
        if any(row['evidence']['state'] != 'model_supported_static' or row['evidence']['gaps'] for _, row in matches):
            reasons.append('candidate_evidence_partial')
        gap_ids = []
        for n, gap in enumerate(gaps):
            span = gap.get('span')
            if (type(span) is dict and gap['path'] == case['path'] and span['path'] == case['path']
                    and span['file_sha256'] == dataset_files[case['path']]['sha256']
                    and max(case['start_line'], span['start_line']) <= min(case['end_line'], span['end_line'])):
                gap_ids.append(n)
        if reasons:
            outcome = 'unknown'
        elif case['expected'] == 'positive':
            outcome = 'reported_expected' if matches else 'not_reported_expected'
        elif case['expected'] == 'normal':
            outcome = 'normal_with_candidate' if matches else 'normal_without_candidate'
        else:
            outcome = 'gap_observed' if gap_ids else 'expected_gap_not_observed'
        pointers = ['/file_coverage/' + str(index)]
        pointers += ['/observations/' + str(n) for n, _ in matches]
        pointers += ['/project_analysis/gaps/' + str(n) for n in gap_ids]
        cases.append({'case_id': case['id'], 'path': case['path'], 'mechanism': case['mechanism'],
            'expected': case['expected'], 'outcome': outcome, 'candidate_ids': [row['id'] for _, row in matches],
            'candidate_observed': bool(matches), 'gap_observed': bool(gap_ids), 'reasons': reasons,
            'evidence': [{**result_ref, 'pointer': p} for p in pointers],
            'oracle_kind': case['oracle']['kind'], 'security_confirmation': False})
    return {'schema': 'd134-native-reference-comparison/1', 'version': VERSION,
        'workspace': workspace, 'task_id': request['id'], 'source_identity': request['snapshot']['id'],
        'dataset_sha256': checked['sha256'], 'dataset_ref': project['dataset_ref'], 'result_ref': result_ref,
        'method': {k: spec[k] for k in ('engine_revision', 'composition_sha256', 'rule_pack_sha256', 'model_pack_sha256')},
        'evidence_verified': True, 'file_deadline_ms': 5000, 'helper_records_verified': helper_count, 'cases': cases,
        'counts': {name: sum(row['outcome'] == name for row in cases) for name in sorted({r['outcome'] for r in cases})},
        'candidate_observed_cases': sum(row['candidate_observed'] for row in cases),
        'unlabelled_candidate_ids': [r['id'] for r in parsed['observations'] if r['id'] not in assigned],
        'evaluation_complete': all(row['outcome'] != 'unknown' for row in cases),
        'coverage_summary': {'input_files': len(files), 'auxiliary_files': len(auxiliary), 'dataset_files': len(dataset_files),
                             'case_denominator': len(cases), 'closure_complete': global_complete},
        'qualification': checked['qualification'], 'metrics': {'eligible': False, 'precision': None, 'recall': None},
        'platform_import': False, 'production_admission': False, 'source_execution': False, 'model_calls': 0,
        'notice': '仅M对显式原生工程job的参考对照；不是平台注册验收、盲审或独立专家真值。'
                  '未颁发可信独立审核或准确率；无候选不证明项目安全，候选不等于确认问题。'}


def require_current_identity(request, raw, normalized, analysis, install):
    """新版本必须有自己的真实Job；旧成功任务不能靠改外层标签借用成绩。"""
    identity = {'engine_revision': install['revision'], 'rule_pack': install['rule_pack'],
                **{key: install[key] for key in ('composition_sha256', 'rule_pack_sha256', 'model_pack_sha256')}}
    require(all(request['specification'].get(key) == value for key, value in identity.items()), 'CURRENT_METHOD')
    for value in (raw, normalized, analysis):
        require(value.get('task_id') == request['id'] and value.get('snapshot_id') == request['snapshot']['id'], 'CURRENT_JOB')
        require(all(value.get(key) == install[key] for key in
                    ('composition_sha256', 'rule_pack_sha256', 'model_pack_sha256')), 'CURRENT_METHOD')
    return identity


def precise_candidate(candidate, analysis, allowed_targets):
    """修复检出须有准确API、同span调用和真实来源路径；可能关系不充当绑定修复。"""
    model = candidate.get('sink_model', {})
    target, model_id = model.get('target'), model.get('id')
    if target not in allowed_targets or not isinstance(target, str) or target.startswith('hypothesis.'):
        return False
    sink = candidate.get('sink_location', {})
    bound = any(call.get('resolution') == 'model_bound' and call.get('target_api') == target
                and call.get('model_id') == model_id and call.get('path') == sink.get('path')
                and call.get('span') == sink.get('span') for call in analysis.get('calls', []))
    evidence, token = candidate.get('evidence', {}), candidate.get('source_token')
    paths = evidence.get('paths')
    return (bound and isinstance(token, str) and bool(token)
            and type(paths) is list and bool(paths)
            and all(type(route) is list and bool(route) and route[0].get('operation') == 'rule_source'
                    and route[0].get('location') == candidate.get('input_location') for route in paths))


def target_observations(project, report, normalized, requirements):
    """冻结12个正例逐条核准确API；6 normal与2 gap沿原观察条件，不用新候选补预期。"""
    wanted = requirements.get('cases')
    require(requirements.get('schema') == 'd145-target-requirements/1' and type(wanted) is list, 'TARGET_REQUIREMENTS')
    selected = [row for row in wanted if row['project'] == project['name']]
    positives = {row['case_id'] for row in report['cases'] if row['expected'] == 'positive'}
    require(len(selected) == len(positives) and {row['case_id'] for row in selected} == positives, 'TARGET_CASE_SET')
    entries = {row['case_id']: row for row in selected}
    observations = {row['id']: row for row in normalized['observations']}
    result = []
    for case in report['cases']:
        if case['expected'] == 'positive':
            allowed = entries[case['case_id']]['allowed_targets']
            require(type(allowed) is list and allowed and len(allowed) == len(set(allowed))
                    and all(type(value) is str and value and not value.startswith('hypothesis.') for value in allowed), 'TARGET_API_SET')
            precise = [identity for identity in case['candidate_ids']
                       if precise_candidate(observations[identity], normalized['project_analysis'], allowed)]
            match = bool(precise)
        else:
            precise = []
            match = not case['candidate_observed'] if case['expected'] == 'normal' else case['gap_observed']
        result.append({'project': project['name'], 'case_id': case['case_id'], 'expected': case['expected'],
            'observation_matches': match, 'candidate_observed': case['candidate_observed'],
            'accurate_candidate_ids': precise, 'formal_outcome': case['outcome'], 'security_confirmation': False,
            'evidence': case['evidence']})
    return result


def isolated_scope(scope, project, case):
    """每例保留原完整case_files；不增加假伴随文件，也不将两例揉成一个Job。"""
    paths = case['case_files']
    require(type(paths) is list and paths and len(set(paths)) == len(paths), 'CASE_FILE_SET')
    known = {row['path']: row for row in project['files']}
    require(set(paths) <= set(known) and case['path'] in paths, 'CASE_FILE_SET')
    tag = hashlib.sha256((project['name'] + '\x00' + case['id']).encode('utf8')).hexdigest()[:16]
    group = {'name': 'case-' + tag, 'files': [row for row in project['files'] if row['path'] in paths],
             'model_cases': [deepcopy(case)], 'original_group': project['name'], 'case_id': case['id']}
    contexts = model_schema.isolate_context(project, case)
    if contexts:
        group['auxiliary_files'] = contexts
    return {**deepcopy(scope), 'projects': [group], 'expected_case_count': 1}


def model_observations(execution, scope, install, *, original_scope=None, notes=None):
    """旧语义谓词只重绑当前运行身份；规则模型字节、标签和四个typed断言不变。"""
    require(len(scope['projects']) == len(execution['projects']) == 1, 'ISOLATED_EXECUTION')
    project, actual = scope['projects'][0], execution['projects'][0]
    require(actual['name'] == project['name'] and actual['passed'] is True, 'ISOLATED_EXECUTION')
    case, = project['model_cases']
    directory = Path(actual['directory'])
    documents = {}
    for name in ('request.json', 'raw.json', 'normalized.json', 'project-analysis.json'):
        reference = actual['evidence_refs'][name]
        require((ROOT / reference['path']).resolve() == (directory / name).resolve(), 'CROSS_CASE_REF')
        documents[name] = strict_json(checked_ref(reference, 32 * 1024 * 1024))
    identity = require_current_identity(documents['request.json'], documents['raw.json'],
                                       documents['normalized.json'], documents['project-analysis.json'], install)
    possible = frozen('possible')
    clause = next((row for row in possible.CASES if row['id'] == case['id']), None)
    if clause is not None:
        require(original_scope is not None, 'ORIGINAL_TYPED_SCOPE_REQUIRED')
        parents = [(group, item) for group in original_scope['projects']
                   for item in group['model_cases'] if item['id'] == case['id']]
        require(len(parents) == 1 and parents[0][1] == case, 'ORIGINAL_CASE_CHANGED')
        original_project = parents[0][0]
        require(project['original_group'] == original_project['name'] and project['files'] ==
                [row for row in original_project['files'] if row['path'] in case['case_files']], 'ORIGINAL_SOURCES_CHANGED')
        require(all(install[key] == possible.IDENTITY[key] for key in ('rule_pack_sha256', 'model_pack_sha256')), 'OLD_PACK_BYTES_CHANGED')
        sources = {row['path']: (row, checked_ref(row['source_ref'])) for row in project['files']}
        previous = possible.IDENTITY
        try:
            possible.IDENTITY = identity
            row = possible._check(case, clause, project, documents['request.json'], documents['raw.json'],
                                  documents['normalized.json'], documents['project-analysis.json'], sources)
        finally:
            possible.IDENTITY = previous
        row['evidence'] = [{**actual['evidence_refs']['normalized.json'], 'pointer': pointer}
                           for pointer in row.pop('_pointers')]
        row['predicate_adaptation'] = {'kind': 'new_job_identity_old_typed_semantics',
            'predicate_sha256': FROZEN['possible'][1], 'old_rule_model_bytes_preserved': True,
            'current_identity': identity, 'historical_execution_grade_inherited': False}
        rows = [row]
    else:
        require(possible.TARGET not in (case.get('requires_model_target'), case.get('forbidden_model_target')), 'UNDECLARED_POSSIBLE_CASE')
        rows = frozen('models').model_expectations(execution, scope)
    # 原两项缺口必须在本例本源出现；全局缺口/别例缺口不能补条件。
    if notes is not None:
        clauses = notes if type(notes) is list else notes.get('cases', notes.get('expectations', []))
        if type(clauses) is dict:
            clauses = [{'id': key, **value} for key, value in clauses.items()]
        for row in rows:
            note = next((item for item in clauses if item.get('id', item.get('case_id')) == row['id']), None)
            if note:
                required = set(note.get('required_gaps', []))
                observed = {gap.get('reason', '').split(';call_not_in_map:')[0] for gap in row['source_gaps']}
                require(required <= observed, 'REQUIRED_GAPS_MISSING')
    return rows

