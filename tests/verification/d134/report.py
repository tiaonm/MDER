"""独立原生工程job的只读参考对照；不制造平台注册、独立审核或安全结论。"""
from pathlib import Path
import json
import re

from engine_protocol.rules import RuleJob
from engine_protocol.project import unbundle, validate_bound
from product_console.local_projects import ordinary
from product_console.security import contracts as c, native_container
from product_console.security.adapters.osv import strict_json
from product_console.security.docker_cli import ENDPOINT, CREDENTIAL_POLICY, anonymous_config_bytes
from product_console.security.engine_evaluation import validate_dataset_manifest
from product_console.security.native_adapter import NativeAdapter
from product_console.security.windows_job import DOCKER_PROFILE

ROOT = Path(__file__).resolve().parents[3]
VERSION = 'independent-native-reference-readback/0.1.0-rc1'


def require(value, code):
    if not value:
        raise ValueError('D134_REPORT_' + code)


def read(path, limit=32 * 1024 * 1024):
    path = ordinary(Path(path))
    require(path.is_file() and path.stat().st_size <= limit, 'ARTIFACT_MISSING_OR_LIMIT')
    raw = path.read_bytes()
    require(len(raw) <= limit, 'ARTIFACT_LIMIT')
    return raw


def ref(path, raw=None):
    path = ordinary(Path(path))
    require(path.absolute().is_relative_to(ROOT.absolute()), 'ARTIFACT_OUTSIDE_ROOT')
    raw = read(path) if raw is None else raw
    return {'path': path.relative_to(ROOT).as_posix(), 'bytes': len(raw), 'sha256': c.digest(raw)}


def checked_ref(value, limit=2 * 1024 * 1024):
    c.fields(value, {'path', 'bytes', 'sha256'})
    path = ordinary(ROOT / c.relative_path(value['path']))
    raw = read(path, limit)
    require(type(value['bytes']) is int and ref(path, raw) == value, 'ORIGINAL_REFERENCE_CHANGED')
    return raw


def _management(directory, request, receipt, stdout, stderr):
    """重读实际管理意图/退出与输出，不以单份自报receipt替代派发、helper退出和缺席事实。"""
    index = strict_json(read(directory / 'management-index.json', 4 * 1024 * 1024))
    require(type(index) is dict and index.get('unknown_helper') is False
            and type(index.get('commands')) is list and 1 <= len(index['commands']) <= 80,
            'MANAGEMENT_UNKNOWN_OR_EMPTY')
    commands, stems = [], set()
    for row in index['commands']:
        require(type(row) is dict and type(row.get('arguments')) is list
                and row['arguments'] and all(type(x) is str for x in row['arguments']), 'MANAGEMENT_COMMAND')
        for field in ('helper_exit_confirmed', 'capture_complete', 'launch_intent'):
            require(row.get(field) is True, 'HELPER_NOT_RELEASED')
        require(type(row.get('exit_code')) is int and row['exit_code'] == 0
                and type(row.get('job_active_processes')) is int and row['job_active_processes'] == 0
                and row.get('output_truncated') is False and row.get('error') is None
                and row.get('interrupted') is None, 'HELPER_NOT_RELEASED')
        require(row.get('endpoint') == ENDPOINT and row.get('job_profile') == DOCKER_PROFILE
                and row.get('credential_policy') == CREDENTIAL_POLICY
                and row.get('expected_private_config_sha256') == c.digest(anonymous_config_bytes()),
                'HELPER_POLICY_CHANGED')
        process = row.get('process')
        require(type(process) is dict and type(process.get('pid')) is int and process['pid'] > 0
                and type(process.get('create_time')) in (int, float) and process['create_time'] > 0,
                'HELPER_IDENTITY_MISSING')
        out_name = row.get('stdout', {}).get('path')
        require(type(out_name) is str and out_name.endswith('.stdout.log')
                and Path(out_name).name == out_name, 'HELPER_OUTPUT_PATH')
        stem = out_name[:-len('.stdout.log')]
        require(stem not in stems, 'HELPER_DUPLICATE'); stems.add(stem)
        require(strict_json(read(directory / 'management' / (stem + '.json'), 1024 * 1024)) == row,
                'HELPER_RECEIPT_CHANGED')
        intent = strict_json(read(directory / 'management' / (stem + '.intent.json'), 65536))
        require(type(intent) is dict and intent and all(row.get(k) == v for k, v in intent.items()),
                'HELPER_INTENT_CHANGED')
        outputs = []
        for field in ('stdout', 'stderr'):
            item = row[field]
            c.fields(item, {'path', 'sha256', 'bytes'})
            require(item['path'] == stem + '.' + field + '.log', 'HELPER_OUTPUT_PATH')
            raw = read(directory / 'management' / item['path'])
            require(type(item['bytes']) is int and len(raw) == item['bytes']
                    and c.digest(raw) == item['sha256'], 'HELPER_OUTPUT_CHANGED')
            outputs.append(raw)
        commands.append((row['arguments'], *outputs))
    actual_intents = {p.name[:-len('.intent.json')] for p in (directory / 'management').glob('*.intent.json')}
    require(actual_intents == stems, 'UNINDEXED_HELPER_RESPONSIBILITY')
    identity = receipt.get('container')
    require(type(identity) is dict and type(identity.get('id')) is str
            and re.fullmatch('[0-9a-f]{64}', identity['id']), 'CONTAINER_IDENTITY_MISSING')
    cid = identity['id']
    composition = ordinary(ROOT / c.relative_path(request['specification']['composition_path']))
    created = [x for x in commands if x[0] == native_container.arguments(request, directory, composition)]
    attached = [x for x in commands if x[0] == ['container', 'start', '--attach', cid]]
    removed = [x for x in commands if x[0] == ['container', 'rm', cid]]
    absent = [x for x in commands if x[0] == ['container', 'ls', '--all', '--no-trunc', '--filter',
                                           'id=' + cid, '--format', '{{.ID}}']]
    require(len(created) == len(attached) == len(removed) == len(absent) == 1,
            'CONTAINER_LIFECYCLE_PROOF_MISSING')
    require(created[0][1].decode('ascii').strip() == cid and attached[0][1:] == (stdout, stderr),
            'CAPTURE_NOT_BOUND_TO_HELPER')
    absent_ids = absent[0][1].decode('ascii').splitlines()
    require(all(re.fullmatch('[0-9a-f]{64}', x) for x in absent_ids) and cid not in absent_ids,
            'CONTAINER_ABSENCE_NOT_PROVEN')
    return len(commands)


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
    require(type(files) is list and 1 <= len(files) <= 32, 'INPUT_SET')
    expected = [{k: row[k] for k in ('path', 'bytes', 'sha256', 'language')} for row in files]
    require(expected == spec['inputs'], 'INPUT_SET')
    inventory = [{k: row[k] for k in ('path', 'bytes', 'sha256')} for row in expected]
    require(spec['project_inventory'] == inventory and spec['project_source_sha256'] == c.digest(c.encoded(inventory)),
            'SOURCE_INVENTORY')
    source_bytes = {}
    for row in files:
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
    require(set(coverage) == set(source_bytes) and len(coverage) == len(parsed['file_coverage']), 'COVERAGE_MISSING')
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
        'coverage_summary': {'input_files': len(source_bytes), 'dataset_files': len(dataset_files),
                             'case_denominator': len(cases), 'closure_complete': global_complete},
        'qualification': checked['qualification'], 'metrics': {'eligible': False, 'precision': None, 'recall': None},
        'platform_import': False, 'production_admission': False, 'source_execution': False, 'model_calls': 0,
        'notice': '仅M对显式原生工程job的参考对照；不是平台注册验收、盲审或独立专家真值。'
                  '未颁发可信独立审核或准确率；无候选不证明项目安全，候选不等于确认问题。'}
