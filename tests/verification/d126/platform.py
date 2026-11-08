"""D126真实项目I3显式接入：精确来源、正常收尾和新旧逐候选对照，不运行目标或AI。

仅由D126已计量协调器调用run(out)；本模块不另起Docker健康检查，也不放宽资源门。
"""
from pathlib import Path
import getpass
import json
import re
import subprocess
import sys
import time
import traceback
import urllib.error
import uuid
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests', 'tests/verification'):
    sys.path.insert(0, str(ROOT / part))

import psutil
from product_console.environment import Environment
from product_console.local_projects import ordinary
from product_console.store import Store
from product_console.security import contracts as c, task_records
from product_console.security.native_adapter import NativeAdapter
from product_console.security.native_candidate import load
from product_console.security.project_analysis import ProjectAnalysisViews
from product_console.security.projects import SecurityProjects
from product_console.security.tasks import manager_for
from verification.d108_platform import old_identity, wait
from verification.d115.acceptance import start_server, stop_server, ai_identity
from verification.d123.evidence import save_json
from verification.d126.prepare import HOME, REAL_WORKSPACE, LIMITS

REVISION = 'e0008-i3'
REVIEW_SHA = '986e5d88a2dfbfdd6f04ecee33bec171df0cec4e30c30d6f941baf5fa27ba6e9'
REVIEW = ROOT / 'runtime/d126/scope-review.json'
SCOPE_PATH = HOME / 'frozen-inputs.json'
ORACLES_PATH = HOME / 'grading-oracles.json'


class ResourceDeferred(RuntimeError):
    """尚未派发的资源不足单列，不把它写成效果失败或通过。"""


class OwnedDispatchUncertain(RuntimeError):
    """准确请求的提交或资源状态尚未闭合，不换key、不补成未执行或已释放。"""


def put(path, value):
    return save_json(path, value)


def ref(path):
    path = ordinary(Path(path)); raw = path.read_bytes()
    return {'path': path.relative_to(ROOT).as_posix(), 'bytes': len(raw), 'sha256': c.digest(raw)}


def check_ref(row):
    c.fields(row, {'path', 'bytes', 'sha256'})
    path = ordinary(ROOT / c.relative_path(row['path']))
    if ref(path) != row: raise ValueError('D126_PLATFORM_FROZEN_ORIGINAL_CHANGED:' + row['path'])
    return path


def owned_task_id(workspace, key):
    """和NativeTasks.admit共用的准确UUID5算法；派发前即可登记唯一责任对象。"""
    return 'st-' + uuid.uuid5(uuid.NAMESPACE_URL, workspace + ':native:' + key).hex


def owned_probe(manager, task_id, workspace, body, specification, *, admissions_drained=False):
    """只读数据库与原事件；缺索引、孤立材料、已提交任务和未知责任分别保留。"""
    proof = {'task_id': task_id, 'state': 'unknown', 'released': False, 'state_view': None}
    try:
        request = manager.indexed(task_id, allow_missing=True)
        directory = task_records.folder(ROOT, task_id)
        if request is None:
            if not directory.exists():
                proof.update(state='not_registered_no_material', released=admissions_drained,
                    notice='准确ID无数据库索引且无原件目录；本次只读未见创建，不声称执行过。')
            else:
                proof.update(state='not_committed_material_retained',
                    notice='有原件但无提交索引；不能当作已执行或已释放，保留责任。')
            return proof
        if (request.get('schema') != 'security-native-task-request/v1' or request.get('id') != task_id
                or request.get('workspace') != workspace or request.get('snapshot', {}).get('id') != body['snapshot_id']
                or request.get('plan_sha256') != body['expected_plan_sha256']
                or request.get('selection_sha256') != body['expected_selection_sha256']
                or request.get('specification') != specification
                or specification.get('engine_revision') != body['engine_revision']
                or specification.get('composition_sha256') != body['expected_composition_sha256']
                or specification.get('selected_rules') != body['selected_rules']):
            proof.update(state='committed_binding_unknown', notice='原索引存在但不是本次冻结输入/方法；不控制其他绑定。')
            return proof
        state = manager.detail(task_id)
        if state.get('id') != task_id or state.get('workspace') != workspace or state.get('index_state') != 'committed':
            raise ValueError('D126_OWNED_STATE_BINDING')
        # released沿生产原件判据，不仅信任终态文字或空列表的all(True)。
        proof.update(state='committed', state_view=state,
            request_sha256=c.digest(c.encoded(request)), released=task_records.released(directory, state))
    except BaseException as error:
        proof.update(state='unknown', error=type(error).__name__ + ':' + str(error), traceback=traceback.format_exc())
    return proof


def close_owned_tasks(manager, client, ownership, *, admissions_drained):
    """每个派发意图独立核收尾；一项读取失败不会跳过其余准确ID或把DB责任清空。"""
    proof_rows, stop_rows, errors = [], [], []
    for tid, intent in ownership.items():
        proof = owned_probe(manager, tid, intent['workspace'], intent['body'], intent['specification'],
            admissions_drained=admissions_drained)
        state = proof.get('state_view')
        if proof['state'] == 'committed' and state['status'] not in task_records.TERMINAL:
            try:
                reply = client.call('/tasks/' + tid + '/stop', {'schema': 'security-task-control/v1'},
                    key='d126-owned-cleanup-' + tid)
                stop_rows.append({'task_id': tid, 'request_saved': True, 'reply': reply})
            except BaseException as error:
                stop_rows.append({'task_id': tid, 'request_saved': False, 'error': type(error).__name__ + ':' + str(error)})
    # 不因一个未知原件使其余本轮线程失去join；也不接管准确绑定之外的其他任务。
    for tid in ownership:
        worker = manager.threads.get(tid)
        if worker is not None:
            try: worker.join(timeout=10)
            except BaseException as error: errors.append({'task_id': tid, 'error': type(error).__name__ + ':' + str(error)})
    for tid, intent in ownership.items():
        proof_rows.append(owned_probe(manager, tid, intent['workspace'], intent['body'], intent['specification'],
            admissions_drained=admissions_drained))
    threads_exited = not any(worker.is_alive() for worker in manager.threads.values())
    return {'admission_requests_drained': bool(admissions_drained), 'admission_intent_count': len(ownership),
        'owned_admission_proofs': proof_rows, 'owned_stop_requests': stop_rows, 'worker_join_errors': errors,
        'native_threads_exited': threads_exited,
        'native_resources_released': bool(admissions_drained) and threads_exited and not errors
            and all(row['released'] is True for row in proof_rows),
        'dispatched_task_count': sum(row['state'] == 'committed' for row in proof_rows)}


def dispatch_owned(client, manager, out, project_out, body, key, specification, approved, ownership, previous_ids):
    """仅一次POST；先耐久登记准确ID。丢响应只能按原ID只读回查，绝不补第二次POST。"""
    tid = owned_task_id(REAL_WORKSPACE, key)
    if tid in ownership: raise ValueError('D126_OWNED_DUPLICATE_ADMISSION')
    intent = {'task_id': tid, 'snapshot_id': body['snapshot_id'], 'key': key, 'body': body,
        'specification': specification, 'workspace': REAL_WORKSPACE, 'post_called': False,
        'composition_sha256': approved['composition_sha256']}
    ownership[tid] = intent
    # 计量器在HTTP可能启动线程之前就能找到目录；这是派发意图，不谎称已经提交或执行。
    put(out / ('dispatched-task-' + tid + '.json'), {'task_id': tid, 'snapshot_id': body['snapshot_id'],
        'new_task': tid not in previous_ids, 'composition_sha256': approved['composition_sha256'],
        'admission_intent_before_POST': True, 'not_execution_confirmation': True})
    put(project_out / 'admission-intent.json', {k: v for k, v in intent.items() if k != 'post_called'})
    intent['post_called'] = True
    response = None; dispatch_error = None
    try:
        response = client.call('/tasks', body, key=key)
    except BaseException as error:
        dispatch_error = {'type': type(error).__name__, 'message': str(error), 'traceback': traceback.format_exc()}
        if isinstance(error, urllib.error.HTTPError):
            dispatch_error.update(http_status=error.code, response_body=error.read().decode('utf8', errors='replace'))
        put(project_out / 'dispatch-response-failure.json', dispatch_error)
    proof = owned_probe(manager, tid, REAL_WORKSPACE, body, specification)
    intent['probe'] = proof
    put(project_out / 'admission-readback.json', {'proof': proof, 'response_lost': dispatch_error is not None,
        'additional_POSTs': 0, 'response': response})
    if response is not None and response.get('id') != tid:
        raise OwnedDispatchUncertain('D126_UNEXPECTED_TASK_ID_NO_FOLLOWUP_DISPATCH')
    if proof['state'] != 'committed':
        raise OwnedDispatchUncertain('D126_EXACT_ADMISSION_' + proof['state'])
    return proof['state_view']


def write_junit(path, checks, errors):
    """主断言和未完成异常均进入本组JUnit，不能用此前通过项遮住后续失败。"""
    names = [row['name'] for row in checks]
    if len(names) != len(set(names)): raise ValueError('D126_PLATFORM_DUPLICATE_CHECK')
    suite = ET.Element('testsuite', name='D126-I3-real-project-platform', tests=str(len(checks) + len(errors)),
        failures=str(sum(not row['ok'] for row in checks)), errors=str(len(errors)))
    for row in checks:
        item = ET.SubElement(suite, 'testcase', name=row['name'])
        if not row['ok']: ET.SubElement(item, 'failure').text = str(row.get('detail'))
    for number, error in enumerate(errors, 1):
        item = ET.SubElement(suite, 'testcase', name='execution-error-%02d-%s' % (number, error['phase']))
        ET.SubElement(item, 'error', type=error['type']).text = error['message']
    with Path(path).open('xb') as stream: stream.write(ET.tostring(suite, encoding='utf-8', xml_declaration=True))


def material_plan(scope):
    """预期只取执行前的只读审阅，不能从本次输出倒推或临时调低。"""
    raw = REVIEW.read_bytes()
    if c.digest(raw) != REVIEW_SHA: raise ValueError('D126_REAL_REVIEW_CHANGED')
    review = json.loads(raw)
    grading_path = ORACLES_PATH; grading = json.loads(grading_path.read_bytes())
    if (grading.get('schema') != 'd126-grading-oracles/1' or grading.get('frozen_before_execution') is not True
            or grading.get('proposal_sha256') != REVIEW_SHA
            or grading.get('original_scope_sha256') != c.digest(SCOPE_PATH.read_bytes())):
        raise ValueError('D126_PLATFORM_GRADING_NOT_FROZEN')
    if review['source']['manifest_sha256'] != scope['E_manifest_ref']['sha256']:
        raise ValueError('D126_REAL_REVIEW_NOT_SAME_I3')
    proposed = {row['snapshot']: row for row in grading['real_projects']}
    rows = []
    for source in scope['real_sources']:
        request = json.loads(check_ref(source['request_ref']).read_bytes())
        check_ref(source['result_ref'])
        if (request['id'] != source['task_id'] or request['snapshot']['id'] != source['snapshot_id']
                or request['workspace'] != REAL_WORKSPACE or request['specification']['inputs'] != source['inputs']):
            raise ValueError('D126_REAL_SOURCE_BINDING')
        case = proposed[source['snapshot_id']]
        entries = {r['path']: r for r in source['inputs']}
        # 此前已用于开发的项目不标成holdout；每个oracle锚定准确源码SHA及原行。
        anchors = case.get('proposed_new_positives', []) + case.get('proposed_no_path_observations', [])
        anchors += case.get('explicit_gap_review', [])
        for anchor in anchors:
            entry = entries.get(anchor['path'])
            if entry is None: raise ValueError('D126_REAL_ORACLE_SOURCE_MISSING')
            raw_source = ordinary(task_records.folder(ROOT, source['task_id']) / 'job/source' / anchor['path']).read_bytes()
            if len(raw_source) != entry['bytes'] or c.digest(raw_source) != entry['sha256']:
                raise ValueError('D126_REAL_ORACLE_BYTES_CHANGED')
            end = anchor.get('line', anchor.get('line_range', [0, 0])[-1])
            if type(end) is not int or not 1 <= end <= len(raw_source.splitlines()):
                raise ValueError('D126_REAL_ORACLE_LINE_OUT_OF_SOURCE')
        rows.append({'source': source, 'review': case,
            'snapshot': request['snapshot'], 'original_request': request,
            'oracle_sources': [{k: entries[p][k] for k in ('path', 'bytes', 'sha256', 'language')}
                               for p in sorted({a['path'] for a in anchors})]})
    return {'schema': 'd126-real-project-effect-plan/1', 'review_ref': ref(REVIEW), 'grading_ref': ref(grading_path), 'rows': rows,
        'independent_holdout': False, 'security_confirmation': False, 'source_execution': False,
        'model_calls': 0, 'notice': '只验固定源码与本包四机制；既有开发项目及条件候选不是独立真值。'}


def candidate_key(row):
    """比较准确规则、文件、接收行与来源token；不同来源不靠相同标题合并。"""
    return (row['rule_id'], row['source']['path'], row['source']['sha256'], row['start']['line'], row.get('source_token'))


def candidate_summary(row):
    return {'id': row['id'], 'rule_id': row['rule_id'], 'path': row['source']['path'],
        'line': row['start']['line'], 'file_sha256': row['source']['sha256'],
        'source_token': row.get('source_token'), 'input_location': row.get('input_location'),
        'sink_model': row.get('sink_model'), 'raw_ref': row.get('raw_ref'),
        'evidence_state': row.get('evidence', {}).get('state'),
        'gaps': row.get('evidence', {}).get('gaps', [])}


def comparison(old, new, selected_rules, models):
    """范围变更与未观测分别列出，绝不把旧候选消失自动写成已修复。"""
    previous = {candidate_key(row): row for row in old['observations']}
    current = {candidate_key(row): row for row in new['observations']}
    if len(previous) != len(old['observations']) or len(current) != len(new['observations']):
        raise ValueError('D126_COMPARISON_KEY_COLLISION')
    target_patterns = [(row['match'], target) for row in models['models'] for target in row['targets']]
    def registered(target):
        return type(target) is str and any(target == value or kind == 'prefix' and target.startswith(value + '.')
                                          for kind, value in target_patterns)
    rows = []
    for key, row in previous.items():
        other = current.get(key)
        if other:
            status = 'retained_exact_mechanism_location_source'
        elif row['rule_id'] not in selected_rules:
            status = 'out_of_current_pack'
        elif not registered((row.get('sink_model') or {}).get('target')):
            status = 'same_rule_api_not_modelled_in_current_pack'
        else:
            status = 'not_observed_in_new_scope_not_a_fix'
        rows.append({'status': status, 'old': candidate_summary(row),
                     'new': candidate_summary(other) if other else None, 'automatic_issue_closure': False})
    rows.extend({'status': 'new_exact_observation', 'old': None, 'new': candidate_summary(row),
                 'automatic_issue_closure': False} for key, row in current.items() if key not in previous)
    return {'schema': 'd126-i3-candidate-comparison/1',
        'old_method': {k: old[k] for k in ('rule_pack', 'composition_sha256', 'rule_pack_sha256', 'model_pack_sha256')},
        'new_method': {k: new[k] for k in ('rule_pack', 'composition_sha256', 'rule_pack_sha256', 'model_pack_sha256')},
        'rows': rows, 'old_observations': len(previous), 'new_observations': len(current),
        'not_a_repair_verdict': True, 'independent_evaluation': False}


def precise_match_gap(gap, call, wanted, raw):
    """只接受这条固定链上的真实match调用缺口，不借同范围console或任意partial补过。"""
    begin, end = wanted['line_range']; span = gap.get('span'); call_span = call.get('span') if type(call) is dict else None
    if not (gap.get('path') == wanted['path'] and type(span) is dict and type(call_span) is dict
            and call.get('path') == wanted['path'] and begin <= span['start_line'] <= end
            and call_span['start_line'] == span['start_line'] and call.get('resolution') == 'unknown'
            and gap.get('kind') in ('unresolved_call', 'syntax_or_model', 'binding_ambiguity')):
        return False
    start, finish = call_span.get('start_byte'), call_span.get('end_byte')
    return (type(start) is int and type(finish) is int and 0 <= start <= finish <= len(raw)
            and re.search(rb'\.\s*match\s*\(', raw[start:finish]) is not None)


def effect_checks(result, review):
    """冻结正例/近似负例/缺口逐条对照；所有定位由原适配器先核真实字节。"""
    observations = result['observations']; checks = []
    def add(name, okay, details): checks.append({'name': name, 'ok': bool(okay), 'detail': details})
    for wanted in review.get('proposed_new_positives', []):
        matches = [(i, row) for i, row in enumerate(observations) if row['rule_id'] == wanted['rule']
            and row['source']['path'] == wanted['path'] and row['start']['line'] == wanted['line']
            and (row.get('sink_model') or {}).get('target') == wanted['sink_model_target']]
        # 来源行、接收点与有条件witness同时成立，不用同文件其他候选补计。
        exact = [(i, row) for i, row in matches if row.get('source_token') and row.get('input_location')
            and row['input_location']['path'] == wanted['input_path']
            and row['input_location']['start']['line'] == wanted['input_line']
            and row.get('evidence', {}).get('paths')
            and (wanted['rule'] != 'native.path' or 'file_path_containment_not_proven' in row['evidence'].get('gaps', []))]
        add('positive_' + wanted['rule'] + '_' + str(wanted['line']), bool(exact),
            {'expected': wanted, 'candidate_ids': [r['id'] for _, r in exact],
             'pointers': ['/observations/' + str(i) for i, _ in exact]})
    for wanted in review.get('proposed_no_path_observations', []):
        matches = [row['id'] for row in observations if row['rule_id'] == 'native.path'
                   and row['source']['path'] == wanted['path'] and row['start']['line'] == wanted['line']]
        add('constant_path_not_source_' + wanted['path'] + '_' + str(wanted['line']), not matches,
            {'expected': wanted, 'unexpected_candidate_ids': matches,
             'notice': '仅当前已建模接收点的边界对照，不表示文件或项目安全。'})
    analysis = result['project_analysis']; calls = {row['id']: row for row in analysis['calls']}
    for wanted in review.get('explicit_gap_review', []):
        begin, end = wanted['line_range']
        original = ordinary(task_records.folder(ROOT, review['previous_task']) / 'job/source' / wanted['path']).read_bytes()
        candidates = [row for row in observations if row['rule_id'] == 'native.command'
            and row['source']['path'] == wanted['path'] and begin <= row['start']['line'] <= end
            and row.get('source_token') and row.get('evidence', {}).get('paths')]
        gaps = []
        for index, gap in enumerate(analysis['gaps']):
            call = calls.get(gap.get('call_id'))
            if precise_match_gap(gap, call, wanted, original):
                gaps.append({'id': gap['id'], 'pointer': '/project_analysis/gaps/' + str(index),
                             'call_id': gap['call_id'], 'reason': gap['reason']})
        add('precise_call_gap_or_actual_source_path_' + str(begin), bool(candidates or gaps),
            {'expected': wanted, 'candidate_ids': [r['id'] for r in candidates], 'actual_gaps': gaps,
             'generic_partial_not_accepted': True})
    return checks


def verify_task(client, manager, projects, task_id, source, specification):
    """同范围接续也重新读工件和原stdout，旧标签或cached response不替代闭合证据。"""
    analysis, request, state = ProjectAnalysisViews(manager, projects).load(source['snapshot_id'], task_id)
    if request['specification'] != specification or specification['inputs'] != source['inputs']:
        raise ValueError('D126_PLATFORM_TASK_INPUT_OR_METHOD_CHANGED')
    directory = task_records.folder(ROOT, task_id)
    for name, expected in state['artifacts'].items():
        path = ordinary(directory / c.relative_path(name))
        raw = path.read_bytes()
        if len(raw) != expected['bytes'] or c.digest(raw) != expected['sha256']:
            raise ValueError('D126_PLATFORM_TASK_ARTIFACT_CHANGED:' + name)
    result = client.call('/tasks/' + task_id + '/artifacts/result.json')
    # 新旧输入全集精确相同；合法0字节包文件也保留，不只检查出现候选的文件。
    old_directory = task_records.folder(ROOT, source['task_id'])
    for entry in source['inputs']:
        old_raw = ordinary(old_directory / 'job/source' / c.relative_path(entry['path'])).read_bytes()
        new_raw = ordinary(directory / 'job/source' / c.relative_path(entry['path'])).read_bytes()
        if (len(new_raw) != entry['bytes'] or c.digest(new_raw) != entry['sha256'] or old_raw != new_raw):
            raise ValueError('D126_PLATFORM_SOURCE_BYTES_CHANGED')
    parsed = NativeAdapter().parse({'stdout': (directory / 'stdout.json').read_bytes(), 'request': request,
        'reader': lambda entry: ordinary(directory / 'job/source' / c.relative_path(entry['path'])).read_bytes()})
    if any(result.get(key) != value for key, value in parsed.items()): raise ValueError('D126_PLATFORM_NORMALIZED_CHANGED')
    receipt = json.loads((directory / 'container-receipt.json').read_bytes())
    if (any(receipt.get(key) is not True for key in ('create_intent', 'container_exit_observed', 'container_removed',
            'helpers_exit_confirmed', 'exit_confirmed', 'capture_complete')) or receipt.get('exit_code') != 0
            or receipt.get('error') is not None or receipt.get('stop_reason') is not None):
        raise ValueError('D126_PLATFORM_RESOURCE_NOT_RELEASED')
    abi_rows = [json.loads(line.removeprefix('NATIVE_I3_ABI ')) for line in
                (directory / 'stderr.log').read_text('utf8').splitlines() if line.startswith('NATIVE_I3_ABI ')]
    if len(abi_rows) != 1: raise ValueError('D126_PLATFORM_EXACT_ABI_MISSING')
    abi = abi_rows[0]
    required = {'schema': 'security-native-i3-abi/1', 'python': [3, 12, 16], 'platform': 'linux',
        'tree_sitter': '0.25.2', 'javascript_grammar': '0.25.0', 'grammar_abi': 15,
        'binding_min_abi': 13, 'binding_max_abi': 15, 'composition_sha256': specification['composition_sha256'], 'status': 'passed'}
    if any(abi.get(k) != v for k, v in required.items()) or abi.get('machine') not in ('AMD64', 'x86_64'):
        raise ValueError('D126_PLATFORM_ABI_CHANGED')
    return analysis, request, state, result, receipt, abi


def verify_findings(client, snapshot_id, task_id, result, state):
    """正式问题列表逐原观察闭合；旧候选或组数不能替代当前任务的真实证据。"""
    prefix = '/projects/' + snapshot_id + '/findings?run=' + task_id + '&engine=native-sast'
    listing = client.call(prefix + '&page=0'); items = list(listing['items']); page = 1
    while len(items) < listing['total']:
        extra = client.call(prefix + '&page=' + str(page))
        if extra['total'] != listing['total'] or not extra['items']:
            raise ValueError('D126_FINDINGS_PAGINATION_CHANGED')
        items.extend(extra['items']); page += 1
    if len(items) != listing['total'] or len({row['id'] for row in items}) != len(items):
        raise ValueError('D126_FINDINGS_GROUPS_DUPLICATED_OR_MISSING')
    current = next((row for row in listing['runs'] if row['id'] == task_id), None)
    if (not current or current.get('usable') is not True
            or current.get('observation_count') != len(result['observations'])
            or listing['occurrence_total'] != len(result['observations'])):
        raise ValueError('D126_FINDINGS_CURRENT_RUN_UNUSABLE_OR_COUNT_CHANGED')
    expected = {'/observations/' + str(i): row for i, row in enumerate(result['observations'])}
    seen = {}; evidence = []
    for item in items:
        detail = client.call('/projects/' + snapshot_id + '/findings/' + item['id'])
        occurrences = [row for row in detail['occurrences'] if row['task_id'] == task_id]
        for occurrence in occurrences:
            pointer = occurrence['result_ref']['pointer']; original = expected.get(pointer)
            if (original is None or pointer in seen or occurrence['result_ref']['sha256'] != state['artifacts']['result.json']['sha256']
                    or occurrence['code'] != original['rule_id'] or occurrence['source'] != original['source']
                    or occurrence['start'] != original['start'] or occurrence['end'] != original['end']
                    or occurrence['original_details']['sink_model'] != original['sink_model']
                    or occurrence['input_location'] != original['input_location']
                    or occurrence['native_evidence'] != original['evidence']
                    or occurrence['source_evidence'].get('available') is not True):
                raise ValueError('D126_FINDINGS_ORIGINAL_OR_LOCATION_NOT_CLOSED')
            # 用公开来源下载路径再次核原字节；文本预览、摘要文字不是来源文件的替代品。
            raw = client.call('/projects/' + snapshot_id + '/findings/' + item['id'] + '/occurrences/' + occurrence['id'] + '/source', raw=True)
            if c.digest(raw) != original['source']['sha256'] or len(raw) != original['source']['bytes']:
                raise ValueError('D126_FINDINGS_SOURCE_BYTES_CHANGED')
            seen[pointer] = occurrence['id']
            evidence.append({'issue_id': item['id'], 'occurrence_id': occurrence['id'], 'pointer': pointer,
                'result_ref': occurrence['result_ref'], 'raw_ref': occurrence['raw_ref'],
                'source': occurrence['source'], 'source_download_rechecked': True,
                'runtime_trace': occurrence['native_evidence']['runtime_trace']})
    if set(seen) != set(expected): raise ValueError('D126_FINDINGS_ORIGINAL_OBSERVATIONS_MISSING')
    return {'schema': 'd126-i3-findings-evidence-check/1', 'listing': listing, 'items': items,
        'evidence': evidence, 'task_id': task_id, 'source_bytes_rechecked': True,
        'not_a_security_confirmation': True}


def record_check(out, checks, name, okay, detail=None):
    """每条判断先保留原false及原依据；是否中断由下面两种明确入口分别负责。"""
    row = {'name': name, 'ok': bool(okay), 'detail': detail}; checks.append(row)
    put(Path(out) / ('check-%03d.json' % len(checks)), row)
    return row


def fatal_check(out, checks, name, okay, detail=None):
    """身份、协议、预算和资源门仍立即停止；不能借效果采集路径绕开。"""
    row = record_check(out, checks, name, okay, detail)
    if not row['ok']:
        if name.startswith('memory_'): raise ResourceDeferred(name)
        raise AssertionError(name)
    return row


def record_effects(out, checks, snapshot_id, effects):
    """只收集已完成且原件/资源门通过项目的效果判断；失败保留，独立项目继续。"""
    return [record_check(out, checks, snapshot_id + '_' + row['name'], row['ok'], row['detail']) for row in effects]


def acceptance_passed(flow_completed, checks, errors, cleanup, *, platform_started):
    """流程走到底不等于通过；任一效果false、异常或未闭合收尾都使整组不通过。"""
    platform = cleanup.get('platform') if type(cleanup.get('platform')) is dict else {}
    released = (not platform_started or (cleanup.get('native_threads_exited') is True
        and cleanup.get('native_resources_released') is True
        and platform.get('platform_thread_exited') is True and platform.get('requests_drained') is True
        and platform.get('listener_closed') is True))
    # 仅核本轮自启DB的停止回执；原本运行且未由本轮接管的DB没有database键，不要求停它。
    database = cleanup.get('database')
    database_released = 'database' not in cleanup or (type(database) is dict and database.get('ok') is True
        and database.get('data_preserved') is True and database.get('state') == 'stopped')
    return bool(flow_completed and not errors and all(row['ok'] is True for row in checks)
        and released and database_released)


def run(out):
    """由已计量独立协调进程调用；out必须是新的本轮子目录，失败原件不覆盖。"""
    out = Path(out); out.mkdir(parents=True, exist_ok=False)
    env = Environment(ROOT); started = False; server = thread = None
    checks, errors, ids, new_ids, reused_ids, rows = [], [], [], [], [], []
    ownership = {}
    cleanup = {}; passed = False; flow_completed = False; phase = 'freeze'
    old_stderr = sys.stderr; log = (out / 'service.stderr.log').open('x', encoding='utf8')
    def check(name, okay, detail=None):
        return fatal_check(out, checks, name, okay, detail)
    try:
        sys.stderr = log
        scope_raw = SCOPE_PATH.read_bytes(); scope = json.loads(scope_raw)
        if scope['schema'] != 'd126-i3-frozen-inputs/1' or scope['budget'] != LIMITS:
            raise ValueError('D126_PLATFORM_SCOPE_CHANGED')
        plan = material_plan(scope); put(out / 'real-effects-frozen.json', plan)
        check('memory_before_platform_original_4GiB', psutil.virtual_memory().available >= 4294967296,
              {'available_bytes': psutil.virtual_memory().available, 'minimum_bytes': 4294967296})
        installed_raw = check_ref(scope['default_installation_ref']).read_bytes()
        install, composition_dir, rules, models = load(ROOT, REVISION)
        approved = next(group['candidate'] for group in scope['groups'] if group['stratum'] == 'strict')
        check('exact_I3_registered_candidate', all(install.get(k) == v for k, v in approved.items()))
        if env.status()['state'] != 'running': put(out / 'database-start.json', env.start()); started = True
        normal = Store.from_root(ROOT, getpass.getuser()); normal_before = old_identity(normal)
        ai_before = ai_identity(normal)
        store = Store(normal.connection, REAL_WORKSPACE, getpass.getuser()); server, thread, client = start_server(store)
        projects = SecurityProjects(ROOT, store); manager = manager_for(server)
        # 旧任务和源码的保护清单单列；本工作区允许追加本轮3任务，不能误要求整个工作区总量不变。
        previous = old_identity(store); put(out / 'old-workspace-originals.json', previous)
        for item in plan['rows']:
            source, review = item['source'], item['review']
            sid, label = source['snapshot_id'], source['task_id']; phase = sid
            project_out = out / sid; project_out.mkdir()
            default = client.call('/projects/' + sid + '/native-readiness')
            check('default_still_D112_' + sid, default['selection']['specification']['rule_pack'] == 'native-source/0.2.0-rc1')
            task_ids_before = {r['id'] for r in client.call('/tasks')['items']}
            ready = client.call('/projects/' + sid + '/native-selection',
                {'schema': 'security-native-select-request/v2', 'engine_revision': REVISION, 'selected_rules': None})
            put(project_out / 'I3-selection.json', ready)
            check('explicit_I3_ready_' + sid, ready['ready'] and ready['selection']['specification']['rule_pack'] == approved['rule_pack'])
            check('selection_no_dispatch_' + sid, {r['id'] for r in client.call('/tasks')['items']} == task_ids_before)
            spec = ready['selection']['specification']
            check('exact_source_set_' + sid, spec['inputs'] == source['inputs'])
            body = {'schema': 'security-native-run-request/v2', 'snapshot_id': sid, 'engine_revision': REVISION,
                'expected_plan_sha256': ready['expected_plan_sha256'], 'expected_selection_sha256': ready['expected_selection_sha256'],
                'expected_composition_sha256': approved['composition_sha256'], 'selected_rules': spec['selected_rules'],
                'engines': ['native-sast'], 'local_confirmed': True}
            key = 'd126-i3-real-' + c.digest(c.encoded(body))
            marker = HOME / 'platform-admissions' / (sid + '-' + approved['composition_sha256'] + '.json')
            marker.parent.mkdir(parents=True, exist_ok=True)
            saved = {'body': body, 'key': key}
            if marker.exists():
                if json.loads(marker.read_bytes()) != saved: raise ValueError('D126_PLATFORM_ADMISSION_CHANGED')
            else: put(marker, saved)
            check('memory_before_admission_' + sid, psutil.virtual_memory().available >= 4294967296,
                {'available_bytes': psutil.virtual_memory().available, 'minimum_bytes': 4294967296})
            task = dispatch_owned(client, manager, out, project_out, body, key, spec, approved, ownership, task_ids_before)
            tid = task['id']; ids.append(tid)
            if tid not in task_ids_before: new_ids.append(tid)
            else: reused_ids.append(tid)
            put(project_out / 'admission.json', {'task_id': tid, 'key': key, 'body': body, 'new_task': tid in new_ids})
            check('stable_exact_ID_single_POST_' + sid, tid == owned_task_id(REAL_WORKSPACE, key))
            state = wait(client, tid); put(project_out / 'task-state.json', state)
            check('actual_completed_' + sid, state['status'] == 'completed', state.get('error'))
            analysis, request, state, result, receipt, abi = verify_task(client, manager, projects, tid, source, spec)
            put(project_out / 'result-ref.json', ref(task_records.folder(ROOT, tid) / 'result.json'))
            put(project_out / 'cleanup-receipt.json', receipt); put(project_out / 'actual-ABI.json', abi)
            check('every_original_input_processed_' + sid, len(result['file_coverage']) == len(source['inputs'])
                and not any(row['state'] in ('failed', 'not_run') for row in result['file_coverage']), result['file_coverage'])
            check('rule_model_composition_bound_' + sid, all(result[k] == approved[k] for k in
                ('composition_sha256', 'rule_pack_sha256', 'model_pack_sha256')))
            old = json.loads(check_ref(source['result_ref']).read_bytes())
            difference = comparison(old, result, spec['selected_rules'], models); put(project_out / 'candidate-comparison.json', difference)
            # 保存全部具体差异后再判断，让E拿到真实路径/模型/缺口，而不是只有失败计数。
            effects = effect_checks(result, review); put(project_out / 'effect-checks.json', effects)
            record_effects(out, checks, sid, effects)
            view = client.call('/projects/' + sid + '/engine-integration?run=' + tid)
            put(project_out / 'integration-view.json', view)
            check('exact_I3_platform_projection_' + sid, view['available'] and view['task_id'] == tid
                and view['basis']['composition_sha256'] == approved['composition_sha256']
                and view['method']['engine_revision'] == REVISION)
            findings = verify_findings(client, sid, tid, result, state)
            put(project_out / 'findings-evidence.json', findings)
            check('actual_issue_list_and_every_original_evidence_' + sid, True,
                {'groups': len(findings['items']), 'observations': len(findings['evidence']),
                 'artifact': ref(project_out / 'findings-evidence.json')})
            rows.append({'snapshot_id': sid, 'task_id': tid, 'project_name': item['snapshot']['name'],
                'result_sha256': state['artifacts']['result.json']['sha256'], 'candidate_count': len(result['observations']),
                'analysis_id': analysis['id'], 'coverage': analysis['coverage'], 'comparison': ref(project_out / 'candidate-comparison.json')})
        phase = 'browser'
        put(out / 'browser-target.json', {'origin': server.origin, 'rows': rows, 'revision': REVISION, 'workspace': REAL_WORKSPACE,
            'composition_sha256': approved['composition_sha256'], 'rule_pack': approved['rule_pack']})
        task_ids_before_browser = {r['id'] for r in client.call('/tasks')['items']}
        with (out / 'browser.stdout').open('xb') as stdout, (out / 'browser.stderr').open('xb') as stderr:
            browser = subprocess.run(['node', str(ROOT / 'tests/verification/d126/browser.mjs'), str(out)], cwd=ROOT,
                # 三个完整项目的只读页面会逐份核原件；等待预算与引擎单文件5秒判据分开。
                stdout=stdout, stderr=stderr, timeout=360, creationflags=subprocess.CREATE_NO_WINDOW)
        observed = json.loads((out / 'browser-result.json').read_bytes())
        check('actual_I3_browser_flow', browser.returncode == 0 and observed['ok'], observed)
        check('browser_no_new_analysis', task_ids_before_browser == {r['id'] for r in client.call('/tasks')['items']})
        check('old_default_installation_unchanged', (ROOT / 'runtime/security/native-engine/v1/installation.json').read_bytes() == installed_raw)
        for original in previous['files']:
            check_ref(original)
        check('old_task_original_files_unchanged', True, len(previous['files']))
        check('normal_workspace_history_unchanged', old_identity(normal) == normal_before)
        check('all_AI_records_unchanged', ai_identity(normal) == ai_before)
        check('frozen_scope_unchanged', SCOPE_PATH.read_bytes() == scope_raw)
        flow_completed = True
    except BaseException as error:
        failure = {'traceback': traceback.format_exc(), 'phase': phase, 'source_execution': False, 'model_calls': 0}
        if isinstance(error, urllib.error.HTTPError):
            failure.update(http_status=error.code, response_body=error.read().decode('utf8', errors='replace'))
        put(out / 'failure.json', failure)
        errors.append({'phase': phase, 'type': type(error).__name__, 'message': str(error)})
    finally:
        if server:
            # 先有界排空在途HTTP提交，再判断“准确ID不存在”；响应丢失不等于事务已结束。
            try:
                manager = manager_for(server)
                cleanup.update(close_owned_tasks(manager, client, ownership, admissions_drained=server.drain(timeout=15)))
            except BaseException as error:
                cleanup['error'] = traceback.format_exc(); passed = False
                errors.append({'phase': 'platform_cleanup', 'type': type(error).__name__, 'message': str(error)})
            finally:
                try: cleanup['platform'] = stop_server(server, thread)
                except BaseException as error:
                    cleanup['platform_error'] = traceback.format_exc(); passed = False
                    errors.append({'phase': 'platform_server_cleanup', 'type': type(error).__name__, 'message': str(error)})
        can_stop_database = not server or (cleanup.get('native_threads_exited') is True
            and cleanup.get('native_resources_released') is True and cleanup.get('platform', {}).get('requests_drained') is True)
        if started and can_stop_database:
            try: cleanup['database'] = env.stop()
            except BaseException as error:
                cleanup['database_error'] = traceback.format_exc(); passed = False
                errors.append({'phase': 'database_cleanup', 'type': type(error).__name__, 'message': str(error)})
        elif started:
            cleanup['database'] = {'state': 'retained_for_unresolved_native_responsibility', 'data_preserved': True,
                                   'ok': False, 'notice': '提交、原件或退出责任未闭合，不先停DB切断记账；由协调器核清。'}
        passed = acceptance_passed(flow_completed, checks, errors, cleanup, platform_started=server is not None)
        put(out / 'cleanup.json', cleanup); sys.stderr = old_stderr; log.close()
        result = {'schema': 'd126-i3-real-platform-acceptance/1', 'passed': passed,
            'status': 'passed' if passed else ('blocked_resource' if any(e['type'] == 'ResourceDeferred' for e in errors) else 'failed'),
            'checks': checks, 'errors': errors, 'task_ids': ids, 'new_task_ids': new_ids, 'reused_task_ids': reused_ids,
            'admission_intent_task_ids': list(ownership),
            'rows': rows, 'cleanup': cleanup, 'source_execution': False, 'model_calls': 0,
            'independent_holdout': False, 'production_admission': False, 'special_cancel_or_restart_run': False}
        put(out / 'result.json', result); write_junit(out / 'junit.xml', checks, errors)
    print(json.dumps({'passed': passed, 'result': str(out / 'result.json')}, ensure_ascii=False), flush=True)
    return 0 if passed else 1


if __name__ == '__main__':
    if '--self-test' in sys.argv:
        # 只运行本模块纯投影工程例；不调用run、不启动平台或真实分析。
        import unittest
        from copy import deepcopy

        class PlatformEngineering(unittest.TestCase):
            def setUp(self):
                self.row = {'id': 'candidate-one', 'rule_id': 'native.path',
                    'source': {'path': 'sample.py', 'sha256': 'a' * 64}, 'start': {'line': 3},
                    'source_token': 'source-one', 'sink_model': {'target': 'builtin.open'},
                    'input_location': {'path': 'sample.py', 'start': {'line': 2}},
                    'evidence': {'state': 'partial_static', 'gaps': ['file_path_containment_not_proven'], 'paths': [[{}]]}}
                self.old = {'rule_pack': 'engineering-old/1', 'composition_sha256': 'b' * 64,
                    'rule_pack_sha256': 'c' * 64, 'model_pack_sha256': 'd' * 64, 'observations': [deepcopy(self.row)]}
                self.new = deepcopy(self.old); self.new['rule_pack'] = 'engineering-new/1'
                self.models = {'models': [{'match': 'exact', 'targets': ['builtin.open']}]}

            def compare(self): return comparison(self.old, self.new, ['native.path'], self.models)

            def positive(self):
                result = {'observations': [self.row], 'project_analysis': {'calls': [], 'gaps': []}}
                review = {'proposed_new_positives': [{'rule': 'native.path', 'path': 'sample.py', 'line': 3,
                    'input_path': 'sample.py', 'input_line': 2, 'sink_model_target': 'builtin.open'}]}
                return effect_checks(result, review)[0]

            def test_exact_location_source_retained(self):
                self.assertEqual(self.compare()['rows'][0]['status'], 'retained_exact_mechanism_location_source')

            def test_out_of_pack_not_repaired(self):
                self.old['observations'][0]['rule_id'] = 'native.nosql'; self.new['observations'] = []
                row = self.compare()['rows'][0]
                self.assertEqual(row['status'], 'out_of_current_pack'); self.assertFalse(row['automatic_issue_closure'])

            def test_same_rule_unregistered_api_not_clean(self):
                self.old['observations'][0]['sink_model']['target'] = 'unmodelled.open'; self.new['observations'] = []
                self.assertEqual(self.compare()['rows'][0]['status'], 'same_rule_api_not_modelled_in_current_pack')

            def test_same_rule_registered_but_missing_not_fix(self):
                self.new['observations'] = []
                self.assertEqual(self.compare()['rows'][0]['status'], 'not_observed_in_new_scope_not_a_fix')

            def test_changed_token_not_merged(self):
                self.new['observations'][0]['source_token'] = 'different-source'
                self.assertEqual(len(self.compare()['rows']), 2)

            def test_changed_source_bytes_not_merged(self):
                self.new['observations'][0]['source']['sha256'] = 'e' * 64
                self.assertEqual(len(self.compare()['rows']), 2)

            def test_duplicate_comparison_keys_rejected(self):
                self.new['observations'].append(deepcopy(self.row))
                with self.assertRaises(ValueError): self.compare()

            def test_prefix_model_needs_identifier_boundary(self):
                self.models = {'models': [{'match': 'prefix', 'targets': ['builtin.op']}]}; self.new['observations'] = []
                self.assertEqual(self.compare()['rows'][0]['status'], 'same_rule_api_not_modelled_in_current_pack')

            def test_positive_keeps_witness_and_gap(self):
                self.assertTrue(self.positive()['ok'])

            def test_positive_wrong_input_not_accepted(self):
                self.row['input_location']['start']['line'] = 1
                self.assertFalse(self.positive()['ok'])

            def test_positive_without_witness_not_accepted(self):
                self.row['evidence']['paths'] = []
                self.assertFalse(self.positive()['ok'])

            def test_path_without_containment_gap_not_accepted(self):
                self.row['evidence']['gaps'] = []
                self.assertFalse(self.positive()['ok'])

            def finding_material(self):
                raw = b'safe_source = 1\n'; original = deepcopy(self.row)
                original['source'] = {'path': 'sample.py', 'bytes': len(raw), 'sha256': c.digest(raw)}
                original['end'] = {'line': 3}; original['evidence']['runtime_trace'] = False
                occurrence = {'task_id': 'task-one', 'id': 'occ-one', 'result_ref': {'pointer': '/observations/0', 'sha256': 'f' * 64},
                    'raw_ref': {'pointer': '/rule_result/observations/0'}, 'code': original['rule_id'],
                    'source': original['source'], 'start': original['start'], 'end': original['end'],
                    'original_details': {'sink_model': original['sink_model']}, 'input_location': original['input_location'],
                    'native_evidence': original['evidence'], 'source_evidence': {'available': True}}
                listing = {'items': [{'id': 'issue-one'}], 'total': 1, 'occurrence_total': 1,
                    'runs': [{'id': 'task-one', 'usable': True, 'observation_count': 1}]}
                urls = {'/projects/snapshot/findings?run=task-one&engine=native-sast&page=0': listing,
                    '/projects/snapshot/findings/issue-one': {'occurrences': [occurrence]},
                    '/projects/snapshot/findings/issue-one/occurrences/occ-one/source': raw}
                class Reader:
                    def call(self, path, raw=False): return urls[path]
                return Reader(), urls, original, occurrence, listing

            def findings(self, material):
                client, urls, original, occurrence, listing = material
                return verify_findings(client, 'snapshot', 'task-one', {'observations': [original]},
                    {'artifacts': {'result.json': {'sha256': 'f' * 64}}})

            def test_findings_exact_original_and_source_accepted(self):
                proof = self.findings(self.finding_material())
                self.assertEqual(proof['evidence'][0]['pointer'], '/observations/0')
                self.assertTrue(proof['source_bytes_rechecked'])

            def test_findings_wrong_result_hash_rejected(self):
                material = self.finding_material(); material[3]['result_ref']['sha256'] = 'a' * 64
                with self.assertRaises(ValueError): self.findings(material)

            def test_findings_missing_observation_rejected(self):
                material = self.finding_material(); material[1]['/projects/snapshot/findings/issue-one']['occurrences'] = []
                with self.assertRaises(ValueError): self.findings(material)

            def test_findings_duplicate_pointer_rejected(self):
                material = self.finding_material(); material[1]['/projects/snapshot/findings/issue-one']['occurrences'].append(deepcopy(material[3]))
                with self.assertRaises(ValueError): self.findings(material)

            def test_findings_changed_input_not_borrowed(self):
                material = self.finding_material(); material[3]['input_location'] = {'path': 'other.py', 'start': {'line': 2}}
                with self.assertRaises(ValueError): self.findings(material)

            def test_findings_changed_source_bytes_rejected(self):
                material = self.finding_material(); material[1]['/projects/snapshot/findings/issue-one/occurrences/occ-one/source'] = b'changed\n'
                with self.assertRaises(ValueError): self.findings(material)

            def test_precise_match_gap_accepted(self):
                raw = b'value.match(pattern)'; wanted = {'path': 'sample.js', 'line_range': [1, 2]}
                gap = {'path': 'sample.js', 'kind': 'unresolved_call', 'span': {'start_line': 1}}
                call = {'path': 'sample.js', 'resolution': 'unknown', 'span': {'start_line': 1, 'start_byte': 0, 'end_byte': len(raw)}}
                self.assertTrue(precise_match_gap(gap, call, wanted, raw))

            def test_unrelated_call_not_borrowed_gap(self):
                raw = b'console.log(value)'; wanted = {'path': 'sample.js', 'line_range': [1, 2]}
                gap = {'path': 'sample.js', 'kind': 'unresolved_call', 'span': {'start_line': 1}}
                call = {'path': 'sample.js', 'resolution': 'unknown', 'span': {'start_line': 1, 'start_byte': 0, 'end_byte': len(raw)}}
                self.assertFalse(precise_match_gap(gap, call, wanted, raw))

            def test_gap_different_line_not_borrowed(self):
                raw = b'value.match(pattern)'; wanted = {'path': 'sample.js', 'line_range': [1, 2]}
                gap = {'path': 'sample.js', 'kind': 'unresolved_call', 'span': {'start_line': 2}}
                call = {'path': 'sample.js', 'resolution': 'unknown', 'span': {'start_line': 1, 'start_byte': 0, 'end_byte': len(raw)}}
                self.assertFalse(precise_match_gap(gap, call, wanted, raw))

            def test_gap_wrong_path_not_borrowed(self):
                raw = b'value.match(pattern)'; wanted = {'path': 'sample.js', 'line_range': [1, 2]}
                gap = {'path': 'other.js', 'kind': 'unresolved_call', 'span': {'start_line': 1}}
                call = {'path': 'sample.js', 'resolution': 'unknown', 'span': {'start_line': 1, 'start_byte': 0, 'end_byte': len(raw)}}
                self.assertFalse(precise_match_gap(gap, call, wanted, raw))

            def test_gap_invalid_byte_range_not_accepted(self):
                raw = b'value.match(pattern)'; wanted = {'path': 'sample.js', 'line_range': [1, 2]}
                gap = {'path': 'sample.js', 'kind': 'unresolved_call', 'span': {'start_line': 1}}
                call = {'path': 'sample.js', 'resolution': 'unknown', 'span': {'start_line': 1, 'start_byte': -1, 'end_byte': len(raw)}}
                self.assertFalse(precise_match_gap(gap, call, wanted, raw))

        unittest.main(argv=[sys.argv[0]], verbosity=2)
    else:
        raise SystemExit('Use the frozen D126 coordinator; this module must not start an unmetered standalone run.')
