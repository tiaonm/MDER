"""M侧真实源码任务对照投影；不执行目标，不替代引擎，也不授予独立资格。

调用方须先用ProjectAnalysisViews.load核原始stdout、源码、规范结果及任务提交。
这里再次核范围并提取观察；传入几个completed布尔值本身不能证明真实执行。
"""
from __future__ import annotations

import base64
from copy import deepcopy

from . import contracts as c
from .engine_evaluation import validate_dataset_manifest

VERSION = 'source-run-comparison/0.1.1'
SCHEMA = 'security-engine-run-evaluation/1'
_COUNTS = ('tp', 'fp', 'fn', 'tn', 'gap_matched', 'gap_mismatch', 'unknown')


def _require(condition, code, message):
    if not condition:
        c.fail('ENGINE_RUN_EVALUATION_' + code, message, 409)


def _rows(value, maximum, code):
    _require(type(value) is list and len(value) <= maximum, code, '原件列表缺失或超过读取预算。')
    return value


def compare_run(dataset, request, state, result, *, workspace, source_reader):
    """只比较已核提交任务，所有预期、未覆盖项和候选证据保留各自来源。

source_reader(entry)返回准确job/source原字节；不接受客户自报观察、覆盖或审核。
文件complete只用于本次选中规则的有限分母，绝不代表文件或项目整体安全。
"""
    data = validate_dataset_manifest(dataset, workspace=workspace)
    manifest = data['manifest']
    _require(type(request) is dict and type(state) is dict and type(result) is dict,
             'MATERIAL', '任务请求、状态或结果原件缺失。')
    _require(request.get('workspace') == workspace and request.get('schema') == 'security-native-task-request/v1',
             'SCOPE', '任务不属于当前工作区或并非原生源码任务。')
    _require(state.get('index_state') == 'committed' and state.get('status') == 'completed'
             and state.get('observed_status') == 'completed' and state.get('exit_confirmed') is True
             and state.get('cancel_requested') is False and bool(state.get('result')),
             'STATE', '只允许已提交、正常完成并确认退出的原任务，不接受取消或部分结果。')
    task_id = c.text(request.get('id'), 160, '任务标识')
    snapshot = request.get('snapshot')
    _require(type(snapshot) is dict and type(snapshot.get('id')) is str,
             'SCOPE', '原任务没有准确快照。')
    _require(result.get('schema') == 'security-native-result/v1' and result.get('engine') == 'native-sast'
             and result.get('task_id') == task_id and result.get('snapshot_id') == snapshot['id'],
             'RESULT_SCOPE', '规范结果与准确任务或快照不符。')
    # 原生规范结果顶层没有workspace，不能虚构该字段；项目分析原件保留准确工作区。
    analysis = result.get('project_analysis')
    _require(type(analysis) is dict and analysis.get('workspace') == workspace
             and analysis.get('task_id') == task_id and analysis.get('snapshot_id') == snapshot['id']
             and analysis.get('source_execution') is False and type(analysis.get('model_calls')) is int
             and analysis['model_calls'] == 0,
             'ANALYSIS_SCOPE', '项目分析来源不符或不是本方法的纯源码范围。')
    specification = request.get('specification')
    _require(type(specification) is dict, 'SPECIFICATION', '缺少本次固定方法。')
    for key in ('composition_sha256', 'rule_pack_sha256', 'model_pack_sha256'):
        c.sha(specification.get(key))
        _require(result.get(key) == specification[key] and analysis.get(key) == specification[key],
                 'METHOD', '运行、项目地图及规则或模型身份不一致。')
    for key in ('rule_pack', 'adapter_version'):
        c.text(specification.get(key), 160, '方法版本')
        _require(result.get(key) == specification[key], 'METHOD', '规范结果的方法版本不符。')
    artifacts = state.get('artifacts')
    _require(type(artifacts) is dict, 'ARTIFACT', '缺少结果原件登记。')
    ref = artifacts.get('result.json')
    _require(type(ref) is dict, 'ARTIFACT', '结果没有已登记原件引用。')
    artifact_sha = c.sha(ref.get('sha256'))
    selected = _rows(specification.get('selected_rules'), 256, 'RULES')
    _require(selected and all(type(rule) is str and rule for rule in selected)
             and len(selected) == len(set(selected)), 'RULES', '选中规则缺失或重复。')
    selected = set(selected)

    inputs, folded = {}, set()
    for entry in _rows(specification.get('inputs'), 5000, 'INPUTS'):
        c.fields(entry, {'path', 'bytes', 'sha256', 'language'})
        path = c.relative_path(entry['path'])
        # 空__init__.py等仍是合法依赖输入；不能因评价用例本身需要行号而拒绝整个真实项目。
        _require(path.casefold() not in folded and type(entry['bytes']) is int and 0 <= entry['bytes'] <= 2 * 1024 * 1024
                 and entry['language'] in ('python', 'javascript'), 'INPUTS', '任务源码身份重复或无效。')
        c.sha(entry['sha256']); inputs[path] = entry; folded.add(path.casefold())
    _require(bool(inputs), 'INPUTS', '任务没有实际源码输入。')
    # 资料可以是任务输入的子集，但每份资料必须逐字节相等，不能用同名文件替换。
    line_counts = {}
    for source in manifest['files']:
        entry = inputs.get(source['path'])
        _require(entry is not None and all(source[key] == entry[key]
                 for key in ('path', 'bytes', 'sha256', 'language')), 'SOURCE', '评价资料不属于本次准确源码。')
        raw = source_reader(deepcopy(entry))
        _require(type(raw) is bytes and len(raw) == entry['bytes'] and c.digest(raw) == entry['sha256']
                 and raw == base64.b64decode(source['content_base64']), 'SOURCE_BYTES', '任务源码原字节与冻结资料不符。')
        line_counts[source['path']] = len(raw.splitlines())

    coverage = {}
    for index, row in enumerate(_rows(result.get('file_coverage'), 5000, 'COVERAGE')):
        c.fields(row, {'path', 'bytes', 'sha256', 'language', 'state', 'reasons'})
        path = row['path']
        _require(type(path) is str and path in inputs and path not in coverage
                 and all(row[key] == inputs[path][key] for key in ('path', 'bytes', 'sha256', 'language')),
                 'COVERAGE_SOURCE', '逐文件处理证明与本次输入不符。')
        _require(type(row['state']) is str and row['state'] in {'complete', 'partial', 'failed', 'not_run'},
                 'COVERAGE_STATE', '未知处理状态不能推作完整。')
        reasons = _rows(row['reasons'], 256, 'COVERAGE_REASONS')
        for reason in reasons:
            c.text(reason, 1200, '处理缺口原因')
        coverage[path] = (row, index)
    _require(set(coverage) == set(inputs), 'COVERAGE_MISSING', '有输入缺少逐文件处理证明。')
    _require(result.get('analysis_state') in ('complete', 'partial'), 'ANALYSIS_STATE', '整体分析状态未知。')
    _require(analysis.get('processing_state') in ('complete', 'partial'), 'ANALYSIS_STATE', '项目地图处理状态缺失或未知。')
    project_gaps = _rows(analysis.get('gaps'), 20000, 'PROJECT_GAPS')
    tool_errors = _rows(result.get('tool_errors'), 20000, 'TOOL_ERRORS')
    # 跨文件关系可能经过评价子集以外的文件；任何全局不完整都不能补出正常负例。
    closure_complete = (result['analysis_state'] == analysis['processing_state'] == 'complete'
                        and not project_gaps and not tool_errors
                        and all(row['state'] == 'complete' and not row['reasons'] for row, _ in coverage.values()))
    observed, ids = [], set()
    for index, row in enumerate(_rows(result.get('observations'), 10000, 'OBSERVATIONS')):
        _require(type(row) is dict, 'OBSERVATION', '候选原件无效。')
        identity = c.text(row.get('id'), 160, '候选标识')
        _require(identity not in ids and type(row.get('rule_id')) is str and row['rule_id'] in selected,
                 'OBSERVATION', '候选标识重复或不属于选中规则。')
        source, start, sink = row.get('source'), row.get('start'), row.get('sink_location')
        _require(type(source) is dict and type(source.get('path')) is str and source['path'] in inputs and type(start) is dict
                 and type(sink) is dict and sink.get('start') == start and sink.get('path') == source['path']
                 and all(source.get(key) == inputs[source['path']][key] for key in ('path', 'bytes', 'sha256'))
                 and type(start.get('line')) is int and start['line'] >= 1,
                 'OBSERVATION_SOURCE', '候选来源或规范接收点不一致。')
        if source['path'] in line_counts:
            _require(start['line'] <= line_counts[source['path']], 'OBSERVATION_LINE', '候选行超出资料原字节。')
        evidence = row.get('evidence')
        _require(type(evidence) is dict and evidence.get('state') in ('partial_static', 'model_supported_static')
                 and evidence.get('runtime_trace') is False and evidence.get('security_confirmation') is False,
                 'OBSERVATION_EVIDENCE', '候选不是本范围的静态证据。')
        gaps = _rows(evidence.get('gaps'), 256, 'OBSERVATION_GAPS')
        for reason in gaps:
            c.text(reason, 1200, '候选证据缺口')
        observed.append({'id': identity, 'path': source['path'], 'mechanism': row['rule_id'],
                         'line': start['line'], 'partial': evidence['state'] == 'partial_static' or bool(gaps),
                         'pointer': '/observations/' + str(index)})
        ids.add(identity)

    rows, assigned, counts = [], set(), dict.fromkeys(_COUNTS, 0)
    for case in manifest['cases']:
        matches = [row for row in observed if row['path'] == case['path'] and row['mechanism'] == case['mechanism']
                   and case['start_line'] <= row['line'] <= case['end_line']]
        assigned.update(row['id'] for row in matches)
        source_coverage, index = coverage[case['path']]
        not_selected = case['mechanism'] not in selected
        local_partial = source_coverage['state'] == 'partial' or any(row['partial'] for row in matches)
        # 文件partial没有精确位置，不能让同文件任意“预期缺口”用例通过。
        scoped_gaps = []
        for gap_index, gap in enumerate(project_gaps):
            span = gap.get('span') if type(gap) is dict else None
            if (type(span) is dict and gap.get('path') == case['path']
                    and span.get('path') == case['path'] and span.get('file_sha256') == inputs[case['path']]['sha256']
                    and type(span.get('start_line')) is int and type(span.get('end_line')) is int
                    and 1 <= span['start_line'] <= span['end_line'] <= line_counts[case['path']]
                    and max(span['start_line'], case['start_line']) <= min(span['end_line'], case['end_line'])):
                scoped_gaps.append(gap_index)
        gap_localized = bool(scoped_gaps) or any(row['partial'] for row in matches)
        complete = closure_complete and not local_partial and not not_selected
        reasons = []
        if not_selected:
            reasons.append('not_selected_rule')
        if source_coverage['state'] in ('failed', 'not_run'):
            reasons.append('source_not_processed')
        if not closure_complete:
            reasons.append('cross_file_closure_incomplete')
        reasons.extend(source_coverage['reasons'])
        if any(row['partial'] for row in matches):
            reasons.append('candidate_evidence_partial')
        oracle_pending = case['oracle']['kind'] == 'operator_review_required'
        if oracle_pending:
            reasons.append('oracle_review_required')
        if not_selected or source_coverage['state'] in ('failed', 'not_run') or oracle_pending:
            outcome = 'unknown'
        elif case['expected'] == 'gap':
            outcome = 'gap_matched' if gap_localized else 'gap_mismatch' if complete else 'unknown'
        elif not complete:
            outcome = 'unknown'
        elif matches:
            outcome = 'tp' if case['expected'] == 'positive' else 'fp'
        else:
            outcome = 'fn' if case['expected'] == 'positive' else 'tn'
        counts[outcome] += 1
        refs = [{'artifact_sha256': artifact_sha, 'pointer': '/file_coverage/' + str(index)}]
        refs.extend({'artifact_sha256': artifact_sha, 'pointer': row['pointer']} for row in matches)
        refs.extend({'artifact_sha256': artifact_sha, 'pointer': '/project_analysis/gaps/' + str(i)} for i in scoped_gaps)
        rows.append({'case_id': case['id'], 'path': case['path'], 'mechanism': case['mechanism'],
                     'expected': case['expected'], 'outcome': outcome, 'candidate_ids': [row['id'] for row in matches],
                     'processing_complete': bool(complete), 'reasons': list(dict.fromkeys(reasons)), 'evidence': refs})
    return {'schema': SCHEMA, 'method_version': VERSION, 'dataset_id': manifest['id'], 'dataset_sha256': data['sha256'],
            'run_binding': {'workspace': workspace, 'task_id': task_id, 'snapshot_id': snapshot['id'],
                'engine_version': c.text(result.get('engine_version'), 160, '实际引擎版本'),
                'result_sha256': artifact_sha, 'input_sha256': c.digest(c.encoded(specification['inputs'])),
                **{key: specification[key] for key in ('rule_pack', 'adapter_version', 'composition_sha256',
                    'rule_pack_sha256', 'model_pack_sha256')}},
            'counts': counts, 'cases': rows, 'candidate_observed_count': len(assigned),
            'unlabelled_candidate_ids': [row['id'] for row in observed if row['id'] not in assigned],
            'qualification': data['qualification'], 'evaluation_complete': counts['unknown'] == 0,
            'all_cases_match': not any(counts[key] for key in ('fp', 'fn', 'gap_mismatch', 'unknown')),
            'metrics': {'eligible': False, 'precision': None, 'recall': None,
                        'notice': '当前只对照已登记预期；未经可信来源/隔离审核，不计算独立准确率。'},
            'coverage_summary': {'input_files': len(inputs), 'dataset_files': len(manifest['files']),
                                 'case_denominator': len(rows), 'closure_complete': bool(closure_complete),
                                 'selected_rules': sorted(selected),
                                 'file_states': {kind: sum(row['state'] == kind for row, _ in coverage.values())
                                                 for kind in ('complete', 'partial', 'failed', 'not_run')}},
            'review_queue': [{'case_id': row['case_id'], 'reason': row['outcome'], 'candidate_ids': row['candidate_ids'],
                              'requires_source_review': True, 'automatic_experience_approval': False}
                             for row in rows if row['outcome'] in ('fp', 'fn', 'unknown', 'gap_mismatch')],
            'production_admission': False, 'source_execution': False, 'model_calls': 0,
            'notice': '仅比较准确源码任务与登记预期；候选不等于确认漏洞，未知不计正常，未自动生成或发布规则。'}
