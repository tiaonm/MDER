"""同资料、同预期的新旧只读对照；工程观察不升级为安全或准确率结论。"""
from __future__ import annotations

import base64
from collections import Counter
from copy import deepcopy
import hashlib
import json
import re

from engine_protocol.rules import validate_span
from product_console.store import StoreError
from product_console.security.engine_evaluation import validate_dataset_manifest

VERSION = 'native-regression-comparison/0.1.0-rc1'
MAX_ARTIFACT = 32 * 1024 * 1024
_SHA = re.compile(r'^[0-9a-f]{64}$')
_CASE_FIELDS = {'case_id', 'path', 'mechanism', 'expected', 'oracle_kind', 'outcome',
                'candidate_ids', 'candidate_observed', 'gap_observed', 'reasons',
                'evidence', 'security_confirmation'}
_METHOD_FIELDS = {'engine_revision', 'composition_sha256', 'rule_pack_sha256', 'model_pack_sha256'}
ORIGINAL_SELECTED_RULES = ('native.command', 'native.path', 'native.sql', 'native.ssrf')


def _require(value, code):
    if not value:
        raise ValueError('D140_COMPARISON_' + code)


def _encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False).encode('utf-8')


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _json(raw):
    # 重复键、NaN和JSON后值覆盖不得替换已有证据或方法身份。
    def pairs(items):
        result = {}
        for key, value in items:
            _require(key not in result, 'DUPLICATE_JSON_KEY')
            result[key] = value
        return result

    def nonfinite(_):
        raise ValueError('D140_COMPARISON_NONFINITE_JSON')

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=nonfinite)


def _relative(value):
    _require(type(value) is str and 0 < len(value) <= 1024 and not value.startswith('/')
             and '\\' not in value and ':' not in value
             and not any(ord(char) < 32 for char in value)
             and all(part not in ('', '.', '..') for part in value.split('/')), 'RELATIVE_REFERENCE')
    return value


def _reference(value):
    _require(type(value) is dict and set(value) == {'path', 'bytes', 'sha256'}, 'REFERENCE_FIELDS')
    _relative(value['path'])
    _require(type(value['bytes']) is int and 0 <= value['bytes'] <= MAX_ARTIFACT, 'REFERENCE_SIZE')
    _require(type(value['sha256']) is str and _SHA.fullmatch(value['sha256']), 'REFERENCE_SHA')
    return value


class _Artifacts:
    def __init__(self, read_artifact):
        _require(callable(read_artifact), 'READER_REQUIRED')
        self.reader = read_artifact
        self.cache, self.identities = {}, {}

    def read(self, reference):
        reference = _reference(reference)
        path = reference['path']
        identity = (reference['bytes'], reference['sha256'])
        _require(path not in self.identities or self.identities[path] == identity,
                 'MIXED_ARTIFACT_IDENTITIES')
        self.identities[path] = identity
        if path not in self.cache:
            raw = self.reader(deepcopy(reference))
            _require(type(raw) is bytes and len(raw) == reference['bytes']
                     and _sha(raw) == reference['sha256'], 'ARTIFACT_BYTES_CHANGED')
            self.cache[path] = raw
        return self.cache[path]

    def document(self, reference):
        return _json(self.read(reference))


def _location(value, files, raw_files, report, project_id):
    _require(type(value) is dict and value.get('path') in files, 'POINT_SOURCE')
    entry = files[value['path']]
    _require(all(value.get(key) == entry[key] for key in ('path', 'bytes', 'sha256')), 'POINT_SOURCE_IDENTITY')
    span = validate_span(value['span'], entry, raw_files[entry['path']])
    _require(span['workspace_id'] == report['workspace']
             and span['snapshot_id'] == report['source_identity']
             and span['project_id'] == project_id, 'POINT_SCOPE')
    _require(value.get('start') == {'line': span['start_line'], 'col': span['start_column_byte'] + 1,
                                   'offset': span['start_byte']}
             and value.get('end') == {'line': span['end_line'], 'col': span['end_column_byte'] + 1,
                                     'offset': span['end_byte']}, 'POINT_COORDINATES')


def _candidates(normalized, report, files, raw_files, project_id, selected_rules):
    rows = normalized.get('observations')
    _require(type(rows) is list and len(rows) <= 10000
             and type(normalized.get('observation_count')) is int
             and normalized['observation_count'] == len(rows), 'CANDIDATE_COUNT')
    ids = set()
    for row in rows:
        _require(type(row) is dict and row.get('schema') == 'se.rule_candidate/1'
                 and row.get('classification') == 'candidate_only' and row.get('review_required') is True
                 and row.get('rule_id') in selected_rules,
                 'CANDIDATE_ROLE')
        _require(row.get('workspace') == report['workspace']
                 and row.get('snapshot_id') == report['source_identity'], 'CANDIDATE_SCOPE')
        for key in ('rule_pack_sha256', 'model_pack_sha256'):
            _require(row.get(key) == report['method'][key], 'CANDIDATE_METHOD')
        sink = row.get('sink_location')
        _location(sink, files, raw_files, report, project_id)
        _require(row.get('source') == {key: sink[key] for key in ('path', 'bytes', 'sha256')}
                 and row.get('start') == sink['start'] and row.get('end') == sink['end'], 'CANDIDATE_LOCATION')
        if row.get('input_location') is not None:
            _location(row['input_location'], files, raw_files, report, project_id)
        identity = {'rule': row.get('rule_id'), 'path': sink['path'], 'source_sha256': sink['sha256'],
                    'start': sink['start'], 'end': sink['end'], 'source_token': row.get('source_token'),
                    'rule_pack_sha256': report['method']['rule_pack_sha256'],
                    'model_pack_sha256': report['method']['model_pack_sha256']}
        fingerprint = _sha(_encoded(identity))
        _require(row.get('fingerprint') == fingerprint and row.get('id') == 'candidate.' + fingerprint
                 and row['id'] not in ids, 'CANDIDATE_IDENTITY')
        ids.add(row['id'])
        evidence = row.get('evidence')
        _require(type(evidence) is dict and evidence.get('format') == 'native-static-path/v1'
                 and evidence.get('state') in ('partial_static', 'model_supported_static')
                 and evidence.get('runtime_trace') is False and evidence.get('security_confirmation') is False
                 and type(evidence.get('paths')) is list and len(evidence['paths']) <= 8
                 and type(evidence.get('gaps')) is list, 'CANDIDATE_EVIDENCE')
        for path in evidence['paths']:
            _require(type(path) is list and 1 <= len(path) <= 256
                     and len({step['id'] for step in path}) == len(path)
                     and path[0].get('operation') == 'rule_source', 'CANDIDATE_EVIDENCE_PATH')
            for step in path:
                _location(step['location'], files, raw_files, report, project_id)
    return rows


def _snapshot(report_ref, artifacts, selected_rules):
    report = artifacts.document(report_ref)
    _require(type(report) is dict and report.get('schema') == 'd134-native-reference-comparison/1', 'REPORT_SCHEMA')
    _require(report.get('evidence_verified') is True and type(report.get('file_deadline_ms')) is int
             and report['file_deadline_ms'] == 5000, 'REPORT_EVIDENCE_OR_DEADLINE')
    _require(report.get('source_execution') is False and report.get('platform_import') is False
             and report.get('production_admission') is False and type(report.get('model_calls')) is int
             and report['model_calls'] == 0,
             'REPORT_NOT_REFERENCE_ONLY')
    _require(all(type(report.get(key)) is str and 0 < len(report[key]) <= 200
                 for key in ('workspace', 'task_id', 'source_identity')), 'REPORT_SCOPE_FIELDS')
    _require(type(report.get('method')) is dict and set(report['method']) == _METHOD_FIELDS
             and type(report['method']['engine_revision']) is str and report['method']['engine_revision'], 'METHOD_FIELDS')
    for key in _METHOD_FIELDS - {'engine_revision'}:
        _require(type(report['method'][key]) is str and _SHA.fullmatch(report['method'][key]), 'METHOD_SHA')
    # 验证数据集原字节和冻结元数据；仅解码原字节作位置校验，不import或执行源码。
    dataset = artifacts.document(report['dataset_ref'])
    try:
        validated = validate_dataset_manifest(dataset, workspace=report['workspace'])
    except StoreError as error:
        raise ValueError('D140_COMPARISON_DATASET_VALIDATION') from error
    _require(validated['sha256'] == report.get('dataset_sha256'), 'DATASET_BINDING')
    manifest = validated['manifest']
    files = {row['path']: row for row in manifest['files']}
    raw_files = {path: base64.b64decode(row['content_base64'], validate=True) for path, row in files.items()}
    normalized = artifacts.document(report['result_ref'])
    _require(type(normalized) is dict and normalized.get('schema') == 'security-native-result/v1'
             and normalized.get('task_id') == report.get('task_id')
             and normalized.get('snapshot_id') == report.get('source_identity'), 'NORMALIZED_SCOPE')
    _require(normalized.get('analysis_state') in ('complete', 'partial')
             and type(normalized.get('tool_errors')) is list
             and type(normalized.get('gaps')) is list, 'NORMALIZED_DIAGNOSTICS')
    for key in _METHOD_FIELDS - {'engine_revision'}:
        _require(normalized.get(key) == report['method'][key], 'NORMALIZED_METHOD')
    coverage = normalized.get('file_coverage')
    _require(type(coverage) is list and len(coverage) == len(files)
             and len({row['path'] for row in coverage}) == len(coverage), 'FILE_COVERAGE_SET')
    by_path = {}
    for index, row in enumerate(coverage):
        _require(row['path'] in files and all(row.get(key) == files[row['path']][key]
                 for key in ('path', 'bytes', 'sha256', 'language'))
                 and row.get('state') in ('complete', 'partial', 'failed', 'not_run')
                 and type(row.get('reasons')) is list, 'FILE_COVERAGE_IDENTITY')
        by_path[row['path']] = (index, row)
    _require(set(by_path) == set(files) and type(normalized.get('selected_file_count')) is int
             and normalized['selected_file_count'] == len(files), 'FILE_COVERAGE_SET')
    analysis = normalized.get('project_analysis')
    _require(type(analysis) is dict and analysis.get('task_id') == report['task_id']
             and analysis.get('snapshot_id') == report['source_identity']
             and analysis.get('workspace') == report['workspace']
             and analysis.get('processing_state') in ('complete', 'partial')
             and type(analysis.get('gaps')) is list, 'PROJECT_ANALYSIS_SCOPE')
    for key in _METHOD_FIELDS - {'engine_revision'}:
        _require(analysis.get(key) == report['method'][key], 'PROJECT_ANALYSIS_METHOD')
    candidates = _candidates(normalized, report, files, raw_files, analysis['project_id'], selected_rules)
    complete = (normalized.get('analysis_state') == analysis.get('processing_state') == 'complete'
                and not analysis['gaps'] and not normalized.get('tool_errors')
                and all(row['state'] == 'complete' and not row['reasons'] for row in coverage))
    _require(type(report.get('coverage_summary')) is dict
             and all(type(report['coverage_summary'].get(key)) is int
                     for key in ('input_files', 'dataset_files', 'case_denominator'))
             and type(report['coverage_summary'].get('closure_complete')) is bool
             and report['coverage_summary'] == {'input_files': len(files), 'dataset_files': len(files),
              'case_denominator': len(manifest['cases']), 'closure_complete': complete}, 'COVERAGE_SUMMARY')
    expected_cases = {case['id']: case for case in manifest['cases']}
    rows = report.get('cases')
    _require(type(rows) is list and len(rows) == len(expected_cases)
             and len({case['case_id'] for case in rows}) == len(rows)
             and {case['case_id'] for case in rows} == set(expected_cases), 'CASE_SET')
    assigned = set()
    cases = {}
    for row in rows:
        _require(set(row) == _CASE_FIELDS and row['security_confirmation'] is False, 'CASE_FIELDS_OR_CONFIRMATION')
        case = expected_cases[row['case_id']]
        _require(all(row[key] == case[key] for key in ('path', 'mechanism', 'expected'))
                 and row['oracle_kind'] == case['oracle']['kind'], 'CASE_EXPECTATION_CHANGED')
        matches = [(i, candidate) for i, candidate in enumerate(candidates)
                   if candidate['source']['path'] == case['path'] and candidate['rule_id'] == case['mechanism']
                   and case['start_line'] <= candidate['start']['line'] <= case['end_line']]
        assigned.update(candidate['id'] for _, candidate in matches)
        gap_indices = []
        for index, gap in enumerate(analysis['gaps']):
            span = gap.get('span')
            if (type(span) is dict and gap.get('path') == span.get('path') == case['path']
                    and span.get('file_sha256') == files[case['path']]['sha256']
                    and max(case['start_line'], span['start_line']) <= min(case['end_line'], span['end_line'])):
                gap_indices.append(index)
        index, covered = by_path[case['path']]
        reasons = []
        if not complete:
            reasons.append('global_closure_incomplete')
        if covered['state'] != 'complete' or covered['reasons']:
            reasons.append('source_processing_incomplete')
        # 显式选择来自M绑定的请求，不接受报告自行添加“未选”以掩盖遗漏。
        if case['mechanism'] not in selected_rules:
            reasons.append('rule_not_selected')
        if case['oracle']['kind'] == 'operator_review_required':
            reasons.append('oracle_review_required')
        if any(candidate['evidence']['state'] != 'model_supported_static' or candidate['evidence']['gaps']
               for _, candidate in matches):
            reasons.append('candidate_evidence_partial')
        if reasons:
            outcome = 'unknown'
        elif case['expected'] == 'positive':
            outcome = 'reported_expected' if matches else 'not_reported_expected'
        elif case['expected'] == 'normal':
            outcome = 'normal_with_candidate' if matches else 'normal_without_candidate'
        else:
            outcome = 'gap_observed' if gap_indices else 'expected_gap_not_observed'
        pointers = ['/file_coverage/' + str(index)]
        pointers += ['/observations/' + str(i) for i, _ in matches]
        pointers += ['/project_analysis/gaps/' + str(i) for i in gap_indices]
        expected_evidence = [{**report['result_ref'], 'pointer': pointer} for pointer in pointers]
        _require(row['candidate_ids'] == [candidate['id'] for _, candidate in matches]
                 and type(row['candidate_observed']) is bool and row['candidate_observed'] == bool(matches)
                 and type(row['gap_observed']) is bool and row['gap_observed'] == bool(gap_indices), 'CASE_OBSERVATION_CHANGED')
        _require(row['evidence'] == expected_evidence, 'CASE_EVIDENCE_REFERENCE')
        _require(row['reasons'] == reasons and row['outcome'] == outcome, 'CASE_VERDICT_CHANGED')
        cases[row['case_id']] = {'contract': {key: case[key] for key in ('id', 'path', 'mechanism', 'start_line', 'end_line', 'expected')},
                                 'row': row}
    counts = dict(Counter(row['outcome'] for row in rows))
    _require(report.get('counts') == counts and all(type(value) is int for value in report['counts'].values())
             and type(report.get('candidate_observed_cases')) is int
             and report['candidate_observed_cases'] == sum(row['candidate_observed'] for row in rows)
             and type(report.get('evaluation_complete')) is bool
             and report['evaluation_complete'] == all(row['outcome'] != 'unknown' for row in rows), 'REPORT_COUNTS')
    _require(report.get('unlabelled_candidate_ids') == [row['id'] for row in candidates if row['id'] not in assigned], 'UNLABELLED_CANDIDATES')
    _require(report.get('metrics') == {'eligible': False, 'precision': None, 'recall': None}
             and report.get('qualification') == validated['qualification'], 'ACCURACY_NOT_GRANTED')
    return {'reference': deepcopy(report_ref), 'report': report, 'normalized': normalized,
            'analysis': analysis, 'files': files, 'cases': cases}


def compare_report_refs(before_ref, after_ref, *, read_artifact, selected_rules=ORIGINAL_SELECTED_RULES):
    """纯函数：reader只返回ROOT相对ref的原字节；不写文件、不派发或重新运行引擎。

    原数据集必须是同一份字节和预期。资料一旦用于修复，本次输出固定标记回归用途，
    不重写旧separation声明、不继承旧准确率或把新的候选观察算作正式识别通过。
    """
    _require(type(selected_rules) in (list, tuple) and selected_rules
             and all(type(rule) is str and re.fullmatch(r'native\.[a-z]+', rule) for rule in selected_rules)
             and len(set(selected_rules)) == len(selected_rules),
             'EXPLICIT_RULE_SELECTION')
    artifacts = _Artifacts(read_artifact)
    before, after = _snapshot(before_ref, artifacts, selected_rules), _snapshot(after_ref, artifacts, selected_rules)
    old, new = before['report'], after['report']
    _require(old['workspace'] == new['workspace'], 'WORKSPACE_CHANGED')
    _require(old['dataset_sha256'] == new['dataset_sha256']
             and {key: old['dataset_ref'][key] for key in ('bytes', 'sha256')}
             == {key: new['dataset_ref'][key] for key in ('bytes', 'sha256')}, 'DATASET_OR_EXPECTATION_CHANGED')
    _require(before['files'] == after['files'] and set(before['cases']) == set(after['cases']), 'SOURCE_OR_CASE_SET_CHANGED')
    cases = []
    for identity in sorted(before['cases']):
        left, right = before['cases'][identity], after['cases'][identity]
        _require(left['contract'] == right['contract'], 'CASE_CONTRACT_CHANGED')
        a, b = left['row'], right['row']
        # 只呈现观测是否符合预期；unknown不降格成FP/FN，也不升级成安全。
        if a['expected'] in ('positive', 'normal'):
            expectation = a['expected'] == 'positive'
            old_match, new_match = a['candidate_observed'] == expectation, b['candidate_observed'] == expectation
        else:
            old_match, new_match = a['gap_observed'], b['gap_observed']
        cases.append({'case_id': identity, **left['contract'],
                      'before': deepcopy(a), 'after': deepcopy(b),
                      'engineering_observation': {'expected_observation_before': old_match,
                         'expected_observation_after': new_match,
                         'candidate_presence_changed': a['candidate_observed'] != b['candidate_observed'],
                         'candidate_identity_changed': a['candidate_ids'] != b['candidate_ids']},
                      'formal_verdict': {'before': a['outcome'], 'after': b['outcome'],
                         'security_confirmed': False, 'independent_accuracy_granted': False}})
    coverage = []
    old_files = {row['path']: row for row in before['normalized']['file_coverage']}
    new_files = {row['path']: row for row in after['normalized']['file_coverage']}
    for path in sorted(old_files):
        coverage.append({'path': path, 'source_sha256': old_files[path]['sha256'],
                         'before': deepcopy(old_files[path]), 'after': deepcopy(new_files[path])})
    return {'schema': 'd140-native-regression-comparison/1', 'version': VERSION,
            'purpose': 'development_regression', 'is_unused_holdout_evaluation': False,
            'before_report_ref': deepcopy(before_ref), 'after_report_ref': deepcopy(after_ref),
            'dataset_refs': {'before': deepcopy(old['dataset_ref']), 'after': deepcopy(new['dataset_ref'])},
            'same_source_and_original_expectations': True, 'workspace': old['workspace'],
            'explicit_selected_rules': sorted(selected_rules),
            'methods': {'before': deepcopy(old['method']), 'after': deepcopy(new['method'])},
            'source_identities': {'before': old['source_identity'], 'after': new['source_identity']},
            'cases': cases, 'coverage': coverage,
            'summary': {'reference_units': len(cases), 'input_files': len(coverage),
                        'before_unknown': old['counts'].get('unknown', 0),
                        'after_unknown': new['counts'].get('unknown', 0),
                        'before_candidate_observed_units': old['candidate_observed_cases'],
                        'after_candidate_observed_units': new['candidate_observed_cases'],
                        'before_candidate_count': len(before['normalized']['observations']),
                        'after_candidate_count': len(after['normalized']['observations']),
                        'engineering_expected_observations_after': sum(row['engineering_observation']['expected_observation_after'] for row in cases)},
            'gap_records': {'before': {'normalized': len(before['normalized'].get('gaps', [])), 'project': len(before['analysis']['gaps'])},
                            'after': {'normalized': len(after['normalized'].get('gaps', [])), 'project': len(after['analysis']['gaps'])}},
            'coverage_summaries': {'before': deepcopy(old['coverage_summary']), 'after': deepcopy(new['coverage_summary'])},
            'formal_verdict': {'before_evaluation_complete': old['evaluation_complete'],
                              'after_evaluation_complete': new['evaluation_complete'],
                              'detection_effect_accepted': False, 'security_confirmed': False},
            'metrics': {'eligible': False, 'precision': None, 'recall': None},
            'new_engine_execution': False, 'model_calls': 0,
            'notice': '仅比较原字节、方法、逐例观察和覆盖；观测符合预期不替代正式判定，未知仍未知。'}


# 同一公开入口的可读别名，避免另写一份判据。
compare_reports = compare_report_refs
