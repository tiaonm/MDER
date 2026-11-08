"""M侧通用效果对照：只比较冻结资料与已核原件，不执行目标或实现检测算法。"""
from __future__ import annotations

import base64
import binascii
from copy import deepcopy
from dataclasses import dataclass
import re
from urllib.parse import urlsplit

from . import contracts as c

DATASET_SCHEMA = 'security-engine-evaluation-dataset/1'
EVALUATION_SCHEMA = 'security-engine-evaluation/1'
_KEY = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}$')
_REVISION = re.compile(r'^[0-9a-f]{40}(?:[0-9a-f]{24})?$')
_SUFFIX = {'python': ('.py',), 'javascript': ('.js', '.mjs', '.cjs')}
MAX_FILES, MAX_CASES, MAX_BYTES = 32, 128, 1024 * 1024


@dataclass(frozen=True)
class ReviewContext:
    """只能由M从当前审核记录建立；不可直接用HTTP JSON解包生成此上下文。"""
    workspace: str
    manifest_sha256: str
    state: str
    origin: str
    actor: str
    source_verified: bool
    oracle_verified: bool
    separation_verified: bool


def _key(value):
    if type(value) is not str or not _KEY.fullmatch(value):
        c.fail('ENGINE_EVALUATION_KEY', '资料、用例或机制标识无效。')
    return value


def _integer(value, lower, upper):
    # bool是int子类，行号与字节数仍必须拒绝True/False。
    if type(value) is not int or not lower <= value <= upper:
        c.fail('ENGINE_EVALUATION_RANGE', '字节或原行范围无效。')
    return value


def _origin(value):
    c.fields(value, {'url', 'revision', 'license'})
    url = c.text(value['url'], 2048, '原件URL')
    revision = value['revision']
    if type(revision) is not str or not _REVISION.fullmatch(revision):
        c.fail('ENGINE_EVALUATION_REVISION', '来源需要准确小写提交摘要。')
    try:
        parts = urlsplit(url)
        valid = (parts.scheme == 'https' and parts.hostname and parts.port in (None, 443)
                 and parts.username is None and parts.password is None
                 and not parts.query and not parts.fragment and revision in parts.path.split('/'))
    except ValueError:
        valid = False
    if not valid:
        c.fail('ENGINE_EVALUATION_ORIGIN', '需要绑定准确修订的无凭据HTTPS原件URL。')
    return {'url': url, 'revision': revision, 'license': c.text(value['license'], 160, '许可说明')}


def validate_dataset_manifest(payload, *, workspace, review_context=None):
    """验证全部原字节与范围；审核资格由单独可信上下文决定，URL或标签不证明真值。"""
    c.text(workspace, 160, '工作区')
    c.fields(payload, {'schema', 'workspace', 'id', 'name', 'files', 'cases', 'separation'})
    c.schema(payload['schema'], DATASET_SCHEMA)
    if payload['workspace'] != workspace:
        c.fail('ENGINE_EVALUATION_SCOPE', '资料不属于当前工作区。', 404)
    identity = _key(payload['id'])
    name = c.text(payload['name'], 160, '资料名称')
    separation = payload['separation']
    c.fields(separation, {'purpose', 'used_for_development', 'declaration'})
    if (type(separation['purpose']) is not str or separation['purpose'] not in {'holdout', 'regression', 'reference'}
            or type(separation['used_for_development']) is not bool):
        c.fail('ENGINE_EVALUATION_SEPARATION', '资料用途及开发使用声明无效。')
    separation = {**separation, 'declaration': c.text(separation['declaration'], 1200, '隔离声明')}
    if type(payload['files']) is not list or not 1 <= len(payload['files']) <= MAX_FILES:
        c.fail('ENGINE_EVALUATION_FILES', '需要1至32份有原字节的源码资料。')
    files, by_path, folded, total = [], {}, set(), 0
    for row in payload['files']:
        c.fields(row, {'path', 'language', 'bytes', 'sha256', 'content_base64', 'origin'})
        path = c.relative_path(row['path'])
        if path.casefold() in folded:
            c.fail('ENGINE_EVALUATION_DUPLICATE', '源码路径重复或大小写冲突。')
        language = row['language']
        if type(language) is not str or language not in _SUFFIX or not path.lower().endswith(_SUFFIX[language]):
            c.fail('ENGINE_EVALUATION_LANGUAGE', '仅接受语言与后缀一致的Python/JavaScript原件。')
        size = _integer(row['bytes'], 1, 256 * 1024)
        c.sha(row['sha256'])
        encoded = row['content_base64']
        if type(encoded) is not str or len(encoded) > 4 * ((256 * 1024 + 2) // 3):
            c.fail('ENGINE_EVALUATION_BYTES', '资料编码或大小不符合上限。')
        try:
            raw = base64.b64decode(encoded, validate=True)
            if base64.b64encode(raw).decode('ascii') != encoded:
                raise ValueError('noncanonical base64')
            raw.decode('utf-8-sig')
        except (ValueError, binascii.Error, UnicodeError):
            c.fail('ENGINE_EVALUATION_ENCODING', '资料需要规范base64和UTF-8原字节。')
        if len(raw) != size or c.digest(raw) != row['sha256']:
            c.fail('ENGINE_EVALUATION_DIGEST', '源码原字节、大小与摘要不一致。', 409)
        normalized = {**deepcopy(row), 'path': path, 'origin': _origin(row['origin'])}
        # 只计算原字节行范围，不import、ast.parse或执行资料中的项目代码。
        by_path[path] = (normalized, len(raw.splitlines()))
        folded.add(path.casefold()); files.append(normalized); total += size
    if total > MAX_BYTES:
        c.fail('ENGINE_EVALUATION_BYTES', '单份评价资料原字节超过1MiB。')
    if type(payload['cases']) is not list or not 1 <= len(payload['cases']) <= MAX_CASES:
        c.fail('ENGINE_EVALUATION_CASES', '需要1至128项冻结用例。')
    cases, seen, ranges = [], set(), {}
    for row in payload['cases']:
        c.fields(row, {'id', 'path', 'mechanism', 'start_line', 'end_line', 'expected', 'oracle'})
        case_id, mechanism = _key(row['id']), _key(row['mechanism'])
        path = c.relative_path(row['path'])
        if case_id in seen or path not in by_path:
            c.fail('ENGINE_EVALUATION_CASE_REFERENCE', '用例ID重复或引用未登记源码。')
        start = _integer(row['start_line'], 1, by_path[path][1])
        end = _integer(row['end_line'], start, by_path[path][1])
        for a, b in ranges.setdefault((path, mechanism), []):
            if max(start, a) <= min(end, b):
                c.fail('ENGINE_EVALUATION_OVERLAP', '同一机制的用例范围重叠，会重复计算同一观察。')
        ranges[(path, mechanism)].append((start, end))
        if type(row['expected']) is not str or row['expected'] not in {'positive', 'normal', 'gap'}:
            c.fail('ENGINE_EVALUATION_EXPECTED', '预期只接受positive、normal或gap。')
        oracle = row['oracle']
        c.fields(oracle, {'kind', 'reference', 'explanation'})
        if type(oracle['kind']) is not str or oracle['kind'] not in {'upstream_annotation', 'upstream_expected', 'operator_review_required'}:
            c.fail('ENGINE_EVALUATION_ORACLE', '预期依据类别未登记。')
        oracle = {'kind': oracle['kind'], 'reference': c.text(oracle['reference'], 2048, '预期原始出处'),
                  'explanation': c.text(oracle['explanation'], 1600, '预期适用依据')}
        cases.append({**deepcopy(row), 'oracle': oracle}); seen.add(case_id)
    manifest = {'schema': DATASET_SCHEMA, 'workspace': workspace, 'id': identity, 'name': name,
                'files': sorted(files, key=lambda row: row['path']), 'cases': sorted(cases, key=lambda row: row['id']),
                'separation': separation}
    sha = c.digest(c.encoded(manifest))
    blockers = []
    if separation['purpose'] != 'holdout' or separation['used_for_development']:
        blockers.append('not_unused_holdout')
    if any(row['oracle']['kind'] == 'operator_review_required' for row in cases):
        blockers.append('oracle_review_required')
    if review_context is None:
        blockers.append('trusted_review_missing')
    else:
        if type(review_context) is not ReviewContext:
            c.fail('ENGINE_EVALUATION_REVIEW', '不能将客户端审核JSON作为可信审核上下文。')
        if review_context.workspace != workspace or review_context.manifest_sha256 != sha:
            c.fail('ENGINE_EVALUATION_REVIEW_BINDING', '审核与工作区或资料摘要不符。', 409)
        c.text(review_context.actor, 160, '审核者')
        if (review_context.state != 'approved' or review_context.origin != 'operator_attestation_not_independent_platform_verdict'
                or not review_context.actor
                or any(type(flag) is not bool or not flag for flag in
                       (review_context.source_verified, review_context.oracle_verified, review_context.separation_verified))):
            blockers.append('review_not_eligible')
    return {'schema': 'security-engine-evaluation-dataset-validated/1', 'manifest': manifest, 'sha256': sha,
            'summary': {'files': len(files), 'bytes': total, 'cases': len(cases),
                        'languages': sorted({row['language'] for row in files}),
                        'mechanisms': sorted({row['mechanism'] for row in cases}),
                        'expected': {kind: sum(row['expected'] == kind for row in cases) for kind in ('positive', 'normal', 'gap')}},
            'qualification': {'independent_eligible': not blockers, 'blockers': blockers,
                              'formal_admission': False,
                              'notice': '原件结构通过不证明来源或预期真实；资格仍需M保存的当前明确审核。'}}


def dataset_public_view(validated):
    """给平台/E只提供身份与覆盖需求，不泄露保留源码、用例位置或预期。"""
    return {'schema': 'security-engine-evaluation-dataset-view/1', 'id': validated['manifest']['id'],
            'name': validated['manifest']['name'], 'workspace': validated['manifest']['workspace'],
            'sha256': validated['sha256'], 'summary': deepcopy(validated['summary']),
            'qualification': deepcopy(validated['qualification']), 'contents_withheld_from_engine_author': True}


def _covers(rows, start, end):
    """合并真实完整处理区间；两段之间哪怕只缺一行，也不能当正常负例。"""
    cursor = start
    for a, b in sorted(rows):
        if a > cursor:
            return False
        if b >= cursor:
            cursor = b + 1
        if cursor > end:
            return True
    return False


def evaluate_observations(dataset, observations, coverage, *, workspace, run_binding, review_context=None):
    """M读器核实原件后调用；不可把浏览器自报coverage或任意结果JSON当成真实运行。"""
    # 重新核原件，而不是信任上传对象中伪造的qualification或sha256。
    validated = validate_dataset_manifest(dataset['manifest'], workspace=workspace, review_context=review_context)
    if dataset.get('sha256') != validated['sha256']:
        c.fail('ENGINE_EVALUATION_DATASET_CHANGED', '冻结资料身份已改变。', 409)
    c.fields(run_binding, {'workspace', 'dataset_sha256', 'task_id', 'engine_version', 'composition_sha256',
                          'rule_pack_sha256', 'model_pack_sha256', 'result_sha256', 'completed', 'source_execution', 'artifacts_verified'})
    if run_binding['workspace'] != workspace or run_binding['dataset_sha256'] != validated['sha256']:
        c.fail('ENGINE_EVALUATION_RUN_BINDING', '运行与评价资料或工作区不符。', 409)
    for field in ('composition_sha256', 'rule_pack_sha256', 'model_pack_sha256', 'result_sha256'):
        c.sha(run_binding[field])
    _key(run_binding['task_id']); c.text(run_binding['engine_version'], 160, '引擎版本')
    if any(type(run_binding[key]) is not bool for key in ('completed', 'source_execution', 'artifacts_verified')):
        c.fail('ENGINE_EVALUATION_RUN_STATE', '运行状态与原件核对标志必须为布尔。')
    if run_binding['source_execution']:
        c.fail('ENGINE_EVALUATION_SOURCE_EXECUTION', '本源码评价方法不接收目标运行结果。')
    if type(observations) is not list or len(observations) > 10000 or type(coverage) is not list or len(coverage) > 20000:
        c.fail('ENGINE_EVALUATION_RESULT_LIMIT', '观察或处理覆盖资料超过有界读取上限。')
    files = {row['path']: row for row in validated['manifest']['files']}
    line_counts = {path: len(base64.b64decode(row['content_base64']).splitlines()) for path, row in files.items()}
    mechanisms = set(validated['summary']['mechanisms'])
    observations, coverage = deepcopy(observations), deepcopy(coverage)
    ids = set()
    for row in observations:
        c.fields(row, {'id', 'path', 'file_sha256', 'mechanism', 'line', 'artifact_sha256', 'pointer'})
        _key(row['id']); _key(row['mechanism']); c.relative_path(row['path'])
        if row['id'] in ids:
            c.fail('ENGINE_EVALUATION_OBSERVATION_DUPLICATE', '观察ID重复。')
        ids.add(row['id'])
        if row['path'] not in files or row['file_sha256'] != files[row['path']]['sha256']:
            c.fail('ENGINE_EVALUATION_SOURCE_BINDING', '观察引用未登记源码或错误摘要。', 409)
        _integer(row['line'], 1, line_counts[row['path']])
        c.sha(row['artifact_sha256']); c.text(row['pointer'], 512, '原件定位指针')
        if not row['pointer'].startswith('/') or row['artifact_sha256'] != run_binding['result_sha256']:
            c.fail('ENGINE_EVALUATION_RESULT_BINDING', '观察必须引用本次结果原件及JSON指针。', 409)
    for row in coverage:
        c.fields(row, {'path', 'file_sha256', 'mechanism', 'start_line', 'end_line', 'status', 'reason', 'artifact_sha256', 'pointer'})
        if (row['path'] not in files or row['file_sha256'] != files[row['path']]['sha256']
                or row['mechanism'] not in mechanisms):
            c.fail('ENGINE_EVALUATION_COVERAGE_BINDING', '处理覆盖与资料或机制不符。', 409)
        line_count = line_counts[row['path']]
        _integer(row['start_line'], 1, line_count); _integer(row['end_line'], row['start_line'], line_count)
        if type(row['status']) is not str or row['status'] not in {'complete', 'partial', 'not_executed'}:
            c.fail('ENGINE_EVALUATION_COVERAGE_STATE', '处理覆盖状态无效。')
        c.text(row['reason'], 1200, '覆盖理由', empty=row['status'] == 'complete')
        c.sha(row['artifact_sha256']); c.text(row['pointer'], 512, '处理原件指针')
        if row['artifact_sha256'] != run_binding['result_sha256'] or not row['pointer'].startswith('/'):
            c.fail('ENGINE_EVALUATION_RESULT_BINDING', '覆盖证明必须引用本次结果原件。', 409)
    actual = run_binding['completed'] and run_binding['artifacts_verified']
    rows, assigned = [], set()
    counts = {key: 0 for key in ('tp', 'fp', 'fn', 'tn', 'gap_matched', 'gap_mismatch', 'unknown')}
    for case in validated['manifest']['cases']:
        candidates = [row for row in observations if row['path'] == case['path'] and row['mechanism'] == case['mechanism']
                      and case['start_line'] <= row['line'] <= case['end_line']]
        assigned.update(row['id'] for row in candidates)
        cells = [row for row in coverage if row['path'] == case['path'] and row['mechanism'] == case['mechanism']
                 and max(row['start_line'], case['start_line']) <= min(row['end_line'], case['end_line'])]
        full = _covers([(row['start_line'], row['end_line']) for row in cells if row['status'] == 'complete'],
                       case['start_line'], case['end_line'])
        has_gap = any(row['status'] == 'partial' for row in cells)
        if not actual:
            outcome = 'unknown'
        elif case['expected'] == 'gap':
            outcome = 'gap_matched' if has_gap else 'gap_mismatch' if full else 'unknown'
        elif candidates:
            outcome = 'tp' if case['expected'] == 'positive' else 'fp'
        elif full and not has_gap:
            outcome = 'fn' if case['expected'] == 'positive' else 'tn'
        else:
            outcome = 'unknown'
        counts[outcome] += 1
        rows.append({'case_id': case['id'], 'path': case['path'], 'mechanism': case['mechanism'],
                     'expected': case['expected'], 'outcome': outcome, 'observation_ids': [row['id'] for row in candidates],
                     'processing_complete': bool(actual and full and not has_gap),
                     'coverage_refs': [{'artifact_sha256': row['artifact_sha256'], 'pointer': row['pointer']} for row in cells],
                     'oracle_kind': case['oracle']['kind']})
    unlabelled = [row for row in observations if row['id'] not in assigned]
    complete = counts['unknown'] == 0
    matched = complete and counts['fp'] == counts['fn'] == counts['gap_mismatch'] == 0
    independent = validated['qualification']['independent_eligible'] and actual
    # 没有正负分母、存在未知或未标候选时不输出看似完美的准确率。
    eligible_metrics = (independent and complete and not unlabelled
                        and all(row['processing_complete'] for row in rows if row['expected'] != 'gap')
                        and counts['tp'] + counts['fn'] > 0 and counts['tn'] + counts['fp'] > 0)
    precision = counts['tp'] / (counts['tp'] + counts['fp']) if eligible_metrics and counts['tp'] + counts['fp'] else None
    recall = counts['tp'] / (counts['tp'] + counts['fn']) if eligible_metrics else None
    return {'schema': EVALUATION_SCHEMA, 'workspace': workspace, 'dataset_id': validated['manifest']['id'],
            'dataset_sha256': validated['sha256'], 'run_binding': deepcopy(run_binding), 'cases': rows, 'counts': counts,
            'unlabelled_observations': unlabelled, 'evaluation_complete': complete, 'all_cases_match': matched,
            'independent_evidence': bool(independent), 'qualification': validated['qualification'],
            'metrics': {'precision': precision, 'recall': recall, 'eligible': bool(eligible_metrics),
                        'notice': '仅本资料/机制/版本分母；工程替身、缺口及未知不证明跨项目准确性。'},
            'production_admission': False, 'source_execution': False, 'model_calls': 0}
