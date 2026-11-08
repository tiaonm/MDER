"""D150将D149首评资料转开发回归，保留原字节和18项原预期。

本工具不注册外部资料、不声明未见、不调用平台/模型或启动目标。
prepare只核旧原件并绑定新版配方；execute在M批准引擎就绪后至多执行一次。
requirements仅来自既有固定取件回执，不等同已安装环境证明。
"""
from copy import deepcopy
from datetime import datetime, timezone
import argparse
import base64
import hashlib
import json
from pathlib import Path, PurePosixPath
import sys
import time
import traceback
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'src')]
from product_console.security import contracts as c
from product_console.security.ai import recipe_registry as registry
from product_console.security.ai import rule_datasets

HOME = ROOT / 'runtime/d150/development-regression'
FROZEN = {
    'oracle': ('runtime/d149/independent/oracle-freeze.json',
        '08b1b52dfcd73ca9863732c3a9b5e796ff10ef01ef15caea3bd226fb8b2ffa4b'),
    'acquisition': ('runtime/d149/independent/source-acquisition.json',
        'd2a76f0a1b8c8a492f393a929391bf7e4009d8db3bd1a05b4976311a4ac85815'),
    'first_evaluations': ('runtime/d149/platform-run/attempt-20261108-173316-3866aa/independent-first-evaluations.json',
        '6d1fd5d761476bffe6695fd36e7c797a160f455229f990fae59d48808e4a397f'),
}
PROJECTS = ('skf-des-pickle', 'skf-des-pickle2', 'skf-des-yaml')


def fail(reason):
    """接线或原件守卫失败抛受控原因，不用旧passed值替代当前事实。"""
    raise ValueError(reason)


def save(path, value):
    """证据独占写入；失败也不覆盖前一次结果。"""
    with Path(path).open('xb') as stream:
        stream.write(c.encoded(value))


def read_reference(root, relative, expected_sha=None, expected_bytes=None):
    """所有冻结引用限定工作区相对路径，并重读大小/SHA，而非仅信JSON字段。"""
    c.relative_path(relative)
    path = (root / relative).resolve(strict=True)
    if not path.is_relative_to(root.resolve()):
        fail('REGRESSION_REFERENCE_SCOPE')
    raw = path.read_bytes()
    if expected_sha is not None and c.digest(raw) != expected_sha:
        fail('REGRESSION_REFERENCE_DIGEST')
    if expected_bytes is not None and len(raw) != expected_bytes:
        fail('REGRESSION_REFERENCE_BYTES')
    return raw, {'path': relative, 'bytes': len(raw), 'sha256': c.digest(raw)}


def unchanged_baseline(original, revised):
    """只允许新版身份/名称及另列依赖；原源码、区间、标签和oracle逐字相同。"""
    for name in ('files', 'cases'):
        if c.encoded(original[name]) != c.encoded(revised[name]):
            fail('REGRESSION_BASELINE_CHANGED_' + name)
    if set(revised) - {'name', 'recipe_sha256', 'files', 'cases', 'dependency_files'}:
        fail('REGRESSION_UNKNOWN_TRUTH_FIELD')
    if len(revised['cases']) != len(original['cases']):
        fail('REGRESSION_DENOMINATOR_CHANGED')
    return c.digest(c.encoded({'files': original['files'], 'cases': original['cases']}))


def old_cases_match(payloads, evaluations):
    """首评成绩必须真实对应原case/源码/预期，不能拿其他通过记录补缺失项。"""
    rows = {}
    for evaluation in evaluations:
        for row in evaluation['results']:
            if row['id'] in rows:
                fail('REGRESSION_OLD_CASE_DUPLICATE')
            rows[row['id']] = row
    expected = {}
    for payload in payloads:
        files = {item['id']: item for item in payload['files']}
        for case in payload['cases']:
            if case['id'] in expected:
                fail('REGRESSION_ORACLE_CASE_DUPLICATE')
            expected[case['id']] = case
            row = rows.get(case['id'])
            if row is None:
                fail('REGRESSION_OLD_CASE_MISSING')
            for name in ('file_id', 'start_line', 'end_line', 'expected', 'oracle'):
                if c.encoded(row[name]) != c.encoded(case[name]):
                    fail('REGRESSION_OLD_ORACLE_MISMATCH')
            if row['source_sha256'] != files[case['file_id']]['sha256']:
                fail('REGRESSION_OLD_SOURCE_MISMATCH')
    if set(rows) != set(expected):
        fail('REGRESSION_OLD_DENOMINATOR_MISMATCH')
    return rows


def dependency_original(root, project, payload, acquisition):
    """用取件清单核准确requirements，URL目录须与同项目源码原URL互认。"""
    local = 'runtime/d149/independent/sources/' + project + '/requirements.txt'
    matches = [row for row in acquisition['application_files']
        if row.get('project') == project and row.get('path') == 'requirements.txt' and row.get('local_path') == local]
    if len(matches) != 1:
        fail('REGRESSION_DEPENDENCY_ACQUISITION_MISSING')
    record = matches[0]
    raw, reference = read_reference(root, local, record['sha256'], record['bytes'])
    git_blob = hashlib.sha1(b'blob ' + str(len(raw)).encode('ascii') + b'\0' + raw).hexdigest()
    if git_blob != record['git_blob_sha1'] or record.get('kind') != 'dependency_metadata':
        fail('REGRESSION_DEPENDENCY_GIT_BLOB_MISMATCH')
    consumers = [row for row in payload['files'] if row['path'].startswith(project + '/')]
    if not consumers:
        fail('REGRESSION_DEPENDENCY_NO_CONSUMER')
    for source in consumers:
        relative = PurePosixPath(source['path']).relative_to(project)
        # 依赖原URL与源码URL按相对子路径闭合；不是用猜出的URL假装已取件。
        base_url = source['origin']['url'][:-len(relative.as_posix())]
        if record['url'] != base_url + 'requirements.txt' or record['revision'] != source['origin']['revision']:
            fail('REGRESSION_DEPENDENCY_ORIGIN_MISMATCH')
    return {'id': project + '-requirements', 'path': project + '/requirements.txt',
        'content_base64': base64.b64encode(raw).decode('ascii'), 'sha256': reference['sha256'],
        'origin': {'url': record['url'], 'revision': record['revision'], 'license': record['license']}}, {
            **reference, 'git_blob_sha1': git_blob, 'project': project, 'url': record['url'],
            'revision': record['revision'], 'installed': False,
            'role': 'existing_acquisition_exact_declared_dependency_not_runtime_observation'}


def frozen_inputs(root=ROOT):
    """先核D149的封存引用，原样加载两份资料和18项首评，不调用检测器。"""
    source, refs = {}, []
    for name, (relative, sha) in FROZEN.items():
        raw, ref = read_reference(root, relative, sha)
        source[name] = json.loads(raw); refs.append(ref)
    oracle = source['oracle']
    if oracle.get('source_acquisition', {}).get('sha256') != FROZEN['acquisition'][1]:
        fail('REGRESSION_ACQUISITION_BINDING')
    rows = oracle['datasets']
    if len(rows) != 2 or oracle['dataset_inputs'] != [row['dataset']['path'] for row in rows]:
        fail('REGRESSION_ORACLE_INPUT_SET')
    payloads = []
    for row in rows:
        meta = row['dataset']
        raw, ref = read_reference(root, meta['path'], meta['sha256'], meta['bytes'])
        payload = json.loads(raw)
        for file in payload['files']:
            original = base64.b64decode(file['content_base64'], validate=True)
            if c.digest(original) != file['sha256']:
                fail('REGRESSION_SOURCE_DIGEST')
        payloads.append(payload); refs.append(ref)
    old = old_cases_match(payloads, source['first_evaluations'])
    if len(old) != 18:
        fail('REGRESSION_FROZEN_18_NOT_PRESENT')
    return payloads, source['acquisition'], old, refs


def prepare(root=ROOT, home=HOME):
    """绑定新版回归材料；不写入平台外部资料表，不伪造资料分离确认。"""
    if home.exists():
        fail('REGRESSION_PREPARATION_ALREADY_EXISTS')
    originals, acquisition, old, refs = frozen_inputs(root)
    value = registry.recipe(registry.DESERIALIZATION_V2_ID)
    recipe_sha = c.digest(c.encoded(value))
    prepared, dependencies = [], []
    for original in originals:
        revised = deepcopy(original)
        revised['name'] = 'D150-development-' + original['name']
        revised['recipe_sha256'] = recipe_sha
        selected = [project for project in PROJECTS if any(row['path'].startswith(project + '/') for row in original['files'])]
        if selected:
            revised['dependency_files'] = []
            for project in selected:
                row, ref = dependency_original(root, project, original, acquisition)
                revised['dependency_files'].append(row); dependencies.append(ref)
        semantic_sha = unchanged_baseline(original, revised)
        # 运行真实入站校验但不登记；依赖不产生case，不提升原oracle的来源资格。
        rule_datasets._manifest(revised)
        prepared.append((revised, semantic_sha))
    home.mkdir(parents=True, exist_ok=False); (home / 'payloads').mkdir()
    entries = []
    for index, (payload, semantic_sha) in enumerate(prepared, 1):
        path = home / 'payloads' / (str(index) + '.json'); save(path, payload)
        entries.append({'path': path.relative_to(root).as_posix(), 'bytes': path.stat().st_size,
            'sha256': c.digest(path.read_bytes()), 'source_case_semantics_sha256': semantic_sha,
            'cases': len(payload['cases'])})
    binding = {'schema': 'd150-deserialization-development-regression/1',
        'role': 'development_regression_not_unseen', 'created_at': datetime.now(timezone.utc).isoformat(),
        'recipe_id': registry.DESERIALIZATION_V2_ID, 'recipe_sha256': recipe_sha,
        'engine_sha256': registry.identity(value), 'old_references': refs, 'payloads': entries,
        'dependency_originals': dependencies, 'old_passed': sum(bool(row['passed']) for row in old.values()),
        'case_count': len(old), 'source_bytes_and_original_cases_unchanged': True,
        'registered_external': False, 'confirm_separation': False, 'production_eligible': False,
        'target_started': False, 'model_calls': 0, 'execution_completed': False}
    save(home / 'binding.json', binding)
    return binding


def overlaps(point, case):
    """未知原位必须保留，不能用区间过滤把无法判断的结果变成正常。"""
    start = point.get('start_line'); end = point.get('end_line', start)
    return type(start) is not int or (start <= case['end_line'] and end >= case['start_line'])


def point_has_original(point, materials):
    """引用必须落在同批原字节；只有行号、标签或其他文件摘要不能补证据。"""
    source = materials.get(point.get('path'))
    if source is None or point.get('source_sha256') != source['sha256']:
        fail('REGRESSION_POINT_SOURCE_MISMATCH')
    raw = base64.b64decode(source['content_base64'], validate=True)
    start, end = point.get('start_line'), point.get('end_line')
    lo, hi = point.get('start_byte'), point.get('end_byte')
    if (any(type(number) is not int for number in (start, end, lo, hi))
        or start < 1 or end < start or end > len(raw.splitlines(keepends=True))
        or lo < 0 or hi < lo or hi > len(raw)):
        fail('REGRESSION_POINT_RANGE')
    offsets = [0]
    for line in raw.splitlines(keepends=True):
        offsets.append(offsets[-1] + len(line))
    if lo < offsets[start - 1] or lo > offsets[start] or hi < offsets[end - 1] or hi > offsets[end]:
        fail('REGRESSION_POINT_LINE_BYTE_MISMATCH')


def evaluate_regions(payload, project):
    """用真实候选/缺口算原断言；标签和已存passed都不能补空检测输出。"""
    files = {row['path']: row for row in payload['files']}
    materials = {row['path']: row for row in payload['files'] + payload.get('dependency_files', [])}
    by_id = {row['id']: row for row in payload['files']}
    outputs = project.get('files')
    if type(outputs) is not list or len(outputs) != len(files):
        fail('REGRESSION_ANALYSIS_SOURCE_SET')
    by_path = {row.get('path'): row for row in outputs}
    if set(by_path) != set(files):
        fail('REGRESSION_ANALYSIS_SOURCE_SET')
    for path, output in by_path.items():
        if output.get('source_sha256') != files[path]['sha256']:
            fail('REGRESSION_ANALYSIS_SOURCE_DIGEST')
        if output.get('source_execution') is not False:
            fail('REGRESSION_SOURCE_EXECUTION_NOT_FALSE')
        for hit in output['candidates']:
            # 源码标签不是候选；拒绝无证据、错误身份或空位置的假阳性占位。
            if (hit.get('path') != path or hit.get('source_sha256') != files[path]['sha256']
                or hit.get('classification') != 'candidate_only' or hit.get('review_required') is not True
                or not hit.get('evidence') or type(hit.get('start_line')) is not int
                or type(hit.get('end_line')) is not int or hit['start_line'] < 1
                or hit['end_line'] < hit['start_line']):
                fail('REGRESSION_CANDIDATE_EVIDENCE_INCOMPLETE')
            point_has_original(hit, materials)
            for point in hit['evidence']:
                if type(point) is not dict or type(point.get('role')) is not str:
                    fail('REGRESSION_CANDIDATE_EVIDENCE_INCOMPLETE')
                point_has_original(point, materials)
            if not any(point['role'] == 'deserialization_sink' and all(point.get(name) == hit.get(name)
                for name in ('path', 'source_sha256', 'start_line', 'end_line', 'start_byte', 'end_byte'))
                for point in hit['evidence']):
                fail('REGRESSION_CANDIDATE_SINK_NOT_CLOSED')
    results, labelled = [], {}
    for case in payload['cases']:
        source = by_id[case['file_id']]; output = by_path[source['path']]
        hits = [row for row in output['candidates'] if overlaps(row, case)]
        gaps = [row for row in output['gaps'] if overlaps(row, case)]
        expected = case['expected']
        passed = {'candidate': bool(hits), 'no_candidate': not hits and not gaps,
            'gap': not hits and bool(gaps)}[expected]
        results.append({**deepcopy(case), 'path': source['path'], 'source_sha256': source['sha256'],
            'passed': passed, 'candidates': hits, 'gaps': gaps,
            'coverage_limitations': [row for row in output.get('coverage_limitations', []) if overlaps(row, case)]})
        labelled.setdefault(source['path'], []).append(case)
    unlabelled = [{'path': path, 'candidate': hit} for path, output in by_path.items() for hit in output['candidates']
        if not any(overlaps(hit, case) for case in labelled.get(path, []))]
    return {'results': results, 'unlabelled_candidates': unlabelled,
        'dependency_evidence': deepcopy(project.get('dependency_evidence', [])),
        'binding_evidence': {path: deepcopy(value.get('binding_evidence', [])) for path, value in by_path.items()},
        'coverage_limitations': [row for output in outputs for row in output.get('coverage_limitations', [])]}


def execute(root=ROOT, home=HOME):
    """仅在准确准备绑定上执行一次新版；失败保留，不自动重试或修oracle。"""
    binding = json.loads((home / 'binding.json').read_bytes())
    if binding.get('role') != 'development_regression_not_unseen' or binding.get('case_count') != 18:
        fail('REGRESSION_BINDING_ROLE')
    originals, _acquisition, old, _refs = frozen_inputs(root)
    value = registry.recipe(registry.DESERIALIZATION_V2_ID)
    if (binding['engine_sha256'] != registry.identity(value)
        or binding['recipe_sha256'] != c.digest(c.encoded(value))):
        fail('REGRESSION_IMPLEMENTATION_CHANGED')
    payloads = []
    for before, entry in zip(originals, binding['payloads'], strict=True):
        raw, _ = read_reference(root, entry['path'], entry['sha256'], entry['bytes'])
        payload = json.loads(raw)
        if unchanged_baseline(before, payload) != entry['source_case_semantics_sha256']:
            fail('REGRESSION_BASELINE_BINDING')
        rule_datasets._manifest(payload); payloads.append(payload)
    out = home / ('run-' + datetime.now().strftime('%Y%m%d-%H%M%S') + '-' + uuid.uuid4().hex[:6])
    # 此占位独占写入：前次若失败，必须先由M审查，不重复派发同一材料。
    save(home / 'EXECUTION_STARTED.json', {'out': out.relative_to(root).as_posix(), 'engine_sha256': binding['engine_sha256']})
    out.mkdir(exist_ok=False); started = time.monotonic()
    receipt = {'schema': 'd150-deserialization-development-result/1', 'role': 'development_regression_not_unseen',
        'passed': False, 'target_started': False, 'platform_started': False, 'model_calls': 0,
        'docker_calls': 0, 'production_eligible': False, 'old_chain_rerun': False}
    try:
        evaluated, compared = [], []
        for payload in payloads:
            inputs = {row['path']: base64.b64decode(row['content_base64'], validate=True)
                for row in payload['files'] + payload.get('dependency_files', [])}
            project = registry.analyze_project(inputs, value)
            result = evaluate_regions(payload, project); evaluated.append(result)
            for row in result['results']:
                previous = old[row['id']]
                compared.append({'id': row['id'], 'path': row['path'], 'start_line': row['start_line'],
                    'end_line': row['end_line'], 'expected': row['expected'], 'source_sha256': row['source_sha256'],
                    'old_passed': previous['passed'], 'new_passed': row['passed'],
                    'old_candidates': len(previous['candidates']), 'new_candidates': len(row['candidates']),
                    'old_gaps': previous['gaps'], 'new_gaps': row['gaps'],
                    'other_language_limitations': row['coverage_limitations']})
        save(out / 'evaluations.json', evaluated); save(out / 'old-new-comparison.json', compared)
        cases = [row for result in evaluated for row in result['results']]
        counts = {'total': len(cases), 'passed': sum(row['passed'] for row in cases),
            'candidate': sum(row['expected'] == 'candidate' for row in cases),
            'candidate_hit': sum(row['expected'] == 'candidate' and bool(row['candidates']) for row in cases),
            'normal': sum(row['expected'] == 'no_candidate' for row in cases),
            'normal_no_alert_no_method_gap': sum(row['expected'] == 'no_candidate' and not row['candidates'] and not row['gaps'] for row in cases),
            'normal_with_other_language_limitations': sum(row['expected'] == 'no_candidate' and bool(row['coverage_limitations']) for row in cases),
            'expected_gap': sum(row['expected'] == 'gap' for row in cases),
            'unlabelled_candidates': sum(len(result['unlabelled_candidates']) for result in evaluated)}
        receipt.update(passed=counts['total'] == 18 and counts['passed'] == 18 and not counts['unlabelled_candidates'],
            status='completed', counts=counts, old_passed=binding['old_passed'],
            scope_notice='同源同区间同预期开发回归；不是新未见首评、整体安全证明或正式发布准入。')
    except Exception as exc:
        receipt.update(status='failed', error_type=type(exc).__name__, error=str(exc))
        (out / 'failure.traceback.txt').write_text(traceback.format_exc(), encoding='utf8')
    finally:
        receipt['seconds'] = time.monotonic() - started
        save(out / 'result.json', receipt)
    return out, receipt


def main():
    """明确区分准备与一次执行；不存在默认启动目标或付费模型的路径。"""
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument('--prepare', action='store_true')
    action.add_argument('--execute', action='store_true')
    args = parser.parse_args()
    if args.prepare:
        result = prepare(); print(json.dumps({'prepared': True, 'case_count': result['case_count'],
            'binding': str(HOME / 'binding.json')}, ensure_ascii=False)); return 0
    out, result = execute()
    print(json.dumps({'passed': result['passed'], 'result': str(out / 'result.json')}, ensure_ascii=False))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
