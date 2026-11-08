"""登记有真实闭环证明的可回收副本；later-passed、时间与标签不证明旧故障已解决。"""
from pathlib import Path
import hashlib
import json
import re
import stat

MAX_JSON = 16 * 1024 * 1024


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False).encode('utf8')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError('DIAGNOSTIC_' + reason)


def relative(name):
    # Windows大小写、结尾点/空格均可能成为别名，不允许其绕过删除保护。
    require(type(name) is str and 0 < len(name) <= 1024 and
            not any(ord(c) < 32 for c in name) and not name.startswith('/') and
            '\\' not in name and ':' not in name, 'PATH')
    parts = name.split('/')
    require(all(p not in ('', '.', '..') and p.rstrip(' .') == p for p in parts), 'PATH')
    require(not any(re.fullmatch(r'(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?',
                                 p, re.I) for p in parts), 'PATH')
    return name


def ordinary(path):
    path = Path(path).absolute()
    # 缺文件也检查已有祖先；junction与断开的symlink均不能进入证明链。
    for item in (path, *path.parents):
        if item.exists() or item.is_symlink():
            state = item.lstat()
            require(not stat.S_ISLNK(state.st_mode) and
                    not getattr(state, 'st_file_attributes', 0) & 1024, 'LINK')
    return path


def overlap(a, b):
    a, b = a.casefold(), b.casefold()
    return a == b or a.startswith(b + '/') or b.startswith(a + '/')


def read_json(path):
    path = ordinary(path)
    require(path.is_file() and path.stat().st_size <= MAX_JSON, 'JSON_SIZE')
    def pairs(rows):
        result = {}
        for key, value in rows:
            require(key not in result, 'DUPLICATE_KEY')
            result[key] = value
        return result
    body = json.loads(path.read_bytes(), object_pairs_hook=pairs,
                      parse_constant=lambda _: require(False, 'NONFINITE'))
    require(type(body) is dict, 'JSON_OBJECT')
    return body


def ref(root, name):
    path = ordinary(Path(root) / relative(name))
    require(path.is_file(), 'NOT_REGULAR')
    digest = hashlib.sha256()
    size = 0
    with path.open('rb') as handle:
        for part in iter(lambda: handle.read(1024 * 1024), b''):
            size += len(part)
            digest.update(part)
    return {'path': name, 'bytes': size, 'sha256': digest.hexdigest()}


def checked_refs(root, rows, code):
    require(type(rows) is list and 0 < len(rows) <= 4096, code)
    seen = set()
    for row in rows:
        require(type(row) is dict and set(row) == {'path', 'bytes', 'sha256'}, code)
        name = relative(row['path'])
        require(name.casefold() not in seen, 'DUPLICATE_PATH')
        seen.add(name.casefold())
        require(type(row['bytes']) is int and row['bytes'] >= 0 and
                type(row['sha256']) is str and
                re.fullmatch('[0-9a-f]{64}', row['sha256']), code)
        require(ref(root, name) == row, code)
    return rows


def checked_run(root, name):
    original = ref(root, name)
    body = read_json(Path(root) / name)
    require(body.get('schema') == 'workspace-maintenance-run/1' and
            type(body.get('passed')) is bool, 'RUN_SCHEMA')
    scope = body.get('scope_sha256')
    require(body.get('resources_released') is True and type(scope) is str and
            re.fullmatch('[0-9a-f]{64}', scope), 'RUN_NOT_CLOSED')
    # 同范围不能只比较两个自报字符串，须有可读的固定方法/范围原字节。
    checked_refs(root, body.get('scope_inputs'), 'SCOPE_CHANGED')
    require(scope == sha(encoded(body['scope_inputs'])), 'SCOPE_BINDING')
    require(body.get('criteria_weakened', False) is False, 'CRITERIA_WEAKENED')
    checked_refs(root, body.get('oracle_inputs'), 'ORACLE_CHANGED')
    require(body.get('oracle_sha256') == sha(encoded(body['oracle_inputs'])), 'ORACLE_BINDING')
    checked_refs(root, body.get('evidence'), 'EVIDENCE_CHANGED')
    require(ref(root, name) == original, 'RUN_CHANGED_DURING_READ')
    return original, body


def _validated(root, body):
    """注册及每次计划均验证闭包；关键失败、最终证据、预期原件始终保留。"""
    require(type(body) is dict and set(body) == {
        'schema', 'issue_id', 'failure_runs', 'final_run', 'scope_sha256',
        'oracle_sha256', 'retained', 'recyclable', 'criteria_weakened', 'independent_review'
    } and body.get('schema') == 'workspace-diagnostic-resolution/1', 'RESOLUTION_SCHEMA')
    require(type(body['issue_id']) is str and
            re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,79}', body['issue_id']), 'ISSUE')
    require(body['criteria_weakened'] is False and body['independent_review'] is False, 'RESOLUTION_FLAGS')
    prior = checked_refs(root, body['failure_runs'], 'OLD_RUN_CHANGED')
    checked_refs(root, [body['final_run']], 'FINAL_CHANGED')
    fref, fixed = checked_run(root, body['final_run']['path'])
    require(fixed['passed'] and fixed['scope_sha256'] == body['scope_sha256'] and
            fixed['oracle_sha256'] == body['oracle_sha256'], 'FINAL_SCOPE')
    proof_refs = prior + [fref] + fixed['scope_inputs'] + fixed['oracle_inputs'] + fixed['evidence']
    failure_evidence = []
    for old in prior:
        _, data = checked_run(root, old['path'])
        require(not data['passed'] and data['scope_sha256'] == body['scope_sha256'] and
                data['oracle_sha256'] == body['oracle_sha256'] and
                data['scope_inputs'] == fixed['scope_inputs'] and
                data['oracle_inputs'] == fixed['oracle_inputs'], 'OLD_RUN_SCOPE')
        failure_evidence += data['evidence']
        proof_refs += data['scope_inputs'] + data['oracle_inputs'] + data['evidence']
    checked_refs(root, body['retained'], 'KEY_FAILURE_CHANGED')
    # 无关文件不能冒充关键失败，保留项必须来自失败运行的真实证据引用。
    require(all(row in failure_evidence for row in body['retained']), 'KEY_FAILURE_REQUIRED')
    proof_refs += body['retained']
    units = body['recyclable']
    require(type(units) is list and len(units) <= 1024, 'UNITS')
    seen = []
    for unit in units:
        relative(unit)
        require(re.fullmatch(r'runtime/d[0-9]+/[^/]+/.+', unit), 'UNIT_SCOPE')
        ordinary(Path(root) / unit)
        require(not any(overlap(unit, entry['path']) for entry in proof_refs), 'KEY_EVIDENCE_OVERLAP')
        require(not any(overlap(unit, existing) for existing in seen), 'UNIT_OVERLAP')
        seen.append(unit)
    return proof_refs


def register_resolution(root, issue, failures, final, retain, recyclable):
    """由具名阶段负责人/受信生产者调用；登记本身不是独立效果或生产准入证明。"""
    require(type(failures) is list and type(retain) is list, 'INPUT_LIST')
    fref, fixed = checked_run(root, final)
    prior = [checked_run(root, name)[0] for name in failures]
    body = {
        'schema': 'workspace-diagnostic-resolution/1', 'issue_id': issue,
        'failure_runs': prior, 'final_run': fref,
        'scope_sha256': fixed['scope_sha256'], 'oracle_sha256': fixed['oracle_sha256'],
        'retained': [ref(root, name) for name in retain], 'recyclable': recyclable,
        'criteria_weakened': False, 'independent_review': False,
    }
    _validated(root, body)
    raw = encoded(body)
    home = ordinary(Path(root) / 'runtime/maintenance/resolutions')
    home.mkdir(parents=True, exist_ok=True)
    path = ordinary(home / (issue + '-' + sha(raw) + '.json'))
    try:
        with path.open('xb') as handle:
            handle.write(raw)
    except FileExistsError:
        require(path.read_bytes() == raw, 'RECORD_CHANGED')
    return body


def _records(root):
    home = ordinary(Path(root) / 'runtime/maintenance/resolutions')
    for path in sorted(home.glob('*.json')):
        body = read_json(path)
        refs = _validated(root, body)
        # 内容寻址命名也参加校验，手改的已登记闭环不能静默获得回收权限。
        require(path.name == body['issue_id'] + '-' + sha(encoded(body)) + '.json', 'RECORD_BINDING')
        yield path.relative_to(root).as_posix(), body, refs


def protected_refs(root):
    """供主保留图消费：登记本身以及仍须读取的失败/最终/预期字节引用。"""
    out = []
    for name, _, refs in _records(root):
        out.append(ref(root, name))
        out.extend(refs)
    return list({entry['path'].casefold(): entry for entry in out}.values())


def resolved_units(root):
    out = []
    seen = set()
    for name, body, _ in _records(root):
        for unit in body['recyclable']:
            require(unit.casefold() not in seen, 'DUPLICATE_UNIT')
            seen.add(unit.casefold())
            if (Path(root) / unit).exists():
                out.append({'path': unit, 'kind': 'resolved_execution_copy',
                            'closed': True, 'proofs': [name]})
    return out
