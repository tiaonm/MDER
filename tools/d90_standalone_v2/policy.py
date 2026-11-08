"""D100 v2 pure launcher policy. No imports of host tools or process execution."""
from pathlib import Path, PurePosixPath
import hashlib
import json
import math
import re

VERSION = 'd90-standalone/0.2.0-rc1'
AUTHOR_SHA = '2c1f630a6e125da37435586a98c95f81239b8282598dbdb8e53162357d0ebb50'
D59_SHA = '432b459ea21279d937c9d914f4476fb56ace1be3bb2e41124ff831e91c717b70'
MIN_RAM = 4294967296
PHASES = ('Materialize', 'Public100', 'Engine80')
RUN_IDS = dict(zip(PHASES, ('d90-materialize-v18-01', 'd90-public100-v18-01', 'd90-engine80-v18-01')))
CAPS = {'Materialize': 24, 'Public100': 12, 'Engine80': 12}
PRIOR_CALLS = 16
PRIOR_CUMULATIVE_CALLS = 514
MAX_CHAIN_CALLS = 48


class Stop(ValueError):
    pass


def require(value, detail):
    if not value:
        raise Stop(detail)


def sha_file(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        while chunk := stream.read(1048576):
            h.update(chunk)
    return h.hexdigest()


def ref(root, path):
    path = Path(path).resolve()
    require(path.is_relative_to(Path(root).resolve()), 'reference outside project')
    return {'path': path.relative_to(root).as_posix(), 'bytes': path.stat().st_size, 'sha256': sha_file(path)}


def owned(root, name):
    require(type(name) is str and bool(name) and '\\' not in name and ':' not in name and '\x00' not in name,
            'invalid relative path')
    pieces = name.split('/')
    require(not name.startswith('/') and all(x not in ('', '.', '..') for x in pieces), 'path traversal or empty component')
    p = Path(root).joinpath(*PurePosixPath(name).parts).resolve()
    require(p.is_relative_to(Path(root).resolve()), 'resolved path outside project')
    return p


def _pairs(items):
    value = {}
    for key, item in items:
        require(key not in value, 'duplicate JSON key')
        value[key] = item
    return value


def read_json(path, maximum=16777216):
    path = Path(path)
    require(path.stat().st_size <= maximum, 'JSON size bound')
    def nonfinite(token):
        raise Stop('nonfinite JSON value: ' + token)
    def finite_float(token):
        value = float(token)
        require(math.isfinite(value), 'nonfinite JSON number')
        return value
    return json.loads(path.read_bytes(), object_pairs_hook=_pairs, parse_constant=nonfinite, parse_float=finite_float)


def verify_refs(root, rows):
    require(type(rows) is list, 'reference list required')
    seen = set()
    for row in rows:
        require(type(row) is dict and set(row) == {'path', 'bytes', 'sha256'}, 'exact identity fields required')
        require(row['path'] not in seen and type(row['bytes']) is int and row['bytes'] >= 0, 'invalid or duplicate identity')
        require(type(row['sha256']) is str and re.fullmatch('[0-9a-f]{64}', row['sha256']), 'invalid SHA256')
        seen.add(row['path'])
        require(ref(root, owned(root, row['path'])) == row, 'changed input: ' + row['path'])


def memory_gate(available):
    require(type(available) is int and available >= 0, 'invalid RAM observation')
    require(available >= MIN_RAM, 'available RAM below unchanged4GiB: ' + str(available))


def methods_gate(expected, rows, count):
    require(type(count) is int and count > 0 and len(expected) == count == len(set(expected)), 'invalid expected methods')
    require(type(rows) is list and [r['id'] for r in rows] == expected, 'method identity/order/count changed')
    for row in rows:
        require(row['status'] == 'passed', 'nonpassing method: ' + row['id'])
        require(type(row['elapsed_ms']) is int and 0 <= row['elapsed_ms'] <= 5000,
                'original5000ms gate failed: ' + row['id'])


def codex_role(row):
    """Exact application/tool families; a same cwd is deliberately not sufficient."""
    name = (row.get('name') or '').lower()
    exe = (row.get('exe') or '').replace('\\', '/').lower()
    scripts = [s.replace('\\', '/').lower() for s in row.get('scripts', [])]
    if name == 'chatgpt.exe' and ('openai.codex_' in exe or not exe):
        return 'Codex interface'
    if name == 'codex.exe':
        return 'Codex executor'
    if name in ('node_repl.exe', 'codex-code-mode-host.exe', 'codex-computer-use.exe', 'codex-computer-use-swift.exe'):
        return 'Codex tool runtime'
    if name == 'node.exe' and (('/openai/codex/' in exe or '/codex-runtimes/' in exe)
        or any('/.codex/plugins/' in s or '/artifact-session/' in s or '/@oai/cua-repl/' in s for s in scripts)):
        return 'Codex optional tool'
    # Persistent sandbox/security services are not an interactive chat and must not be stopped.
    return None


def independent_ancestors(rows):
    require(not any(codex_role(r) for r in rows),
            'This launcher is inside Codex. Double-click the CMD in File Explorer, not a Codex terminal.')


def phase_gate(close, phase, exit_code, materialized_sha=None):
    require(close.get('schema') == 'e1-engineering-closeout/1', 'wrong phase closeout schema')
    require(close.get('phase') == phase and close.get('run_id') == RUN_IDS[phase], 'wrong phase/run')
    require(close.get('author_sha256') == AUTHOR_SHA, 'wrong frozen author')
    require(close.get('accepted') is True and exit_code == 0 and type(exit_code) is int, 'phase not accepted')
    require(close.get('execution_or_cleanup_unknown') is False, 'phase execution/cleanup unknown')
    require(close.get('no_automatic_retry') is True and close.get('only_current_owned_resources') is True,
            'phase ownership/retry contract changed')
    if phase != 'Materialize':
        require(type(materialized_sha) is str and close.get('materialized_binding_sha256') == materialized_sha,
                'different actual materialized bytes')
    calls = close.get('docker_calls_attempted')
    require(type(calls) is int and 0 <= calls <= CAPS[phase], 'phase Docker budget invalid')
    return calls


def budget(calls, builds):
    require(type(calls) is int and type(builds) is int and 0 <= calls <= MAX_CHAIN_CALLS and 0 <= builds <= 1,
            'standalone contribution exceeds reserved original budget')
    return {'D90_builds_used': builds, 'D90_build_cap': 2, 'D90_Docker_used': PRIOR_CALLS + calls, 'D90_Docker_cap': 90,
            'cumulative_builds': 11 + builds, 'cumulative_build_cap': 13,
            'cumulative_Docker': PRIOR_CUMULATIVE_CALLS + calls, 'cumulative_Docker_cap': 588}


def make_comparison(inventory, previous, observations):
    value = {'schema': 'd100-original180-comparison/1', 'no_old_result_inheritance': True,
             'original_method_limit_ms': 5000}
    for suite in ('public100', 'engine80'):
        expected = [m['method_id'] for m in inventory[suite]['methods']]
        old = {r['method_id']: r for r in previous[suite]}
        require(len(expected) == len(old) and set(expected) == set(old), 'old comparison identity differs')
        current = observations.get(suite, {})
        found = {r['id']: r for r in current.get('methods', [])}
        require(set(found) <= set(expected), 'unknown current method in comparison')
        value[suite] = [{'method_id': mid, 'ordinal': i + 1, 'expected_status': 'passed',
                         'previous_layers_retained': old[mid],
                         'D90_rc10': found.get(mid, {'status': 'not_run', 'reason': current.get('reason', 'phase_not_dispatched')}),
                         'current_whole_suite_accepted': current.get('whole_suite_accepted', False),
                         'current_source_refs': current.get('source_refs', [])} for i, mid in enumerate(expected)]
    return value


def _identity(row):
    require(type(row) is dict, 'Docker process identity required')
    pid, created = row.get('pid'), row.get('create_time')
    require(type(pid) is int and pid > 0, 'invalid Docker PID')
    require(type(created) in (int, float) and math.isfinite(created) and created > 0,
            'missing Docker process creation identity')
    exe = row.get('canonical_exe')
    require(type(exe) is str and bool(exe), 'missing canonical Docker executable')
    return pid, created, exe.replace('\\', '/').lower()


def docker_baseline_gate(snapshot):
    require(type(snapshot) is dict, 'live Docker snapshot required')
    main, parent = snapshot.get('main'), snapshot.get('parent')
    require(_identity(main)[2] == 'd:/docker/desktop/docker desktop.exe', 'wrong installed Docker main')
    require(_identity(parent)[2] == 'c:/windows/explorer.exe'
            and (parent.get('name') or '').lower() == 'explorer.exe'
            and main.get('ppid') == parent['pid'],
            'Docker must be launched by Windows Explorer, not a Codex command')
    require(type(snapshot.get('ancestors')) is list and bool(snapshot['ancestors']), 'Docker ancestry missing')
    independent_ancestors(snapshot['ancestors'])
    backends = snapshot.get('backends')
    require(type(backends) is list and 1 <= len(backends) <= 2, 'exact live backend set required')
    ids = {_identity(r)[0] for r in backends}
    require(len(ids) == len(backends) and main['pid'] not in ids, 'duplicate Docker process identity')
    for row in backends:
        require(_identity(row)[2] == 'd:/docker/desktop/resources/com.docker.backend.exe',
                'different Docker backend bytes/location')
        require(row.get('ppid') == main['pid'] or row.get('ppid') in ids,
                'backend is not in the selected main tree')
    indexed = {row['pid']: row for row in backends}
    for row in backends:
        visited = set()
        cursor = row
        while cursor.get('ppid') != main['pid']:
            require(cursor['pid'] not in visited and cursor.get('ppid') in indexed,
                    'cyclic or disconnected backend ancestry')
            visited.add(cursor['pid'])
            cursor = indexed[cursor['ppid']]
    return True


def docker_survival_gate(before, after):
    docker_baseline_gate(before)
    docker_baseline_gate(after)
    require(before.get('Codex_seen_before_prompt') is True,
            'Codex exit transition was not observed; start the launcher before exiting Codex')
    require(_identity(before['main']) == _identity(after['main']),
            'Original Docker main exited or was replaced; no native dispatch')
    require({_identity(r) for r in before['backends']} == {_identity(r) for r in after['backends']},
            'Original Docker backend exited or was replaced; no native dispatch')
    return True
