"""Closed D103 metadata and fixed limits; no dispatch at import."""
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path

VERSION = 'e2b-native/0.3.0-rc1'
ROOT = Path(__file__).resolve().parents[2]
HOME = ROOT / 'runtime/d103/native-acceptance-20261102-v1'
DOCKER = Path('D:/Docker/Desktop/resources/bin/docker.exe')
PRIOR = ROOT / 'runtime/e1_acceptance_v18/d90-materialize-v18-01'
MATERIAL_SHA = 'c81efde675523d766c67d3ded144c4a5b3c71c08c4f5563c433be2bcef2fcfcd'
AUTHOR_SHA = '2c1f630a6e125da37435586a98c95f81239b8282598dbdb8e53162357d0ebb50'
PRIOR_ENGINE = '122e73fd-ea6b-4c86-bebc-d6a353be94d8'
WINDOWS_RAM = 4294967296
LINUX_RAM = 2147483648


def require(value, message):
    if not value:
        raise ValueError(message)


def utc():
    return datetime.now(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z')


def raw(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False).encode('utf8')


def read(path):
    return json.loads(Path(path).read_text('utf-8-sig'))


def write(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf8', newline='\n') as stream:
        json.dump(value, stream, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False)
        stream.write('\n')


def hashfile(path):
    h = sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(131072), b''):
            h.update(block)
    return h.hexdigest()


def ref(path, base=ROOT):
    path, base = Path(path).resolve(), Path(base).resolve()
    require(path.is_relative_to(base), 'File reference escaped approved root')
    return {'path': path.relative_to(base).as_posix(), 'bytes': path.stat().st_size,
            'sha256': hashfile(path)}


def verify(base, entry):
    require(type(entry) is dict and set(entry) == {'path', 'bytes', 'sha256'}, 'Closed file reference')
    path = (Path(base) / entry['path']).resolve()
    require(path.is_relative_to(Path(base).resolve()), 'Reference escaped root')
    require(ref(path, base) == entry, 'Actual file identity changed: ' + entry['path'])
    return path


def verify_methods(value, names):
    require(value['planned'] == len(names) and value['started'] == len(names)
            and value['passed'] == len(names), 'Method denominator/status differs')
    rows = value['methods']
    require([x['id'] for x in rows] == names and len(set(names)) == len(names), 'Exact method IDs/order')
    require(all(x['status'] == 'passed' for x in rows), 'Nonpassing method')
    return rows


def verify_surviving_inputs(prepared):
    for entry in prepared['protected_inputs'] + prepared['tool_sources']:
        verify(ROOT, entry)
    for entry in prepared['image_members']:
        verify(HOME / 'context/project', entry)


def verify_prerequisites():
    path = PRIOR / 'materialized-binding.json'
    require(hashfile(path) == MATERIAL_SHA, 'D102 actual materialized binding changed')
    binding = read(path)
    require(binding['author_sha256'] == AUTHOR_SHA, 'Wrong E1 author revision')
    result = read(ROOT / 'runtime/d100/standalone-run-01/result.json')
    require(result['status'] == 'passed' and result['all_original100_80_accepted'] is True
            and result['actual_materialized_SHA256'] == MATERIAL_SHA
            and result['execution_or_cleanup_unknown'] is False, 'Original 100/80 prerequisite')
    require([x['phase'] for x in result['phases']] == ['Materialize', 'Public100', 'Engine80']
            and all(x['accepted'] is True and x['exit_code'] == 0 for x in result['phases']),
            'Actual phase closeouts not accepted')
    for phase in result['phases']:
        verify(ROOT, phase['native_closeout_ref'])
    r1 = read(ROOT / 'runtime/d75/R1-01/result.json')
    require(r1['phase'] == 'R1' and r1['status'] == 'passed'
            and r1['old_inputs_unchanged'] is True
            and r1['composition'] == 'E2B-D75/1'
            and r1['engine_binding_sha256'] == '0a815852c74d37ca54acad50f155720e18a0a270691efd74d77e58131186cec7'
            and r1['tool_binding_sha256'] == 'bd603a476e8ce5f50241bcb0e7c332e788b63b554ce3821d82b17fd112f1e606',
            'Exact bridge/M R1 prerequisite')
    final = read(ROOT / 'runtime/d75/closure-repair-20261101-v1/final-source-and-results.json')
    require(final['all47_binding'] == '2e3d43d0539e5c1cd016694aac8c46649b790aee291fe3c7422f0aeb7bd491ac',
            'D75 composition identity')
    for entry in final['members']:
        verify(ROOT, entry)
    return binding, final
