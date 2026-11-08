"""Read-only, exact RC3 failure proof preflight; inert without --execute.

This proves only that this management attempt stopped before delete dispatch.
It authorizes no retry and never talks to Docker, PG, TLS, or any target.
"""
from pathlib import Path
import argparse
import base64
import hashlib
import json
import sys

NAMES = {'approval.json', 'container-before-id.json', 'container-before-name.json',
         'journal.json', 'manifest.json', 'original-image.json', 'request.json', 'unknown.json'}
RC3 = '392bed8ac03e2ae6e40cab78299f5d4a936b8b26776e0b5d8541b6ebe8950722'
RC2 = 'e176b88268b6e1c62b1abb2c85d74c6b5409735fd89d3a646c4dc019b32b77de'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path):
    path = Path(path)
    if '..' in path.parts or any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError('regular input without traversal required')
    if not path.is_file() or path.stat().st_size > 262144:
        raise ValueError('bounded regular input required')
    return path.read_bytes()


def verify_attempt(case_path, proof_root, command_path, public_key, platform_root, baseline_path):
    if sys.platform != 'linux' or sys.version_info[:2] != (3, 12):
        raise ValueError('native prepared Linux Python 3.12 required for original POSIX spec reconstruction')
    from run_d4_checks import bootstrap_release, strict_json, canonical
    if bootstrap_release(platform_root, baseline_path) != RC3:
        raise ValueError('exact historical RC3 baseline required')
    sys.path.insert(0, str(Path(platform_root) / 'src'))
    from quality_platform.d2_common import verify
    from quality_platform.d4_recovery_proof import rebuild_binding, verify_created
    root = Path(proof_root)
    actual = {p.name for p in root.iterdir()}
    if actual != NAMES | {'proof-envelope.json'}:
        raise ValueError('only exact signed pre-dispatch eight-file set allowed')
    case_raw = read(case_path); case = strict_json(case_raw)
    envelope_raw = read(root / 'proof-envelope.json'); envelope = strict_json(envelope_raw)
    body = verify(envelope, public_key)
    original = strict_json(read(root / 'unknown.json'))
    original_body = verify(original, public_key)
    command_raw = read(root / 'request.json'); command = strict_json(command_raw)
    intent = strict_json(read(command_path))
    if (set(intent) != {'schema', 'actor_fingerprint', 'case_sha256', 'management_binding', 'request', 'request_digest', 'source_execution_binding'}
            or intent['schema'] != 'd4-management-intent/v1' or intent['case_sha256'] != sha(case_raw)
            or intent['actor_fingerprint'] != '713d6710e3425988e996fa6550544d07cac7c2840173681624f780159e6e0c77'
            or intent['management_binding'] != {'management_platform_version': '0.4.0rc3', 'management_baseline_sha256': RC3}
            or intent['source_execution_binding'] != {'execution_platform_version': '0.4.0rc2', 'execution_baseline_sha256': RC2}
            or intent['request_digest'] != body['request_digest']):
        raise ValueError('exact original durable management intent required')
    expected_command = intent['request']
    if (command != expected_command or set(command) != {'run_id', 'unknown_digest', 'expected_version', 'idempotency_key'}
            or body['request_digest'] != sha(canonical(command)) or body['case_sha256'] != sha(case_raw)
            or body['status'] != 'unknown' or body['error'] != 'RECOVERY_NAME_ID_CONFLICT'
            or body['cleanup']['confirmed'] is not False or body['new_business_actions'] != 0
            or body['management_platform_version'] != '0.4.0rc3' or body['management_baseline_sha256'] != RC3
            or body['source_execution_platform_version'] != '0.4.0rc2' or body['source_execution_baseline_sha256'] != RC2
            or body['run_id'] != case['bindings']['run_id'] or body['operation_id'] != case['bindings']['operation_id']
            or body['unknown_digest'] != sha(canonical(original)) or body['unknown_digest'] != case['original']['unknown']['digest']
            or original_body['error'] != 'DOCKER_OWNERSHIP_CONFLICT' or original_body['started_at'] is not None):
        raise ValueError('exact original and management failure binding required')
    if {x['path'] for x in body['files']} != NAMES or len(body['files']) != len(NAMES):
        raise ValueError('signed eight-file set required; delete dispatch must be absent')
    for item in body['files']:
        raw = read(root / item['path'])
        if len(raw) != item['size_bytes'] or sha(raw) != item['sha256']:
            raise ValueError('signed original byte digest differs')
    for name in ('manifest', 'journal', 'unknown'):
        if sha(read(root / (name + '.json'))) != case['original'][name]['sha256']:
            raise ValueError('original source byte digest differs')

    def inspected(filename, kind, identifier):
        row = strict_json(read(root / filename))
        if (row['argv'] != [kind, 'inspect', identifier] or row['returncode'] != 0
                or row['timed_out'] or row['truncated'] or row['capture_error']):
            raise ValueError('complete successful fixed inspect required')
        value = strict_json(base64.b64decode(row['stdout_b64'], validate=True))
        if type(value) is not list or len(value) != 1 or type(value[0]) is not dict:
            raise ValueError('exact inspect shape required')
        return value[0]

    target = case['container']
    image = inspected('original-image.json', 'image', target['image_id'])
    first = inspected('container-before-id.json', 'container', target['container_id'])
    second = inspected('container-before-name.json', 'container', target['name'])
    manifest = strict_json(read(root / 'manifest.json')); journal = strict_json(read(root / 'journal.json'))
    binding = rebuild_binding(case, manifest, journal, first)
    verify_created(case, binding, image, first); verify_created(case, binding, image, second)
    def ordered(value):
        result = dict(value)
        if type(value.get('Mounts')) is not list:
            raise ValueError('actual Mounts array required')
        result['Mounts'] = sorted(value['Mounts'], key=canonical)
        return result
    if first == second or ordered(first) != ordered(second):
        raise ValueError('only the exact observed Mounts ordering difference is allowed')
    return {'schema': 'd4-exact-unissued-management-attempt/v1', 'verified': True,
            'run_id': body['run_id'], 'operation_id': body['operation_id'], 'case_sha256': sha(case_raw),
            'management_failure_envelope_sha256': sha(envelope_raw), 'management_failure_digest': sha(canonical(envelope)),
            'request_digest': body['request_digest'], 'signed_files': body['files'],
            'signed_file_count': len(NAMES), 'remove_dispatch_proved_absent': True,
            'both_original_inspects_full_spec_verified': True, 'only_mounts_order_differs': True,
            'retry_authorized_by_this_tool': False, 'live_container_state_checked_by_this_tool': False,
            'docker_calls': 0, 'database_calls': 0, 'business_actions': 0}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('case-path', 'proof-root', 'command-path', 'public-key', 'platform-root', 'baseline-path'):
        p.add_argument('--' + name, type=Path, required=True)
    p.add_argument('--execute', action='store_true'); args = p.parse_args()
    if not args.execute:
        print(json.dumps({'prepared_only': True, 'side_effects': 'none'})); return
    result = verify_attempt(args.case_path, args.proof_root, args.command_path, args.public_key, args.platform_root, args.baseline_path)
    print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__':
    main()
