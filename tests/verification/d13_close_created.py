# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Normally remove only the exact never-started D13 failure container."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess

DOCKER = r'D:\Docker\Desktop\resources\bin\docker.exe'


def call(*args, accepted=(0,)):
    p = subprocess.run([DOCKER, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    if p.returncode not in accepted:
        raise RuntimeError('D13_CLOSURE_DOCKER_FAILURE')
    return p


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--folder', type=Path, required=True)
    parser.add_argument('--verify-absent', action='store_true')
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    folder = args.folder.resolve()
    folder.relative_to(root / 'runtime/d13/runs')
    recorded = json.loads((folder / 'original/tests/lifecycle/created.json').read_bytes())
    cid = recorded['container_id']
    if not re.fullmatch('[0-9a-f]{64}', cid):
        raise ValueError('FULL_CONTAINER_ID_REQUIRED')
    if args.verify_absent:
        absent = call('inspect', cid, accepted=(0, 1))
        if absent.returncode != 1 or b'no such' not in absent.stderr.lower() or cid.encode() not in absent.stderr:
            raise ValueError('ORIGINAL_CONTAINER_ABSENCE_NOT_CONFIRMED')
        output = folder / 'original/tests/lifecycle/absence-resolution.json'
        receipt = {'schema': 'd13-created-failure-absence/v1', 'recorded_at': datetime.now(timezone.utc).isoformat(),
                   'container_id': cid, 'source_ref': 'created.json', 'cleanup_state': 'cleaned',
                   'after_removal': {'exit_code': absent.returncode, 'stdout': absent.stdout.decode('utf-8'),
                                     'stderr': absent.stderr.decode('utf-8', errors='replace')},
                   'observation_scope': 'Original Docker container absent; not an independent host OS audit.',
                   'prior_resolution_limit': 'The normal remove succeeded, but its case-sensitive absence parser rejected the lowercase Docker response. The full pre-remove inspect and remove stdout were not persisted by that first helper.'}
        with output.open('x', encoding='utf-8') as f:
            json.dump(receipt, f, ensure_ascii=False, indent=2)
            f.write('\n')
        print(json.dumps({'result': str(output), 'cleanup_state': 'cleaned'}))
        return
    observed = json.loads(call('inspect', cid).stdout)[0]
    state = observed['State']
    if (observed['Id'] != cid or observed['Image'] != recorded['image_id']
            or observed['Config']['Labels'].get('project.d13') != folder.name
            or state['Status'] != 'created' or state['Running'] or state['Pid'] != 0
            or not state['StartedAt'].startswith('0001-01-01')):
        raise ValueError('EXACT_NEVER_STARTED_D13_CONTAINER_REQUIRED')
    with (folder / 'original/tests/lifecycle/removal-before.json').open('x', encoding='utf-8') as f:
        json.dump(observed, f, ensure_ascii=False, indent=2)
    call('rm', cid)
    absent = call('inspect', cid, accepted=(0, 1))
    if absent.returncode != 1 or b'no such' not in absent.stderr.lower() or cid.encode() not in absent.stderr:
        raise ValueError('D13_CONTAINER_ABSENCE_NOT_CONFIRMED')
    receipt = {'schema': 'd13-created-failure-resolution/v1', 'recorded_at': datetime.now(timezone.utc).isoformat(),
               'container_id': cid, 'observed_before_removal': observed,
               'after_removal': {'exit_code': absent.returncode, 'stderr': absent.stderr.decode('utf-8', errors='replace')},
               'cleanup_state': 'cleaned', 'tests_started': False, 'force_used': False,
               'original_failure_unchanged': True}
    output = folder / 'original/tests/lifecycle/created-failure-resolution.json'
    with output.open('x', encoding='utf-8') as f:
        json.dump(receipt, f, ensure_ascii=False, indent=2)
        f.write('\n')
    print(json.dumps({'result': str(output), 'cleanup_state': 'cleaned', 'tests_started': False}))


if __name__ == '__main__':
    main()
