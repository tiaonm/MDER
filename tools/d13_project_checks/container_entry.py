"""Run only the reviewed upstream tutorial tests in the isolated test image."""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import importlib.metadata as metadata
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

from packaging.markers import default_environment
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name


def now():
    return datetime.now(timezone.utc).isoformat()


def inventory():
    return {str(p.relative_to('/work')): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(Path('/work').rglob('*')) if p.is_file()}


def distributions():
    records = {}
    for dist in metadata.distributions():
        name = canonicalize_name(dist.metadata['Name'])
        records[name] = {'name': name, 'version': dist.version, 'requires': dist.requires or [], 'roles': []}
    environment = default_environment() | {'extra': ''}
    def visit(name, role, seen):
        if name in seen or name not in records:
            return
        seen.add(name)
        records[name]['roles'].append(role)
        for value in records[name]['requires']:
            requirement = Requirement(value)
            if requirement.marker is None or requirement.marker.evaluate(environment):
                visit(canonicalize_name(requirement.name), role, seen)
    visit('flask', 'runtime', set())
    visit('pytest', 'test', set())
    for record in records.values():
        if not record['roles']:
            record['roles'] = ['tooling']
    return sorted(records.values(), key=lambda r: r['name'])


def run(arguments, timeout):
    started = now()
    process = subprocess.Popen(arguments, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE)
    # The manager owns the total deadline and graceful container signal. A
    # phase deadline never silently kills a child and claims normal cleanup.
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.terminate()
        stdout, stderr = process.communicate()
        raise RuntimeError('UPSTREAM_PHASE_DEADLINE_AFTER_GRACEFUL_SIGNAL')
    return {'argv': arguments, 'started_at': started, 'finished_at': now(),
            'exit_code': process.returncode,
            'stdout_b64': base64.b64encode(stdout).decode('ascii'),
            'stderr_b64': base64.b64encode(stderr).decode('ascii')}


def main():
    before = inventory()
    initial_tmp = {p.name for p in Path('/tmp').iterdir()}
    result = {'schema': 'd13-upstream-pytest-receipt/v1', 'started_at': now(),
              'python': platform.python_version(), 'platform': platform.platform(),
              'uid': os.getuid(), 'gid': os.getgid(), 'source_before': before,
              'distributions': distributions(), 'install_report_b64': base64.b64encode(
                  Path('/opt/install-report.json').read_bytes()).decode('ascii')}
    result['collection'] = run([sys.executable, '-B', '-m', 'pytest', '--collect-only', '-q',
                                '-p', 'no:cacheprovider', 'tests'], 60)
    if result['collection']['exit_code'] == 0:
        result['test'] = run([sys.executable, '-B', '-m', 'pytest', '-q', '-p', 'no:cacheprovider',
                             '-o', 'junit_family=xunit2', '--junitxml=/tmp/d13-junit.xml', 'tests'], 180)
    else:
        result['test'] = {'argv': [], 'started_at': now(), 'finished_at': now(),
                          'exit_code': None, 'stdout_b64': '', 'stderr_b64': ''}
    junit = Path('/tmp/d13-junit.xml')
    result.update(junit_b64=base64.b64encode(junit.read_bytes() if junit.exists() else b'').decode('ascii'),
                  source_after=inventory(), finished_at=now(),
                  new_temp_files=[p.name for p in Path('/tmp').iterdir()
                                  if p.is_file() and p.name not in initial_tmp and p != junit])
    print(json.dumps(result, ensure_ascii=False, sort_keys=True, allow_nan=False), flush=True)
    return result['test']['exit_code'] if result['test']['exit_code'] is not None else 2


if __name__ == '__main__':
    raise SystemExit(main())
