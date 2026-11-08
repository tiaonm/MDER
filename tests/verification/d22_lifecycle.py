# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Normal versioned console restart, preserving the existing product database."""
from datetime import datetime, timezone
from hashlib import sha256
import argparse
import json
from pathlib import Path
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from product_console.store import Store
from product_console import __version__
from verification.d11_lifecycle_checks import snapshots
from verification.d12_lifecycle_checks import core_snapshot


def write(path, value):
    with path.open('x', encoding='utf-8') as output:
        json.dump(value, output, ensure_ascii=False, indent=2, sort_keys=True)
        output.write('\n')


def activate_same_core():
    source = ROOT / 'runtime/d22/baselines' / ('product-console-' + __version__ + '.json')
    raw = source.read_bytes()
    baseline = json.loads(raw)
    old = json.loads((ROOT / 'runtime/d12/baselines/product-console-0.7.0rc1.json').read_bytes())
    names = ['execution_core', 'execution_adapter', 'execution_worker', 'execution_evidence',
             'execution_activation', 'execution_routes', 'core_contract']
    for name in names:
        relative = 'product_console/' + name + '.py'
        if baseline['files'][relative] != old['files'][relative] or sha256((ROOT / relative).read_bytes()).hexdigest() != old['files'][relative]:
            raise ValueError('CORE_BYTES_CHANGED')
    destination = ROOT / 'runtime/d12/baselines' / source.name
    checksum = sha256(raw).hexdigest() + '  ' + source.name + '\n'
    for path, content in ((destination, raw), (Path(str(destination) + '.sha256'), checksum.encode('ascii'))):
        if path.exists():
            if path.read_bytes() != content:
                raise ValueError('ACTIVATION_RECORD_CONFLICT')
        else:
            with path.open('xb') as output:
                output.write(content)
    return {'unchanged_core_files': len(names), 'baseline_sha256': sha256(raw).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['upgrade', 'restart'])
    parser.add_argument('--from-version', choices=['0.13.0rc1'], default='0.13.0rc1')
    args = parser.parse_args()
    folder = ROOT / 'runtime/d22/lifecycle' / (datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8])
    folder.mkdir(parents=True, exist_ok=False)
    store = Store.from_root(ROOT, 'D22正常版本切换')
    before = {'product': snapshots(store), 'core': core_snapshot(store)}
    write(folder / 'before.json', before)
    activation = activate_same_core()
    phases = []
    if args.action == 'upgrade':
        code = "import sys,json; from pathlib import Path; r=Path.cwd(); sys.path.insert(0,str(r/'releases'/('product-console-'+sys.argv[1]))); from product_console.__main__ import ConsoleLifecycle; print(json.dumps(ConsoleLifecycle(r).stop()))"
        stop = [sys.executable, '-X', 'utf8', '-B', '-c', code, args.from_version]
    else:
        stop = [sys.executable, '-X', 'utf8', '-B', '-m', 'product_console', 'stop']
    commands = [('stop', stop), ('start', [sys.executable, '-X', 'utf8', '-B', '-m', 'product_console', 'start'])]
    for label, command in commands:
        started = datetime.now(timezone.utc).isoformat()
        result = subprocess.run(command, cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True,
            timeout=50, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        for suffix, raw in (('stdout', result.stdout), ('stderr', result.stderr)):
            with (folder / (label + '.' + suffix + '.log')).open('xb') as output:
                output.write(raw)
        receipt = json.loads(result.stdout.decode('utf-8'))
        phases.append({'action': label, 'started_at': started, 'finished_at': datetime.now(timezone.utc).isoformat(),
            'returncode': result.returncode, 'receipt': receipt})
        write(folder / (label + '.json'), phases[-1])
        if result.returncode or receipt.get('ok') is not True:
            raise ValueError('NORMAL_' + label.upper() + '_NOT_CONFIRMED')
    after = {'product': snapshots(store), 'core': core_snapshot(store)}
    write(folder / 'after.json', after)
    passed = before == after
    write(folder / 'result.json', {'passed': passed, 'activation': activation, 'phases': phases,
        'database_records_unchanged': passed, 'target_executions': 0, 'dependency_installs': 0})
    print(json.dumps({'passed': passed, 'result': str(folder / 'result.json')}, ensure_ascii=False))
    return 0 if passed else 1


if __name__ == '__main__':
    raise SystemExit(main())
