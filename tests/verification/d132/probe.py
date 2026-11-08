"""良性跨盘临时文件探针：两子进程确认落盘与退出，再验证准确清理；无目标或引擎。"""
from pathlib import Path
import json
import os
import subprocess
import sys
import threading
import time

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests', 'tests/verification'):
    sys.path.insert(0, str(ROOT / part))
import psutil
from product_console.security import contracts as c
from verification.d132.scratch import ScratchLease
from verification.d132.acceptance import process_observer


def main():
    out = ROOT / 'runtime/d132/checks/disk-probe-r2'
    out.mkdir(parents=True, exist_ok=False)
    observer = process_observer(time.time(), set(psutil.pids()),
                                {thread.ident for thread in threading.enumerate()})
    lease = ScratchLease(ROOT, receipt_directory=ROOT / 'runtime/d132/probe', observer=observer)
    rows = []
    with lease.environment():
        for name, argv in (
            ('python', [sys.executable, '-I', '-B', '-c',
             'import tempfile,pathlib; p=pathlib.Path(tempfile.mkdtemp(prefix="python-probe-"));'
             '(p/"benign.txt").write_text("scratch probe");print(p)']),
            ('node', ['node', '-e',
             'const fs=require("node:fs"),path=require("node:path"),os=require("node:os");'
             'const p=fs.mkdtempSync(path.join(os.tmpdir(),"node-probe-"));'
             'fs.writeFileSync(path.join(p,"benign.txt"),"scratch probe");console.log(p)'])):
            completed = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=30)
            (out / (name + '.stdout')).write_bytes(completed.stdout)
            (out / (name + '.stderr')).write_bytes(completed.stderr)
            if completed.returncode != 0:
                raise ValueError('D132_PROBE_CHILD_FAILED:' + name)
            directory = Path(completed.stdout.decode('utf8').strip())
            if not directory.is_relative_to(lease.temp):
                raise ValueError('D132_PROBE_NOT_ON_APPROVED_TEMP')
            raw = (directory / 'benign.txt').read_bytes()
            rows.append({'name': name, 'path': str(directory), 'bytes': len(raw),
                         'sha256': c.digest(raw), 'exit_code': completed.returncode})
        lease.validate(tree=True)
    execution = {'schema': 'd132-scratch-disk-probe/1', 'run_id': lease.run_id, 'rows': rows,
                 'Docker_calls': 0, 'browser_starts': 0, 'target_execution': False, 'model_calls': 0}
    (out / 'execution.json').write_bytes(c.encoded(execution))
    cleanup = lease.cleanup(resources_released=True, evidence_saved=True)
    value = {**execution, 'passed': cleanup['deleted'] and not lease.path.exists(),
             'cleanup': cleanup, 'old_results_deleted': False}
    (out / 'result.json').write_bytes(c.encoded(value))
    print(json.dumps(value, ensure_ascii=False))
    return 0 if value['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
