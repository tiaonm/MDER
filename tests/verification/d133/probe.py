"""仅验证修订后的D盘临时目录观察/清理，不启动引擎、平台或目标。"""
from pathlib import Path
import json
import subprocess
import sys
import threading
import time

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests', 'tests/verification'):
    sys.path.insert(0, str(ROOT / part))
import psutil
from product_console.security import contracts as c
from verification.d132.acceptance import process_observer
from verification.d132.scratch import ScratchLease


def main():
    out = ROOT / 'runtime/d133/checks/disk-probe-r1'
    out.mkdir(parents=True, exist_ok=False)
    observer = process_observer(time.time(), set(psutil.pids()),
                                {thread.ident for thread in threading.enumerate()})
    lease = ScratchLease(ROOT, receipt_directory=ROOT / 'runtime/d132/probe', observer=observer)
    rows = []
    try:
        with lease.environment():
            for name, argv in (
                ('python', [sys.executable, '-I', '-B', '-c',
                 'import tempfile,pathlib; p=pathlib.Path(tempfile.mkdtemp(prefix="python-probe-"));'
                 '(p/"benign.txt").write_text("scratch probe");print(p)']),
                ('node', ['node', '-e',
                 'const fs=require("node:fs"),path=require("node:path"),os=require("node:os");'
                 'const p=fs.mkdtempSync(path.join(os.tmpdir(),"node-probe-"));'
                 'fs.writeFileSync(path.join(p,"benign.txt"),"scratch probe");console.log(p)'])):
                done = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=30)
                (out / (name + '.stdout')).write_bytes(done.stdout)
                (out / (name + '.stderr')).write_bytes(done.stderr)
                if done.returncode != 0:
                    raise ValueError('D133_PROBE_CHILD_FAILED:' + name)
                path = Path(done.stdout.decode('utf8').strip())
                if not path.is_relative_to(lease.temp):
                    raise ValueError('D133_PROBE_NOT_ON_APPROVED_TEMP')
                raw = (path / 'benign.txt').read_bytes()
                # 先留C盘诊断材料，删除D盘临时副本不损失本次验证依据。
                (out / (name + '.benign.txt')).write_bytes(raw)
                rows.append({'name': name, 'path': str(path), 'bytes': len(raw),
                             'sha256': c.digest(raw), 'exit_code': done.returncode})
            lease.validate(tree=True)
        execution = {'schema': 'd133-helper-disk-probe/1', 'run_id': lease.run_id,
                     'rows': rows, 'Docker_calls': 0, 'browser_starts': 0,
                     'target_execution': False, 'model_calls': 0}
        (out / 'execution.json').write_bytes(c.encoded(execution))
        cleanup = lease.cleanup(resources_released=True, evidence_saved=True)
        value = {**execution, 'passed': cleanup['deleted'] and not lease.path.exists(),
                 'cleanup': cleanup, 'old_results_deleted': False}
    except Exception as error:
        # 探针异常不冒称资源闭合；旧清理回执及新租约均保留，不自动重试。
        value = {'schema': 'd133-helper-disk-probe/1', 'passed': False,
                 'run_id': lease.run_id, 'error_type': type(error).__name__,
                 'error': str(error), 'scratch_retained': lease.path.exists(), 'rows': rows}
    (out / 'result.json').write_bytes(c.encoded(value))
    print(json.dumps(value, ensure_ascii=False))
    return 0 if value['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
