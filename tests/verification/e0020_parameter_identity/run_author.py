"""仅串行具名E0020轻量作者检查；原字节日志及失败留存，不派发原生。"""
import argparse
import json
from pathlib import Path
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--label', required=True)
    parser.add_argument('--test', action='append', default=[])
    parser.add_argument('--parent-only', action='store_true')
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[3]
    records = root / '实施记录/引擎窗口/E0020_参数身份与真实求值'
    if not args.label.isascii() or not args.label.replace('-', '').isalnum():
        raise ValueError('invalid_log_label')
    log, run, report = (records / ('unit-' + args.label + '.log'),
                        records / ('run-' + args.label + '.json'),
                        records / ('准确源码轻量验证-' + args.label + '.json'))
    if any(path.exists() for path in (log, run, report)):
        raise FileExistsError('original_evidence_must_not_be_overwritten')
    script = '''import json,sys,unittest
from pathlib import Path
sys.path.insert(0,'tests')
from verification.e0020_parameter_identity.frozen_projection import CandidateProjection,PARENT_SHA
p=CandidateProjection(Path.cwd(),parent_only=PARENT_ONLY).install()
l=unittest.TestLoader()
s=unittest.TestSuite(l.loadTestsFromName(n) for n in TEST_NAMES) if TEST_NAMES else l.discover('tests/verification/e0020_parameter_identity',top_level_dir='tests')
r=unittest.TextTestRunner(verbosity=2).run(s)
d={'parent_composition_sha256':PARENT_SHA,'parent_only':PARENT_ONLY,
   'author_members':{k:{'path':v[0].as_posix(),'sha256':v[2]} for k,v in p.author_members.items()},
   'loaded':p.loaded,'new':{'run':r.testsRun,'failures':[(a.id(),b) for a,b in r.failures],
   'errors':[(a.id(),b) for a,b in r.errors],'skipped':[(a.id(),b) for a,b in r.skipped]},
   'host_python':sys.version,'source_lower_runs':0,'native_runs':0,'target_runs':0,'product_ai_calls':0}
with Path(REPORT).open('x',encoding='utf-8') as f:json.dump(d,f,ensure_ascii=False,indent=2)
p.close()
raise SystemExit(not r.wasSuccessful())
'''
    script = ('PARENT_ONLY=' + repr(args.parent_only) + '\nTEST_NAMES=' + repr(args.test)
              + '\nREPORT=' + repr(report.as_posix()) + '\n' + script)
    command = [sys.executable, '-X', 'utf8', '-B', '-c', script]
    timed_out = False
    try:
        result = subprocess.run(command, cwd=root, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=30)
        raw, code = result.stdout, result.returncode
    except subprocess.TimeoutExpired as error:
        raw, code, timed_out = error.stdout or b'', None, True
    log.write_bytes(raw)
    with run.open('x', encoding='utf-8') as handle:
        json.dump({'command': command, 'exit_code': code, 'timed_out': timed_out,
                   'timeout_seconds': 30, 'log': log.as_posix()}, handle, ensure_ascii=False, indent=2)
    print(raw.decode('utf-8', errors='replace'))
    return 124 if timed_out else code


if __name__ == '__main__':
    raise SystemExit(main())
