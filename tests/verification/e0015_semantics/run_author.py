"""只串行派发本轮具名纯算法资料；保存原字节日志，不运行旧全组或实际lower。"""
import argparse
import json
from pathlib import Path
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--label', required=True)
    parser.add_argument('--parent-only', action='store_true')
    parser.add_argument('--test', action='append', default=[])
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[3]
    records = root / '实施记录/引擎窗口/E0015_真实求值链修订'
    if not args.label.isascii() or not args.label.replace('-', '').isalnum():
        raise ValueError('unsafe_log_label')
    log = records / ('unit-' + args.label + '.log')
    run = records / ('run-' + args.label + '.json')
    report = records / ('准确源码轻量验证-' + args.label + '.json')
    if any(path.exists() for path in (log, run, report)):
        raise FileExistsError('evidence_must_not_be_overwritten')
    # 子进程只加载准确父清单和白名单作者覆盖；测试发现只指向新增目录。
    script = '''import json,sys,unittest
from pathlib import Path
sys.path.insert(0, 'tests')
from verification.e0015_semantics.frozen_projection import CandidateProjection,PARENT_SHA
p=CandidateProjection(Path.cwd(),parent_only=PARENT_ONLY).install()
l=unittest.TestLoader()
suite=unittest.TestSuite(l.loadTestsFromName(n) for n in TEST_NAMES) if TEST_NAMES else l.discover('tests/verification/e0015_semantics',top_level_dir='tests')
r=unittest.TextTestRunner(verbosity=2).run(suite)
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
    # 捕获字节后再解释，30秒超时保留部分输出；不自动重试同一候选。
    timed_out = False
    try:
        result = subprocess.run(command, cwd=root, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=30)
        raw, code = result.stdout, result.returncode
    except subprocess.TimeoutExpired as error:
        raw, code, timed_out = error.stdout or b'', None, True
    with log.open('xb') as f:
        f.write(raw)
    with run.open('x', encoding='utf-8') as f:
        json.dump({'command': command, 'exit_code': code, 'timeout_seconds': 30,
                   'timed_out': timed_out, 'log': log.as_posix()}, f, ensure_ascii=False, indent=2)
    print(raw.decode('utf-8', errors='replace'))
    return 124 if timed_out else code


if __name__ == '__main__':
    raise SystemExit(main())
