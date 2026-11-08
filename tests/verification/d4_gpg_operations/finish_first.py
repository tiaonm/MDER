"""Run only the fixed metadata finalizer on the already-owned host.

No task I/O without --execute. This does not rerun the original retirement.
"""
import argparse,json
try:from .transport import run_python
except ImportError:from transport import run_python

FINALIZER_SHA='4a6ea7d957a8aa1af370332fd952611c1ed59874765bb48c1e47a388b9dc98a9'
SCRIPT=r'''
from pathlib import Path
import hashlib,runpy,sys
path=Path('/srv/quality-platform-d4-6a76cca0b89a/operator/gpg-operations-v1/finalize_first_metadata.py')
assert not any(p.is_symlink() for p in (path,*path.parents))
assert hashlib.sha256(path.read_bytes()).hexdigest()==FINALIZER_SHA_VALUE
sys.argv=[str(path),'--execute']
runpy.run_path(str(path),run_name='__main__')
'''

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--execute',action='store_true');args=parser.parse_args(argv)
    if not args.execute:
        print(json.dumps({'prepared_only':True,'task_reads':0,'task_writes':0,'resource_mutations':0}));return 0
    result=run_python(SCRIPT.replace('FINALIZER_SHA_VALUE',repr(FINALIZER_SHA)),label='finalize-gpg-first-retirement-metadata-only',timeout_seconds=80)
    output={key:result[key] for key in ('exit_code','timed_out','diagnostics')}
    if result['exit_code']==0 and not result['timed_out']:output['result']=json.loads(result['stdout'].splitlines()[-1])
    print(json.dumps(output,ensure_ascii=False));return 0 if result['exit_code']==0 and not result['timed_out'] else 1

if __name__=='__main__':raise SystemExit(main())
