"""One fixed normal mTLS retirement of the audited final Control/Paperless pair.

Default is inert. No signal, force removal, business call, retry or selector.
"""
import argparse,json
try:from .transport import run_python
except ImportError:from transport import run_python

RETIRER_SHA='02fd1d5e09cce3ed58dcdb154ffe3e0b17a5b0dd312316474e8c638aedc2d2ca'
SCRIPT=r'''
from pathlib import Path
import hashlib,runpy,sys
path=Path('/srv/quality-platform-d4-6a76cca0b89a/operator/gpg-operations-v1/retire_final_pair.py')
assert not any(p.is_symlink() for p in (path,*path.parents))
assert hashlib.sha256(path.read_bytes()).hexdigest()==RETIRER_SHA_VALUE
sys.argv=[str(path),'--phase','final-pair','--execute']
runpy.run_path(str(path),run_name='__main__')
'''

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--execute',action='store_true');args=parser.parse_args(argv)
    if not args.execute:
        print(json.dumps({'prepared_only':True,'task_reads':0,'task_writes':0,'shutdown_requests':0,'signals_sent':0,'business_actions':0}));return 0
    result=run_python(SCRIPT.replace('RETIRER_SHA_VALUE',repr(RETIRER_SHA)),label='retire-gpg-final-ready-pair-mtls-only',timeout_seconds=240)
    output={key:result[key] for key in ('exit_code','timed_out','diagnostics')}
    if result['exit_code']==0 and not result['timed_out']:output['result']=json.loads(result['stdout'].splitlines()[-1])
    print(json.dumps(output,ensure_ascii=False));return 0 if result['exit_code']==0 and not result['timed_out'] else 1

if __name__=='__main__':raise SystemExit(main())
