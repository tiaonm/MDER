"""Single existing launcher support. Exact binding, exclusive owner, full logs.

No application shutdown, Docker/WSL manipulation, downloads or target execution.
"""
import argparse
from hashlib import sha256
import json
import msvcrt
import os
from pathlib import Path
import subprocess
import sys
import time
import uuid

ROOT=Path(__file__).resolve().parents[2]
HOME=ROOT/'runtime/d112/project-planning-20261103-v1'


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--binding-file',required=True)
    parser.add_argument('--binding-sha256',required=True);parser.add_argument('--agent',action='store_true')
    args=parser.parse_args()
    path=(ROOT/args.binding_file).resolve()
    if path.parent!=HOME or sha256(path.read_bytes()).hexdigest()!=args.binding_sha256:
        raise ValueError('EXACT_D112_BINDING_REQUIRED')
    body=json.loads(path.read_bytes())
    if body.get('schema')not in ('d112-binding/1','d112-ui-binding/1'):raise ValueError('D112_METHOD_REQUIRED')
    for ref in body['files']:
        file=(ROOT/ref['path']).resolve()
        if not file.is_relative_to(ROOT) or file.stat().st_size!=ref['bytes'] or sha256(file.read_bytes()).hexdigest()!=ref['sha256']:
            raise ValueError('BOUND_FILE_CHANGED:'+ref['path'])
    for previous in HOME.glob('run-*/result.json'):
        value=json.loads(previous.read_bytes())
        if value.get('status')=='passed' and value.get('binding',{}).get('sha256')==args.binding_sha256:
            print('This exact D112 acceptance is already complete. Nothing dispatched. Results:',previous)
            return 0
    fd=os.open(HOME/'standalone.lock',os.O_CREAT|os.O_RDWR)
    locked=False
    try:
        if os.fstat(fd).st_size==0:os.write(fd,b'0')
        os.lseek(fd,0,os.SEEK_SET)
        try: msvcrt.locking(fd,msvcrt.LK_NBLCK,1);locked=True
        except OSError:
            print('An existing D112 launcher owns this acceptance. Nothing dispatched.');return 2
        out=HOME/('launcher-'+time.strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:6]);out.mkdir(exist_ok=False)
        (out/'owner.json').write_text(json.dumps({'pid':os.getpid(),'binding_sha256':args.binding_sha256,'started_at':time.time()}),encoding='utf8')
        method='verification/d112_ui_acceptance.py'if body['schema']=='d112-ui-binding/1'else'verification/d112_platform.py'
        command=[sys.executable,'-I','-B','-X','utf8',str(ROOT/method),
                 '--binding',args.binding_file,'--reuse-completed']
        if args.agent: command.append('--agent')
        print('Keep this window, Docker and proxy running. Do not start another copy.',flush=True)
        print('For manual execution, exit all Codex windows normally. No program will be closed for you.',flush=True)
        before=set(HOME.glob('run-*'))
        with (out/'stdout.log').open('xb') as stdout,(out/'stderr.log').open('xb') as stderr:
            child=subprocess.Popen(command,cwd=ROOT,stdout=stdout,stderr=stderr,creationflags=subprocess.CREATE_NO_WINDOW)
            code=child.wait()
        runs=[p for p in HOME.glob('run-*') if p not in before]
        result_path=runs[0]/'result.json' if len(runs)==1 else None
        result=json.loads(result_path.read_bytes()) if result_path and result_path.is_file() else None
        ok=code==0 and result and result['status']=='passed'
        summary={'exit_code':code,'accepted':bool(ok),'result_path':str(result_path) if result_path else None,
                 'status':result.get('status') if result else 'not_dispatched_or_incomplete',
                 'old_results_preserved':True,'target_apps_started':False,'model_calls':0}
        (out/'result.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2),encoding='utf8')
        print('D112 acceptance:',summary['status']);print('Results:',summary['result_path'])
        print('Reopen Codex and ask it to read D112 results. Do not run this entry again blindly.')
        return 0 if ok else code or 1
    finally:
        if locked:
            os.lseek(fd,0,os.SEEK_SET);msvcrt.locking(fd,msvcrt.LK_UNLCK,1)
        os.close(fd)


if __name__=='__main__':raise SystemExit(main())
