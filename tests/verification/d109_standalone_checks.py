# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Launcher guard controls only: never dispatches the acceptance worker."""
from hashlib import sha256
import json
import msvcrt
import os
from pathlib import Path
import subprocess
import sys
ROOT=Path(__file__).resolve().parents[2]
HOME=ROOT/'runtime/d109/source-review-20261103-v1'


def run():
    out=HOME/'launcher-guards-02';out.mkdir(exist_ok=False)
    binding=HOME/'d109-candidate-r3-revision2-binding.json'
    wrapper=ROOT/'tools/native_rules_v1/d109_standalone.py'
    base=[sys.executable,'-I','-B','-X','utf8',str(wrapper),'--binding-file',str(binding.relative_to(ROOT)),
          '--binding-sha256',sha256(binding.read_bytes()).hexdigest()]
    rows=[]
    def call(label,cmd,expected):
        result=subprocess.run(cmd,cwd=ROOT,capture_output=True,timeout=30,creationflags=subprocess.CREATE_NO_WINDOW)
        (out/(label+'.stdout.log')).write_bytes(result.stdout);(out/(label+'.stderr.log')).write_bytes(result.stderr)
        rows.append({'name':label,'ok':result.returncode==expected,'exit_code':result.returncode,'expected_exit_code':expected})
    call('wrong_binding_digest',[*base[:-1],'0'*64],1)
    fd=os.open(HOME/'standalone.lock',os.O_CREAT|os.O_RDWR)
    try:
        if not os.fstat(fd).st_size:os.write(fd,b'0')
        os.lseek(fd,0,os.SEEK_SET);msvcrt.locking(fd,msvcrt.LK_NBLCK,1)
        try:call('existing_owner_blocks_second_dispatch',base,2)
        finally:os.lseek(fd,0,os.SEEK_SET);msvcrt.locking(fd,msvcrt.LK_UNLCK,1)
    finally:os.close(fd)
    # Compilation of trusted launcher source, not source supplied for analysis.
    compile(wrapper.read_bytes(),str(wrapper),'exec')
    rows.append({'name':'trusted_wrapper_compiles','ok':True})
    value={'ok':all(r['ok'] for r in rows),'checks':rows,'native_dispatches':0,'target_apps_started':False,'model_calls':0}
    (out/'result.json').write_text(json.dumps(value,ensure_ascii=False,indent=2),encoding='utf8')
    print(json.dumps(value));return 0 if value['ok'] else 1


if __name__=='__main__':raise SystemExit(run())
