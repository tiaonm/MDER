"""Deploy only the actual seven-Run final-pair retirement closure."""
import argparse,base64,hashlib,json
from pathlib import Path
from d4_remote import run_python
PINS={'retire_final_pair.py':'02fd1d5e09cce3ed58dcdb154ffe3e0b17a5b0dd312316474e8c638aedc2d2ca',
 'finish_final.py':'3f2d7c0722ad853828072a7f2a185c366d7d28c88493e9385e82ff2abd5f325d'}
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute',action='store_true');a=p.parse_args()
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 payloads={}
 for name,digest in PINS.items():
  path=Path(__file__).parent/'d4_gpg_operations'/name;assert not path.is_symlink()
  raw=path.read_bytes();assert hashlib.sha256(raw).hexdigest()==digest;payloads[name]=base64.b64encode(raw).decode('ascii')
 script=r'''
from pathlib import Path
import base64,hashlib,json,os
root=Path('/srv/quality-platform-d4-6a76cca0b89a');directory=root/'operator/gpg-operations-v1'
assert json.loads((root/'owner.json').read_bytes())['session']=='6a76cca0b89a'
assert directory.is_dir() and not any(p.is_symlink() for p in (directory,*directory.parents))
pins=PINS_VALUE;payloads=PAYLOADS_VALUE
for name,digest in pins.items():
 path=directory/name;assert not path.exists() and not path.is_symlink()
 assert hashlib.sha256(base64.b64decode(payloads[name],validate=True)).hexdigest()==digest
for name,digest in pins.items():
 with (directory/name).open('xb') as stream:
  os.fchmod(stream.fileno(),0o444);stream.write(base64.b64decode(payloads[name],validate=True));stream.flush();os.fsync(stream.fileno())
print(json.dumps({'deployed':pins,'resource_mutations':0,'business_actions':0}))
'''.replace('PINS_VALUE',repr(PINS)).replace('PAYLOADS_VALUE',repr(payloads))
 r=run_python(script,label='deploy-fixed-gpg-final-pair-sources',timeout_seconds=30)
 out={k:r[k] for k in ('exit_code','timed_out','diagnostics')}
 if r['exit_code']==0:out['result']=json.loads(r['stdout'])
 print(json.dumps(out,ensure_ascii=False));return 0 if r['exit_code']==0 else 1
if __name__=='__main__':raise SystemExit(main())
