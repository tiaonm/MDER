"""Read one failed management guard; emit only literal source-defined reasons."""
import argparse,json
from d4_remote import run_python

SCRIPT=r'''
from pathlib import Path
import ast,hashlib,json
root=Path('/srv/quality-platform-d4-6a76cca0b89a');events=root/'operator-events/20261024T093311Z-76541adb'
record=json.loads((events/'unconfirmed.json').read_bytes());private=root/'operator-runs/rc7-normal-shutdown/20261024T093311Z-96d91559/stderr.txt';raw=private.read_bytes()
assert hashlib.sha256(raw).hexdigest()=='ed63fc2bcd70a249b2bd8a19e4aeca8d906918befc46420d08407b04cdda5c65'
tool=root/'operator/normal-shutdown-rc7-v1/retire_d4_first_rc7_services.py';assert hashlib.sha256(tool.read_bytes()).hexdigest()=='a97e715c5f21612b31f9996336a69a67ea5ce385e234f69bbb0dc437ad8f36fb'
namespace={};tree=ast.parse(tool.read_bytes());pins={}
for node in tree.body:
 if isinstance(node,ast.Assign) and isinstance(node.targets[0],ast.Name) and node.targets[0].id=='PINS':
  for key,value in zip(node.value.keys,node.value.values):
   assert isinstance(key,ast.BinOp) and isinstance(key.right,ast.Constant) and isinstance(value,ast.Constant)
   pins[root/key.right.value]=value.value
literals=set()
for source,digest in [(tool,'a97e715c5f21612b31f9996336a69a67ea5ce385e234f69bbb0dc437ad8f36fb'),*pins.items()]:
 content=source.read_bytes();assert hashlib.sha256(content).hexdigest()==digest
 for node in ast.walk(ast.parse(content)):
  if isinstance(node,ast.Constant) and type(node.value)is str and 0<len(node.value)<=180 and '\n' not in node.value:literals.add(node.value)
text=raw.decode('utf-8',errors='strict');last=text.splitlines()[-1] if text.splitlines() else ''
matched=[value for value in literals if last=='ValueError: '+value or last=='RuntimeError: '+value]
roles={'control','supervisor-inventree'}
assert set(record.get('shutdown_dispatch_intents',[]))<=roles and set(record.get('completed_roles',[]))<=roles
print(json.dumps({'source_defined_guard':matched[0] if len(matched)==1 else None,'shutdown_dispatch_intents':record.get('shutdown_dispatch_intents',[]),'completed_roles':record.get('completed_roles',[]),'pending_marker_retains_responsibility':record.get('pending_marker_retains_responsibility'),'stop_attempt_count':len(record.get('last_role_stop_attempts',[])),'stderr_sha256':hashlib.sha256(raw).hexdigest(),'raw_error_exported':False}))
'''

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute',action='store_true');a=p.parse_args()
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 r=run_python(SCRIPT,label='read-fixed-rc7-first-shutdown-guard',timeout_seconds=30);out={k:r[k] for k in ('exit_code','timed_out','diagnostics')}
 if r['exit_code']==0:out['guard']=json.loads(r['stdout'])
 print(json.dumps(out,ensure_ascii=False));return 0 if r['exit_code']==0 else 1

if __name__=='__main__':raise SystemExit(main())
