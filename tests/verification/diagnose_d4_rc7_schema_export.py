"""Read one actual schema and return only bounded export-policy classifications."""
import argparse,json
from d4_remote import run_python

SCRIPT=r'''
from pathlib import Path
import hashlib,json,sys
root=Path('/srv/quality-platform-d4-6a76cca0b89a');tools=root/'operator/normal-audit-rc7-v1'
p=tools/'collect_d4_rc7_public.py';assert hashlib.sha256(p.read_bytes()).hexdigest()=='e300bc53a60a81471346da3566d0e8549910b07b5305b32e8d4934a319e81d6b'
source=root/'supervisor/rc7/inventree/7d3181b6-97a1-45c0-b0a6-22c8b45fd2df/contract-source.json'
assert not any(p.is_symlink() for p in (source,*source.parents)) and source.stat().st_size<=4194304
raw=source.read_bytes();sys.path.insert(0,str(tools));import collect_d4_rc7_public as public
issue=public.public_issue(raw,'source.json');assert issue in {None,'private_key_material','concrete_authorization','invalid_public_json','concrete_credential_or_capability'}
document=public.strict_json(raw);sensitive={'password','passwd','private_key','private_key_pem','private_key_bytes','authorization','token','capability_token','access_token','refresh_token','client_secret','secret_key'}
counts={'sensitive_field_occurrences':0,'schema_property_definition_only':0,'other_sensitive_occurrences':0}
def visit(value,parent=None):
 if type(value)is dict:
  for key,item in value.items():
   normalized=key.casefold().replace('-','_')
   if normalized in sensitive or normalized.endswith(('_password','_passwd','_private_key')):
    counts['sensitive_field_occurrences']+=1
    definition=(parent=='properties' and type(item)is dict and item.get('type') in {'string','integer','number','boolean','array','object'}
     and all(item.get(k) in (None,'',{},[]) for k in ('default','example','examples')))
    counts['schema_property_definition_only' if definition else 'other_sensitive_occurrences']+=1
   visit(item,key)
 elif type(value)is list:
  for item in value:visit(item,parent)
visit(document)
assert source.read_bytes()==raw
print(json.dumps({'schema':'d4-rc7-source-export-diagnostic/v1','source_bytes':len(raw),'source_sha256':hashlib.sha256(raw).hexdigest(),'openapi_303':document.get('openapi')=='3.0.3','existing_export_issue':issue,'counts':counts,'raw_values_exported':False,'policy_changed':False,'target_requests':0}))
'''

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute',action='store_true');a=p.parse_args()
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 r=run_python(SCRIPT,label='read-fixed-rc7-schema-export-classification',timeout_seconds=30)
 out={k:r[k] for k in ('exit_code','timed_out','diagnostics')}
 if r['exit_code']==0:out['classification']=json.loads(r['stdout'])
 print(json.dumps(out,ensure_ascii=False));return 0 if r['exit_code']==0 else 1

if __name__=='__main__':raise SystemExit(main())
