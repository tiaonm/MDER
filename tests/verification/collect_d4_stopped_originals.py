"""Read only fixed RC4 manifest/journal/unknown; preserve bytes and DB lineage."""
import base64,json,hashlib,sys
from datetime import datetime,timezone
from pathlib import Path
from uuid import uuid4
from d4_remote import run_python
SCRIPT=r'''import sys,json,hashlib,base64
from pathlib import Path
import psycopg
from psycopg.rows import dict_row
assert sys.dont_write_bytecode
root=Path('/srv/quality-platform-d4-6a76cca0b89a');assert json.loads((root/'owner.json').read_bytes())['session']=='6a76cca0b89a'
run='a4cb226f-6fd3-4360-aa84-12cfee1edca3';op='71417056-0b45-4911-96a0-e35dd8e46a38'
a=json.loads((root/'preparation-secrets/rc4/db-admin.json').read_bytes());assert a['dbname']=='quality_d4_rc4'
with psycopg.connect(**a,row_factory=dict_row,connect_timeout=3) as db:
 db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY');db.execute("SET LOCAL statement_timeout='3000ms'");db.execute("SET LOCAL lock_timeout='1000ms'")
 m=db.execute('SELECT manifest FROM d2.runs WHERE run_id=%s',(run,)).fetchone()['manifest']
 u=db.execute('SELECT envelope,digest FROM d2.d4_unknowns WHERE operation_id=%s',(op,)).fetchone()
 row=db.execute("SELECT body FROM d2.entities WHERE kind='Run' AND id=%s",(run,)).fetchone()['body']
 assert m['operation_id']==op and m['run_id']==run
 state={k:row[k] for k in ('execution_state','cleanup_state','row_version')}
 canon=lambda v:json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
 assert hashlib.sha256(canon(u['envelope'])).hexdigest()==u['digest']
 values={'manifest.json':(canon(m)+b'\n','PostgreSQL d2.runs.manifest JSONB SELECT; canonical UTF-8 + LF materialization, not original HTTP wire'),
 'journal.json':((root/'supervisor/rc4/inventree'/op/'journal.json').read_bytes(),'original durable journal raw bytes'),
 'unknown.json':((root/'supervisor/rc4/inventree'/op/'receipt.json').read_bytes(),'original signed receipt raw bytes'),
 'receipt-public.pem':((root/'control-secrets/rc4/receipt-public.pem').read_bytes(),'original public verification key')}
 assert hashlib.sha256(values['journal.json'][0]).hexdigest()=='c01b3ab2bd67f808692c2b7678aa0022a0ff0f97aa9cd077e81d00d585036ba1'
 assert hashlib.sha256(values['unknown.json'][0]).hexdigest()=='79c1c4320b75548518e4fdc967c474f84c524b61c109212fdb4161c7c627b885'
 assert json.loads(values['unknown.json'][0])==u['envelope']
 j=json.loads(values['journal.json'][0]);assert j['manifest_digest']==hashlib.sha256(canon(m)).hexdigest()
 print(json.dumps({'schema':'d4-stopped-original-readonly-acquisition/v1','source_database':'quality_d4_rc4','read_only':True,'state':state,'manifest_canonical_digest':hashlib.sha256(canon(m)).hexdigest(),'unknown_digest':u['digest'],'files':{n:{'sha256':hashlib.sha256(b).hexdigest(),'size_bytes':len(b),'lineage':s,'base64':base64.b64encode(b).decode()} for n,(b,s) in values.items()}}))
'''
def main():
 if '--execute' not in sys.argv:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 r=run_python(SCRIPT,label='collect-stopped-original-complete',timeout_seconds=25)
 if r['exit_code']!=0:print(json.dumps(r));return 1
 b=json.loads(r['stdout']);out=Path('runtime/d4/stopped-originals')/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-')+uuid4().hex[:8]);out.mkdir(parents=True)
 for name,v in b['files'].items():
  raw=base64.b64decode(v.pop('base64'),validate=True);assert len(raw)==v['size_bytes'] and hashlib.sha256(raw).hexdigest()==v['sha256'];(out/name).write_bytes(raw)
 b['transport']=r['diagnostics'];(out/'acquisition.json').write_text(json.dumps(b,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
 print(json.dumps({'directory':str(out),'files':b['files'],'state':b['state'],'manifest_digest':b['manifest_canonical_digest'],'unknown_digest':b['unknown_digest']},ensure_ascii=False));return 0
if __name__=='__main__':raise SystemExit(main())
