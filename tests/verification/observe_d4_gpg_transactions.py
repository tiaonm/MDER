"""Observe owned DB transaction counts only; never export SQL text or end sessions."""
import argparse,json
from d4_remote import run_python

SCRIPT=r'''
from pathlib import Path
import json,time
import psycopg
from psycopg.rows import dict_row
root=Path('/srv/quality-platform-d4-6a76cca0b89a');path=root/'preparation-secrets/rc7-gpg-v1/db-admin.json'
assert not any(p.is_symlink() for p in (path,*path.parents));credential=json.loads(path.read_bytes())
assert set(credential)=={'host','port','dbname','user','password'} and {k:credential[k] for k in ('host','port','dbname','user')}=={'host':'127.0.0.1','port':15442,'dbname':'quality_d4_rc7_gpg_v1','user':'d4_admin'}
rows=[]
with psycopg.connect(**credential,autocommit=True,connect_timeout=3,row_factory=dict_row) as db:
 db.execute("SET statement_timeout='3000ms'")
 for index in range(10):
  db.execute('SELECT pg_stat_clear_snapshot()')
  row=db.execute("""SELECT count(*) FILTER(WHERE state='active') AS active,
   count(*) FILTER(WHERE state IN ('idle in transaction','idle in transaction (aborted)')) AS idle_in_transaction,
   count(*) FILTER(WHERE xact_start IS NOT NULL) AS open_transactions,
   count(*) FILTER(WHERE state='active' AND query LIKE '%%SELECT r.run_id FROM d2.runs r JOIN d2.entities%%') AS known_deadline_scan_active
   FROM pg_stat_activity WHERE datname='quality_d4_rc7_gpg_v1' AND pid<>pg_backend_pid()""").fetchone()
  row|=db.execute("SELECT count(*) AS prepared FROM pg_prepared_xacts WHERE database='quality_d4_rc7_gpg_v1'").fetchone()
  assert all(type(v)is int for v in row.values());rows.append(row);time.sleep(.2)
credential.clear()
print(json.dumps({'schema':'d4-rc7-gpg-v1-count-only-transaction-observation/v1','observations':rows,'zero_observations':sum(all(row[k]==0 for k in ('active','idle_in_transaction','open_transactions','prepared')) for row in rows),'query_text_exported':False,'database_mutations':0,'sessions_terminated':0}))
'''

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute',action='store_true');a=p.parse_args()
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 r=run_python(SCRIPT,label='observe-owned-gpg-transaction-counts',timeout_seconds=30);out={k:r[k] for k in ('exit_code','timed_out','diagnostics')}
 if r['exit_code']==0:out['observation']=json.loads(r['stdout'])
 print(json.dumps(out,ensure_ascii=False));return 0 if r['exit_code']==0 else 1

if __name__=='__main__':raise SystemExit(main())
