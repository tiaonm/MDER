# 修复／比较表显式准备，先备份再建新表；默认CLI不执行任何变更。
"""Explicit new-table preparation after private backup, never on a GET."""
import argparse
from datetime import datetime,timezone
import json
import os
from pathlib import Path
import subprocess
import uuid
from workspace_layout import workspace_root
import psycopg
from ..environment import read_credentials
from .contracts import digest


# 记录未恢复验证的备份摘要，再在事务内核列和主键、授予仅追加权限；旧表和原结果不重写。
def prepare(root):
    root=Path(root).resolve()
    folder=root/'runtime/d29/private/schema'/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:8])
    folder.mkdir(parents=True,exist_ok=False)
    settings=read_credentials(root)['admin'];backup=folder/'database-before.dump'
    env={**os.environ,'PGPASSWORD':settings['password'],'PGCLIENTENCODING':'UTF8'}
    try:
        result=subprocess.run([str(root/'tools/postgres16/pgsql/bin/pg_dump.exe'),'--host',settings['host'],'--port',str(settings['port']),
            '--username',settings['user'],'--dbname',settings['dbname'],'--format=custom','--no-password','--file',str(backup)],
            env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120,
            creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    finally:env.pop('PGPASSWORD',None)
    if result.returncode or not backup.is_file() or not backup.stat().st_size:raise RuntimeError('RETEST_BACKUP_FAILED_NO_SCHEMA_CHANGE')
    receipt={'schema':'security-retest-prepare/v1','backup':backup.relative_to(root).as_posix(),'backup_sha256':digest(backup.read_bytes()),
             'backup_bytes':backup.stat().st_size,'backup_restore_verified':False,'old_tables_changed':False,'prepared':False}
    with (folder/'before.json').open('x',encoding='utf-8') as stream:json.dump(receipt,stream,indent=2)
    with psycopg.connect(**settings,connect_timeout=5) as db:
        db.execute("SET LOCAL lock_timeout='5s'");db.execute("SET LOCAL statement_timeout='15s'")
        db.execute("SELECT pg_advisory_xact_lock(hashtextextended('security.retests.schema.v1',0))")
        db.execute("""CREATE TABLE IF NOT EXISTS d9_product.security_retests (
            workspace text NOT NULL,kind text NOT NULL CHECK(kind IN ('repair','comparison')),id text NOT NULL,
            payload jsonb NOT NULL,payload_sha256 text NOT NULL,created_at text NOT NULL,PRIMARY KEY(workspace,kind,id))""")
        columns=dict(db.execute("SELECT column_name,data_type FROM information_schema.columns WHERE table_schema='d9_product' AND table_name='security_retests'").fetchall())
        if columns!={'workspace':'text','kind':'text','id':'text','payload':'jsonb','payload_sha256':'text','created_at':'text'}:raise RuntimeError('RETEST_SCHEMA_CONFLICT')
        primary=db.execute("""SELECT array_agg(a.attname::text ORDER BY k.ord) FROM pg_constraint c
            JOIN LATERAL unnest(c.conkey) WITH ORDINALITY k(attnum,ord) ON true
            JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.attnum
            WHERE c.conrelid='d9_product.security_retests'::regclass AND c.contype='p'""").fetchone()[0]
        if primary!=['workspace','kind','id']:raise RuntimeError('RETEST_PRIMARY_KEY_CONFLICT')
        db.execute('REVOKE UPDATE,DELETE,TRUNCATE ON d9_product.security_retests FROM d9_console')
        db.execute('GRANT SELECT,INSERT ON d9_product.security_retests TO d9_console')
    receipt['prepared']=True
    with (folder/'result.json').open('x',encoding='utf-8') as stream:json.dump(receipt,stream,indent=2)
    return {'prepared':True,'receipt':(folder/'result.json').relative_to(root).as_posix(),'old_tables_changed':False}


# --execute是实际准备门，异常只输出具名错误或类型，不泄漏凭据原文。
def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--execute',action='store_true');args=parser.parse_args()
    if not args.execute:print(json.dumps({'prepared':False,'requires_explicit_execution':True}));return 0
    try:print(json.dumps(prepare(workspace_root(__file__))));return 0
    except Exception as exc:
        print(json.dumps({'prepared':False,'error':str(exc) if isinstance(exc,RuntimeError) and str(exc).startswith('RETEST_') else type(exc).__name__}));return 1


if __name__=='__main__':raise SystemExit(main())
