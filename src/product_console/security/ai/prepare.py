# 显式AI记录表准备入口，先保存原库备份再新增表/索引/授权；GET和普通构造不调用。
"""Explicit additive schema preparation with a private before-database backup."""
from pathlib import Path
import json
import os
import subprocess
import uuid
import psycopg
from ...environment import read_credentials
from ...store import timestamp
from ..contracts import encoded,digest

# pg_dump成功、备份存在且非空后才进入DDL事务，备份恢复仍标restore_tested=False。
# 精确核列类型与主键，冲突回滚；应用角色只SELECT/INSERT，不能UPDATE/DELETE/TRUNCATE原件。
# 口令只放这次子进程环境，finally移除本地环境副本，不更改全局环境或输出密码。
def prepare(root):
    root=Path(root).resolve();folder=root/'runtime/d113/private/schema'/uuid.uuid4().hex
    folder.mkdir(parents=True,exist_ok=False);backup=folder/'database-before.dump'
    settings=read_credentials(root)['admin']; env={**os.environ,'PGPASSWORD':settings['password'],'PGCLIENTENCODING':'UTF8'}
    try:
        result=subprocess.run([str(root/'tools/postgres16/pgsql/bin/pg_dump.exe'),'--host',settings['host'],'--port',str(settings['port']),
            '--username',settings['user'],'--dbname',settings['dbname'],'--format=custom','--no-password','--file',str(backup)],
            env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120,
            creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    finally:env.pop('PGPASSWORD',None)
    (folder/'pg_dump.stdout').write_bytes(result.stdout);(folder/'pg_dump.stderr').write_bytes(result.stderr)
    if result.returncode or not backup.is_file() or not backup.stat().st_size:raise RuntimeError('AI_BACKUP_FAILED_NO_CHANGE')
    receipt={'schema':'security-ai-prepare/1','created_at':timestamp(),'backup':backup.relative_to(root).as_posix(),
        'backup_bytes':backup.stat().st_size,'backup_sha256':digest(backup.read_bytes()),'restore_tested':False,'old_tables_changed':False}
    (folder/'before.json').write_bytes(encoded(receipt))
    with psycopg.connect(**settings,connect_timeout=5)as db:
        db.execute("SET LOCAL lock_timeout='5s'");db.execute("SET LOCAL statement_timeout='15s'")
        db.execute("SELECT pg_advisory_xact_lock(hashtextextended('security.ai.schema.v1',0))")
        db.execute("""CREATE TABLE IF NOT EXISTS d9_product.security_ai_records (
            workspace text NOT NULL,kind text NOT NULL CHECK(kind IN ('job','event','experience','setting','comparison')),
            id text NOT NULL,subject text NOT NULL,payload jsonb NOT NULL,payload_sha256 text NOT NULL,
            created_at text NOT NULL,PRIMARY KEY(workspace,kind,id))""")
        columns=dict(db.execute("SELECT column_name,data_type FROM information_schema.columns WHERE table_schema='d9_product' AND table_name='security_ai_records'").fetchall())
        if columns!={'workspace':'text','kind':'text','id':'text','subject':'text','payload':'jsonb','payload_sha256':'text','created_at':'text'}:raise RuntimeError('AI_SCHEMA_CONFLICT')
        primary=db.execute("""SELECT array_agg(a.attname::text ORDER BY k.ord) FROM pg_constraint c
            JOIN LATERAL unnest(c.conkey) WITH ORDINALITY k(attnum,ord) ON true
            JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.attnum
            WHERE c.conrelid='d9_product.security_ai_records'::regclass AND c.contype='p'""").fetchone()[0]
        if primary!=['workspace','kind','id']:raise RuntimeError('AI_PRIMARY_KEY_CONFLICT')
        db.execute('CREATE INDEX IF NOT EXISTS security_ai_subject_v1 ON d9_product.security_ai_records(workspace,kind,subject)')
        db.execute('REVOKE UPDATE,DELETE,TRUNCATE ON d9_product.security_ai_records FROM d9_console')
        db.execute('GRANT SELECT,INSERT ON d9_product.security_ai_records TO d9_console')
    receipt['prepared']=True;(folder/'result.json').write_bytes(encoded(receipt));return receipt
