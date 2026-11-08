"""显式准备外部资料追加表，修改前保存schema和已有资料；不由GET触发。"""
from pathlib import Path
import uuid
import psycopg
from ...environment import read_credentials
from ...store import timestamp
from .rule_prepare import _dump,_put


def prepare(root):
    """仅在本轮已批准的本机数据库启停/准备流程中调用，不改变旧规则表。"""
    root=Path(root).resolve(strict=True)
    folder=root/'runtime/d117/private/schema'/uuid.uuid4().hex;folder.mkdir(parents=True,exist_ok=False)
    settings=read_credentials(root)['admin'];committed=False
    receipt={'schema':'experience-rule-datasets-prepare/1','created_at':timestamp(),'backups':[],
        'old_tables_changed':False,'restore_tested':False}
    try:
        with psycopg.connect(**settings,connect_timeout=5)as db:
            db.execute("SET LOCAL lock_timeout='5s'");db.execute("SET LOCAL statement_timeout='15s'")
            db.execute("SELECT pg_advisory_xact_lock(hashtextextended('rules.datasets.schema.v1',0))")
            existed=db.execute("SELECT to_regclass('d9_product.security_rule_dataset_records')").fetchone()[0]is not None
            receipt['backups'].append(_dump(root,folder,settings,'schema-before',['--schema-only','--schema=d9_product']))
            if existed:receipt['backups'].append(_dump(root,folder,settings,'dataset-before',
                ['--data-only','--table=d9_product.security_rule_dataset_records']))
            _put(folder/'before.json',receipt)
            db.execute("""CREATE TABLE IF NOT EXISTS d9_product.security_rule_dataset_records(
                workspace text NOT NULL,kind text NOT NULL CHECK(kind='dataset'),id text NOT NULL,
                subject text NOT NULL,payload jsonb NOT NULL,payload_sha256 text NOT NULL,created_at text NOT NULL,
                PRIMARY KEY(workspace,kind,id))""")
            columns=dict(db.execute("""SELECT column_name,data_type FROM information_schema.columns
                WHERE table_schema='d9_product' AND table_name='security_rule_dataset_records'""").fetchall())
            if columns!={k:'jsonb'if k=='payload'else'text'for k in
                ['workspace','kind','id','subject','payload','payload_sha256','created_at']}:
                raise RuntimeError('RULE_DATASET_SCHEMA_CONFLICT')
            nullable=db.execute("""SELECT column_name FROM information_schema.columns WHERE
                table_schema='d9_product' AND table_name='security_rule_dataset_records' AND is_nullable!='NO'""").fetchall()
            primary=db.execute("""SELECT array_agg(a.attname::text ORDER BY k.ord)
                FROM pg_constraint c JOIN LATERAL unnest(c.conkey) WITH ORDINALITY k(attnum,ord) ON true
                JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.attnum
                WHERE c.conrelid='d9_product.security_rule_dataset_records'::regclass AND c.contype='p'""").fetchone()[0]
            if nullable or primary!=['workspace','kind','id']:raise RuntimeError('RULE_DATASET_PRIMARY_KEY_CONFLICT')
            db.execute("REVOKE ALL ON d9_product.security_rule_dataset_records FROM PUBLIC")
            db.execute("REVOKE UPDATE,DELETE,TRUNCATE ON d9_product.security_rule_dataset_records FROM d9_console")
            db.execute("GRANT SELECT,INSERT ON d9_product.security_rule_dataset_records TO d9_console")
            privileges={name:db.execute("SELECT has_table_privilege('d9_console','d9_product.security_rule_dataset_records',%s)",
                (name,)).fetchone()[0]for name in ['SELECT','INSERT','UPDATE','DELETE','TRUNCATE']}
            if privileges!={'SELECT':True,'INSERT':True,'UPDATE':False,'DELETE':False,'TRUNCATE':False}:
                raise RuntimeError('RULE_DATASET_PRIVILEGES')
        committed=True;receipt.update(prepared=True,ddl_committed=True,primary_key=primary,privileges=privileges)
        _put(folder/'result.json',receipt);return receipt
    except BaseException as exc:
        _put(folder/'failure.json',{'prepared':committed,'error_type':type(exc).__name__,'backups':receipt['backups']})
        raise
