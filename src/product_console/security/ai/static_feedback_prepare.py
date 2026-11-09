"""静态反馈的显式增量DDL入口；读取页面、构造服务均不调用本函数。

只在现有产品数据库上备份schema及已有反馈表，再提交新表DDL。秘密只由本机
凭据读取并传给短连接/pg_dump环境，不写命令行或回执；不复制整个运行目录。
"""
from pathlib import Path
import uuid
import psycopg
from ...environment import read_credentials
from ...store import timestamp
from .rule_prepare import _dump, _put
from .static_feedback import prepare as prepare_table


def prepare(root):
    """返回独占回执；失败保备份/错误类型，事务失败不把DDL记为已经提交。"""
    root=Path(root).resolve()
    folder=root/'runtime/d154/private/schema'/uuid.uuid4().hex
    folder.mkdir(parents=True,exist_ok=False)
    settings=read_credentials(root)['admin']
    receipt={'schema':'security-static-feedback-prepare/1','created_at':timestamp(),
             'backups':[],'restore_tested':False,'old_tables_changed':False,'prepared':False}
    committed=False
    try:
        with psycopg.connect(**settings,connect_timeout=5)as db:
            db.execute("SET LOCAL lock_timeout='5s'")
            db.execute("SET LOCAL statement_timeout='15s'")
            db.execute("SELECT pg_advisory_xact_lock(hashtextextended('security.static.feedback.schema.v1',0))")
            if db.execute("SELECT to_regnamespace('d9_product')").fetchone()[0]is None:
                raise RuntimeError('STATIC_EXISTING_SCHEMA_REQUIRED')
            existed=db.execute("SELECT to_regclass('d9_product.security_static_feedback_records')").fetchone()[0]is not None
            receipt['table_preexisted']=existed
            receipt['backups'].append(_dump(root,folder,settings,'schema-before',['--schema-only','--schema=d9_product']))
            if existed:
                receipt['backups'].append(_dump(root,folder,settings,'feedback-data-before',
                    ['--data-only','--table=d9_product.security_static_feedback_records']))
            _put(folder/'before.json',receipt)
            prepare_table(db)
        committed=True
        receipt['prepared']=True
        _put(folder/'result.json',receipt)
        return receipt
    except BaseException as exc:
        _put(folder/'failure.json',{'error_type':type(exc).__name__,'ddl_committed':committed,
            'old_tables_changed':False,'backups':receipt['backups']})
        raise
