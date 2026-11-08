# 修复声明和两运行比较使用独立追加仓储；它们不是原候选的新状态。
"""Independent append-only repair and comparison storage, not old result state."""
from copy import deepcopy
from psycopg.types.json import Jsonb
from . import contracts as c

SCHEMAS={'repair':'security-repair/v1','comparison':'security-retest-comparison/v1'}


class RetestRepository:
    def __init__(self,store):self.store=store

    # 只核新表存在，不由GET隐式迁移。
    def ready(self,db=None):
        if db is None:
            with self.store.connect() as conn:return self.ready(conn)
        return bool(db.execute("SELECT to_regclass('d9_product.security_retests') AS ref").fetchone()['ref'])

    def require(self,db):
        if not self.ready(db):c.fail('RETEST_SCHEMA','修复/比较表未显式准备；不自动迁移，旧结果仍保留。',503)

    # 工作区与类型隔离读取，逐项核payload摘要；记录超限拒绝，不静默漏历史。
    def list(self,kind,db=None):
        if kind not in SCHEMAS:c.fail('RETEST_KIND','修复记录类型无效。')
        if db is None:
            with self.store.connect() as conn:return self.list(kind,conn)
        self.require(db)
        rows=db.execute('SELECT id,payload,payload_sha256 FROM security_retests WHERE workspace=%s AND kind=%s ORDER BY created_at DESC,id',(self.store.workspace,kind)).fetchall()
        if len(rows)>2000:c.fail('RETEST_LIMIT','记录超过2000份预算，未截断成完整历史。',409)
        result=[]
        for row in rows:
            value=row['payload']
            if (type(value) is not dict or value.get('schema')!=SCHEMAS[kind] or value.get('workspace')!=self.store.workspace
                    or value.get('id')!=row['id'] or c.digest(c.encoded(value))!=row['payload_sha256']):
                c.fail('RETEST_RECORD_CHANGED','修复/比较历史无法完整核对，未补造结论。',409)
            result.append(deepcopy(value))
        return result

    def get(self,kind,identity,db=None):
        found=next((row for row in self.list(kind,db) if row['id']==identity),None)
        if found is None:c.fail('RETEST_NOT_FOUND','当前工作区没有此修复/比较记录。',404)
        return found

    # 按修复／比较业务身份取得事务锁，防止相同链的并发追加互相覆盖。
    def lock(self,db,identity):
        self.require(db)
        db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))',('security-retest:'+self.store.workspace+':'+identity,))

    # 追加新记录并保留总数上限，不删除或更新原比较改善结果。
    def insert(self,db,kind,value):
        self.require(db)
        if db.execute('SELECT count(*) AS n FROM security_retests WHERE workspace=%s',(self.store.workspace,)).fetchone()['n']>=2000:
            c.fail('RETEST_LIMIT','达到2000份预算，保留旧记录，不自动删除。',409)
        db.execute('INSERT INTO security_retests(workspace,kind,id,payload,payload_sha256,created_at) VALUES (%s,%s,%s,%s,%s,%s)',
                   (self.store.workspace,kind,value['id'],Jsonb(value),c.digest(c.encoded(value)),value['created_at']))
