# AI持久层只操作当前工作区追加式记录；普通读取不隐式建表或触发模型。
# 每条payload与摘要一起保存，读取时重新核验，不把缓存JSON当原件权威。
"""Postgres append-only records. GET does not create schema or dispatch jobs."""
from copy import deepcopy
from psycopg.types.json import Jsonb
from .. import contracts as c

KINDS = {'job','event','experience','setting','comparison'}

# kind是业务记录类别，不是正式安全Evaluation；所有SQL均包含workspace边界。
class Repository:
    # 复用经过认证的产品Store上下文，不能由请求自报切换工作区/提交者。
    def __init__(self, store): self.store = store
    # 只查to_regclass判断记录表存在；可复用调用方事务，不执行DDL。
    def ready(self, db=None):
        if db is None:
            with self.store.connect() as conn: return self.ready(conn)
        return bool(db.execute("SELECT to_regclass('d9_product.security_ai_records') AS ref").fetchone()['ref'])
    # 未显式prepare则拒绝AI资料访问/写入，原规则检查能力不因此被伪装为AI就绪。
    def require(self, db):
        if not self.ready(db): c.fail('AI_SCHEMA', 'AI记录表尚未显式准备；原规则结果仍可使用。',503)
    # 按工作区和业务subject串行追加版本/事件，与Store幂等事务配合而不是替代它。
    def lock(self, db, subject):
        self.require(db)
        db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))',('security-ai:'+self.store.workspace+':'+subject,))
    # 校验数据库行ID、payload工作区和规范摘要一致后返回深拷贝，避免调用方改写读取缓存。
    def checked(self, row, kind):
        value = row['payload']
        if (type(value) is not dict or value.get('workspace') != self.store.workspace or value.get('id') != row['id']
                or c.digest(c.encoded(value)) != row['payload_sha256']):
            c.fail('AI_RECORD_CHANGED', 'AI/经验历史原件校验失败，未补空或自动重跑。',409)
        return deepcopy(value)
    # 固定kind并可选subject；超过5000行明确拒绝，不截断后声称返回完整历史。
    def list(self, kind, subject=None, db=None):
        if kind not in KINDS: c.fail('AI_KIND','记录类型无效。')
        if db is None:
            with self.store.connect() as conn: return self.list(kind,subject,conn)
        self.require(db)
        query='SELECT id,payload,payload_sha256 FROM security_ai_records WHERE workspace=%s AND kind=%s'
        args=[self.store.workspace,kind]
        if subject is not None: query+=' AND subject=%s';args.append(subject)
        rows=db.execute(query+' ORDER BY created_at,id',args).fetchall()
        if len(rows)>5000:c.fail('AI_RECORD_LIMIT','记录超出5000条读取上限，保留历史，不截断冒充完整。',409)
        return [self.checked(row,kind)for row in rows]
    # 按工作区/kind/ID精确取一条并核摘要，找不到返回404，不去其他类别或工作区回落。
    def get(self, kind, identity, db=None):
        if type(identity) is not str or len(identity)>160:c.fail('AI_ID','标识无效。')
        if db is None:
            with self.store.connect()as conn:return self.get(kind,identity,conn)
        self.require(db)
        row=db.execute('SELECT id,payload,payload_sha256 FROM security_ai_records WHERE workspace=%s AND kind=%s AND id=%s',
            (self.store.workspace,kind,identity)).fetchone()
        if row is None:c.fail('AI_NOT_FOUND','当前工作区没有此AI/经验记录。',404)
        return self.checked(row,kind)
    # 只INSERT原件及摘要/时间；没有UPDATE路径，审核更正必须形成另一个版本ID。
    def insert(self,db,kind,subject,value):
        self.require(db)
        if kind not in KINDS or value.get('workspace')!=self.store.workspace:c.fail('AI_SCOPE','工作区或类型不符。')
        db.execute('INSERT INTO security_ai_records(workspace,kind,id,subject,payload,payload_sha256,created_at) VALUES (%s,%s,%s,%s,%s,%s,%s)',
            (self.store.workspace,kind,value['id'],subject,Jsonb(value),c.digest(c.encoded(value)),value['created_at']))
