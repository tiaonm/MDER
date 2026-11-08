# 复核意见与校准评价独立追加，工作区、原payload及摘要均保留，不更新旧观察。
"""Separate append-only review/evaluation records, scoped to one workspace."""
from copy import deepcopy
from psycopg.types.json import Jsonb
from . import contracts as c

SCHEMAS = {"review": "security-review/v1", "evaluation": "security-evaluation/v1"}


class AssessmentRepository:
    def __init__(self, store):
        self.store = store

    # 只探测表是否存在，不自动建表，也不据此证明所有运行依赖齐备。
    def ready(self, db=None):
        if db is None:
            with self.store.connect() as connection:
                return self.ready(connection)
        row = db.execute("SELECT to_regclass('d9_product.security_assessments') AS ref").fetchone()
        return bool(row["ref"])

    def require(self, db):
        if not self.ready(db):
            c.fail("ASSESSMENT_SCHEMA", "复核/评价表尚未显式准备；只读不会自动迁移，旧结果仍保留。", 503)

    # 按种类和工作区读回并核schema／身份／摘要，超过预算拒绝完整视图，不截断冒充全部历史。
    def list(self, kind, db=None):
        if kind not in SCHEMAS:
            c.fail("ASSESSMENT_KIND", "记录类别无效。")
        if db is None:
            with self.store.connect() as connection:
                return self.list(kind, connection)
        self.require(db)
        rows = db.execute("SELECT id,payload,payload_sha256 FROM security_assessments "
                          "WHERE workspace=%s AND kind=%s ORDER BY created_at DESC,id",
                          (self.store.workspace, kind)).fetchall()
        if len(rows) > 2000:
            c.fail("ASSESSMENT_LIMIT", "复核/评价记录超过本轮预算，未截断为完整结果。", 409)
        result = []
        for row in rows:
            value = row["payload"]
            if (type(value) is not dict or value.get("schema") != SCHEMAS[kind]
                    or value.get("workspace") != self.store.workspace or value.get("id") != row["id"]
                    or c.digest(c.encoded(value)) != row["payload_sha256"]):
                c.fail("ASSESSMENT_CHANGED", "复核/评价原记录无法核实，未补造结论。", 409)
            result.append(deepcopy(value))
        return result

    # 在上层事务中追加记录且保留总量上限，不删除历史以腾出空间。
    def insert(self, db, kind, value):
        self.require(db)
        count = db.execute("SELECT count(*) AS n FROM security_assessments WHERE workspace=%s", (self.store.workspace,)).fetchone()["n"]
        if count >= 2000:
            c.fail("ASSESSMENT_LIMIT", "记录达到2000份预算；保留旧记录，不自动删除。", 409)
        db.execute("INSERT INTO security_assessments(workspace,kind,id,payload,payload_sha256,created_at) VALUES (%s,%s,%s,%s,%s,%s)",
                   (self.store.workspace, kind, value["id"], Jsonb(value), c.digest(c.encoded(value)), value["created_at"]))

    # 锁绑定本工作区及业务身份，作用域限当前数据库事务。
    def lock(self, db, identity):
        self.require(db)
        db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", ("security-assessment:" + self.store.workspace + ":" + identity,))
