# 安全接入对象的工作区仓储：复用外部事务，保存原payload摘要；读缺口不自动建表或迁移。
"""Append-only security objects, using existing workspace transactions/audit."""
from copy import deepcopy
from psycopg.types.json import Jsonb

from .contracts import digest, encoded, fail, identifier

SCHEMAS = {"upload": ("security-upload/v1", "security-upload/v2", "security-upload/v3"),
           "snapshot": ("security-source-snapshot/v1", "security-source-snapshot/v2", "security-source-snapshot/v3"),
           "plan": ("security-applicability-plan/v1", "security-applicability-plan/v2")}


class SecurityRepository:
    def __init__(self, store):
        self.store = store

    # 只检查既定表及schema版本，不因访问仓储而自动准备环境。
    def require_ready(self, db):
        present = db.execute("SELECT to_regclass('d9_product.security_objects') AS objects, "
                             "to_regclass('d9_product.security_schema_version') AS versions").fetchone()
        if not present["objects"] or not present["versions"]:
            fail("SCHEMA_NOT_PREPARED", "安全框架数据库尚未初始化，请按阶段2说明由用户执行Prepare。", 503)
        row = db.execute("SELECT version FROM security_schema_version WHERE id=1").fetchone()
        if not row or row["version"] != 1:
            fail("DATABASE_VERSION", "安全框架数据库版本不匹配，未自动迁移。", 503)

    # 按工作区取得接入事务锁；锁随调用者事务结束释放，不单独提供跨运行期世代屏障。
    def lock(self, db):
        self.require_ready(db)
        db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",
                   ("security-intake:" + self.store.workspace,))

    # 核对象类型的已登记schema、ID、工作区与payload摘要，返回深拷贝；这里不是业务事实复核或全部字段的封闭schema验证。
    def validate(self, kind, item_id, row):
        value = row["payload"]
        if (type(value) is not dict or value.get("schema") not in SCHEMAS[kind]
                or value.get("id") != item_id or value.get("workspace") != self.store.workspace
                or digest(encoded(value)) != row["payload_sha256"]):
            fail("RECORD_CHANGED", "安全记录无法完整核对，未补充或改写原结果。", 409)
        return deepcopy(value)

    # ID先按对象种类校验，数据库查询始终带工作区；找不到就显式报缺失，不用其他工作区记录补齐。
    def get(self, kind, item_id, db=None):
        identifier(item_id, kind)
        if db is None:
            with self.store.connect() as connection:
                return self.get(kind, item_id, connection)
        self.require_ready(db)
        row = db.execute("SELECT payload,payload_sha256 FROM security_objects "
                         "WHERE workspace=%s AND kind=%s AND id=%s",
                         (self.store.workspace, kind, item_id)).fetchone()
        if not row:
            fail("NOT_FOUND", "当前工作区没有此安全记录。", 404)
        return self.validate(kind, item_id, row)

    # 逐条按同一身份／摘要规则核回读记录，保持数据库保存的创建时间排序。
    def list(self, kind, db=None):
        if db is None:
            with self.store.connect() as connection:
                return self.list(kind, connection)
        self.require_ready(db)
        rows = db.execute("SELECT id,payload,payload_sha256 FROM security_objects "
                          "WHERE workspace=%s AND kind=%s ORDER BY created_at DESC,id",
                          (self.store.workspace, kind)).fetchall()
        return [self.validate(kind, row["id"], row) for row in rows]

    # 在调用者传入的事务中追加payload及其规范摘要；完整业务准入和事务锁由上游负责，不在此替调用者补做。
    def insert(self, db, kind, value):
        identifier(value["id"], kind)
        db.execute("INSERT INTO security_objects(workspace,kind,id,payload,payload_sha256,created_at) "
                   "VALUES (%s,%s,%s,%s,%s,%s)",
                   (self.store.workspace, kind, value["id"], Jsonb(value), digest(encoded(value)), value["created_at"]))

    # 仅查询该上传是否已有快照引用，不把存在引用等同于当前源文件已逐字节复核。
    def committed(self, db, upload_id):
        return db.execute("SELECT id FROM security_objects WHERE workspace=%s AND kind='snapshot' "
                          "AND payload->>'upload_id'=%s", (self.store.workspace, upload_id)).fetchone()
