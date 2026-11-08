# 规则生命周期独立追加表；继承接口不代表复用旧AI表，读取也不隐式迁移。
"""Independent append-only rule lifecycle records; reads never prepare schema."""
from copy import deepcopy
from psycopg.types.json import Jsonb
from .. import contracts as c
from .repository import Repository


KINDS = {"draft", "evaluation", "release", "channel", "run"}
TABLE = "d9_product.security_rule_records"


# 先核精确字符串再查枚举，避免非法列表触发不可控集合异常。
def _kind(value):
    # 类型先于集合判断，避免列表等非法输入越过受控错误出口。
    if type(value) is not str or value not in KINDS:
        c.fail("RULE_KIND", "规则记录类型无效。")


# 记录、归属与锁对象统一有界非空标识，不接受任意结构。
def _identity(value, label="标识"):
    if type(value) is not str or not value.strip() or len(value) > 160:
        c.fail("RULE_ID", label + "必须是1至160字符的非空字符串。")


# 工作区、记录种类和ID共同限定身份；读出后还要对照payload中的工作区与ID。
class RuleRepository(Repository):
    """Same interface as AI Repository, using only the independent rule table."""

    # 只查询表是否存在；无连接时借Store创建短连接，不在这里建表。
    def ready(self, db=None):
        if db is None:
            with self.store.connect() as conn:
                return self.ready(conn)
        return bool(db.execute(
            "SELECT to_regclass('d9_product.security_rule_records') AS ref"
        ).fetchone()["ref"])

    # 表未显式准备返回503，不能把缺表当空历史。
    def require(self, db):
        if not self.ready(db):
            c.fail("RULE_SCHEMA", "规则生命周期存储未显式准备；读取不会自动迁移。", 503)

    # 事务锁名包含规则域、工作区和业务对象，与旧AI表或其他客户隔离。
    def lock(self, db, subject):
        _identity(subject, "加锁对象")
        self.require(db)
        # 锁名同时绑定工作区与业务对象；不与旧AI表锁或其他客户工作区混用。
        db.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",
            ("security-rules:" + self.store.workspace + ":" + subject,),
        )

    # 核行索引、payload身份及存储摘要后深拷贝，防止调用方修改读回对象。
    def checked(self, row, kind):
        value = row["payload"]
        if (
            type(value) is not dict
            or value.get("workspace") != self.store.workspace
            or value.get("id") != row["id"]
            or row["kind"] != kind
            or c.digest(c.encoded(value)) != row["payload_sha256"]
        ):
            c.fail("RULE_RECORD_CHANGED", "规则历史原件身份或摘要不符，未补空或重写。", 409)
        return deepcopy(value)

    # 最多多取一行探测5000条上限；超限拒绝而不截断冒充完整历史。
    def list(self, kind, subject=None, db=None):
        _kind(kind)
        if subject is not None:
            _identity(subject, "归属对象")
        if db is None:
            with self.store.connect() as conn:
                return self.list(kind, subject, conn)
        self.require(db)
        query = (
            "SELECT id,kind,payload,payload_sha256 FROM "
            + TABLE
            + " WHERE workspace=%s AND kind=%s"
        )
        args = [self.store.workspace, kind]
        if subject is not None:
            query += " AND subject=%s"
            args.append(subject)
        # 只多读一项检测超限；超5000明确失败，不把截断列表当完整历史。
        rows = db.execute(query + " ORDER BY created_at,id LIMIT 5001", args).fetchall()
        if len(rows) > 5000:
            c.fail("RULE_RECORD_LIMIT", "规则记录超过5000条读取上限；保留历史，不截断冒充完整。", 409)
        return [self.checked(row, kind) for row in rows]

    # 按工作区／种类／ID精确读取，缺记录404，不跨种类回退查找。
    def get(self, kind, identity, db=None):
        _kind(kind)
        _identity(identity)
        if db is None:
            with self.store.connect() as conn:
                return self.get(kind, identity, conn)
        self.require(db)
        row = db.execute(
            "SELECT id,kind,payload,payload_sha256 FROM "
            + TABLE
            + " WHERE workspace=%s AND kind=%s AND id=%s",
            (self.store.workspace, kind, identity),
        ).fetchone()
        if row is None:
            c.fail("RULE_NOT_FOUND", "当前工作区没有此规则生命周期记录。", 404)
        return self.checked(row, kind)

    # 只INSERT并写完整payload摘要；主键冲突让事务回滚，不覆盖原记录。
    def insert(self, db, kind, subject, value):
        _kind(kind)
        _identity(subject, "归属对象")
        if type(value) is not dict or value.get("workspace") != self.store.workspace:
            c.fail("RULE_SCOPE", "规则记录工作区或结构不符。")
        _identity(value.get("id"))
        if type(value.get("created_at")) is not str or not value["created_at"]:
            c.fail("RULE_RECORD_SCHEMA", "规则记录缺少创建时间。")
        self.require(db)
        # 本层只有INSERT；同主键冲突由事务回滚，不提供覆盖/删除历史入口。
        db.execute(
            "INSERT INTO "
            + TABLE
            + "(workspace,kind,id,subject,payload,payload_sha256,created_at)"
            + " VALUES (%s,%s,%s,%s,%s,%s,%s)",
            (
                self.store.workspace,
                kind,
                value["id"],
                subject,
                Jsonb(value),
                c.digest(c.encoded(value)),
                value["created_at"],
            ),
        )
