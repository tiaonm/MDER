# 平台自有补充套件的固定字节载荷；本轮只在字符串外说明，不改载荷或既有摘要。
"""Frozen platform-owned, narrowly scoped checks for the approved tutorial.

The content is fixed, never built from source text or caller-supplied code.
The tests use the project's existing per-test temporary-database fixture.
"""
from hashlib import sha256

# 固定输出到项目测试目录，不接受调用者提供代码或任意写入路径。
SUITE_PATH = "tests/test_platform_supplement.py"
# 三项分别检查上下文结束后连接关闭、初始化后两表为空、创建文章归属当前用户。
# 它们依赖上游临时库fixture；不能据此声明任意项目都适用。
CASE_IDS = ("test_context_connection_lifecycle", "test_init_db_recreates_empty_tables",
            "test_created_post_belongs_to_current_user")
SUITE_BYTES = b'''import sqlite3

import pytest

from flaskr.db import get_db, init_db


def test_context_connection_lifecycle(app):
    with app.test_request_context():
        first = get_db()
        assert get_db() is first
    with pytest.raises(sqlite3.ProgrammingError):
        first.execute("SELECT 1")
    with app.test_request_context():
        second = get_db()
        assert get_db() is second
        assert second is not first
    with pytest.raises(sqlite3.ProgrammingError):
        second.execute("SELECT 1")


def test_init_db_recreates_empty_tables(app):
    with app.app_context():
        db = get_db()
        assert db.execute("SELECT COUNT(*) FROM user").fetchone()[0] > 0
        assert db.execute("SELECT COUNT(*) FROM post").fetchone()[0] > 0
        init_db()
        assert db.execute("SELECT COUNT(*) FROM user").fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM post").fetchone()[0] == 0


def test_created_post_belongs_to_current_user(app, client, auth):
    with app.app_context():
        user_id = get_db().execute("SELECT id FROM user WHERE username = ?", ("test",)).fetchone()[0]
    auth.login()
    with client.session_transaction() as session:
        assert session["user_id"] == user_id
    client.post("/create", data={"title": "supplemental fixture title", "body": "fixture body"})
    with app.app_context():
        row = get_db().execute("SELECT author_id FROM post WHERE title = ?", ("supplemental fixture title",)).fetchone()
        assert row is not None
        assert row["author_id"] == user_id
'''
# 摘要仅覆盖嵌入测试的原字节，不含本模块注释；发布方须按实际载荷核对。
SUITE_SHA256 = sha256(SUITE_BYTES).hexdigest()
