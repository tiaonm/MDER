"""来源只进入绑定值参数，不构成查询结构来源。"""
import sqlite3
from flask import request

connection = sqlite3.connect(":memory:")
cursor = connection.cursor()


def read_document():
    code = request.args.get("code", "readme")
    return cursor.execute("SELECT label FROM documents WHERE code = ?", (code,))
