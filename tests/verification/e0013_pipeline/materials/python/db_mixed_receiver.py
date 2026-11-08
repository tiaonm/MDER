"""混入普通接收者的分支不能升级为共同DB-API身份。"""
from flask import request

backend = "custom"
if backend == "sqlite":
    import sqlite3 as database
else:
    database = object()


def read_document():
    connection = database.connect(":memory:")
    cursor = connection.cursor()
    return cursor.execute(request.args.get("query", "SELECT 1"))
