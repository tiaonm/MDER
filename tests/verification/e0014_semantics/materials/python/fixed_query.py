"""固定SQL与独立绑定参数的原创正常对照；仅供静态分析。"""
from flask import request as incoming
from deployment_config import backend

if backend == "embedded":
    import sqlite3 as storage
if backend == "service":
    import psycopg2 as storage
preserve = lambda value: value if backend else value + " "
def lookup():
    try:
        connection = storage.connect("development")
        cursor = connection.cursor()
    except:
        connection = storage.connect("fallback")
        cursor = connection.cursor()
    return cursor.execute("SELECT item FROM records WHERE id = ?", (preserve(incoming.args["item"]),))
