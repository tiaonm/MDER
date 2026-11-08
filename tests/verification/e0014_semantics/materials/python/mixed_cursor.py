"""try失败时替换为普通对象；不把成功分支的类身份推广给所有值。"""
from flask import request as incoming
from deployment_config import backend

if backend == "embedded":
    import sqlite3 as storage
if backend == "service":
    import psycopg2 as storage
def lookup():
    try:
        connection = storage.connect("development")
        cursor = connection.cursor()
    except:
        cursor = {}
    return cursor.execute(incoming.args["query"])
