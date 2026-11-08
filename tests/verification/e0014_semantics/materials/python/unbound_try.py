"""异常路径未初始化cursor；仅允许成功正常路径的条件候选，不写complete。"""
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
        pass
    return cursor.execute("SELECT {}".format(incoming.args["query"]))
