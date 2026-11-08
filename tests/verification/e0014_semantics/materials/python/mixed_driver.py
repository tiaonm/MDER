"""未知驱动不是已批准DB-API；不得凭connect/execute拼写补身份。"""
from flask import request as incoming
from deployment_config import backend

if backend == "embedded":
    import sqlite3 as storage
if backend == "unknown":
    import ordinary_storage as storage
def lookup():
    connection = storage.connect("development")
    cursor = connection.cursor()
    return cursor.execute(incoming.args["query"])
