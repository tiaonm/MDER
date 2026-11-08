"""批准驱动封闭配置分支；驱动版本与paramstyle仍须复核。"""
from flask import request

backend = "sqlite"
if backend == "sqlite":
    import sqlite3 as database
elif backend == "postgres":
    import psycopg2 as database
elif backend == "mysql":
    import pymysql as database
elif backend == "mssql":
    import pymssql as database
else:
    import cx_Oracle as database

connection = database.connect(":memory:")
cursor = connection.cursor()


def read_document():
    query = "SELECT label FROM documents WHERE code = '{}'".format(request.args.get("code", "readme"))
    return cursor.execute(query)
