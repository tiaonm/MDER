"""原创静态分析资料；不运行应用、连接或SQL。"""
from flask import request as incoming
from deployment_config import backend

if __name__ == "__main__":
    if backend == "embedded":
        import sqlite3 as storage
    if backend == "service":
        import psycopg2 as storage
    preserve = lambda value: value if backend else value + " "
    try:
        connection = storage.connect("development")
        cursor = connection.cursor()
    except:
        connection = storage.connect("fallback")
        cursor = connection.cursor()
    if incoming.args["alternative"]:
        chosen = incoming.args["query"]
    else:
        chosen = "1"
    cursor.execute(preserve("SELECT {}".format(chosen)))
