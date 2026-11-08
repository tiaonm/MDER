"""字面模板使用实际字段；输入是普通文档编码，未提供利用载荷。"""
import sqlite3
from flask import request

connection = sqlite3.connect(":memory:")
cursor = connection.cursor()


def read_document():
    query = "SELECT label FROM documents WHERE code = '{}'".format(request.args.get("code", "readme"))
    return cursor.execute(query)
