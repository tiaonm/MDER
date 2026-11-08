"""同名包装器两次赋值不得任取透明版本，未知方法保持缺口。"""
from flask import request as incoming
import sqlite3

preserve = lambda value: value
preserve = lambda value: value.unknown_transform()
def lookup():
    connection = sqlite3.connect("development")
    return connection.execute(preserve("SELECT {}".format(incoming.args["query"])))
