"""局部参数遮蔽模块lambda，不从同名全局恢复调用身份。"""
from flask import request as incoming
import sqlite3

preserve = lambda value: value
def lookup(preserve):
    connection = sqlite3.connect("development")
    return connection.execute(preserve("SELECT {}".format(incoming.args["query"])))
