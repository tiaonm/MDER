"""唯一函数身份不代表返回值透明；未知方法不能借原实参直接补支撑。"""
from flask import request as incoming
import sqlite3

preserve = lambda value: value.unknown_transform()
def lookup():
    connection = sqlite3.connect("development")
    return connection.execute(preserve("SELECT {}".format(incoming.args["query"])))
