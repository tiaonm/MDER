"""同名普通函数不是命令解释器。"""
from flask import request


def popen(text):
    return "caption:" + text


def read_label():
    return popen(request.args.get("label", "readme"))
