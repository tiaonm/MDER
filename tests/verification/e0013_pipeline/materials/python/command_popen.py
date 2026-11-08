"""原创良性静态资料；不得作为目标应用运行。"""
from os import popen
from flask import request


def read_label():
    label = request.args.get("label", "readme")
    return popen("printf %s " + label).read()
