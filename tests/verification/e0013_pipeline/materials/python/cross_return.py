"""已知透明函数返回与实际实参关系；不执行HTTP请求。"""
import requests
from flask import request


def identity(destination):
    return destination


def read_remote():
    return requests.get(identity(request.args.get("destination", "https://example.invalid/readme")))
