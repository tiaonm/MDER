"""条件分支必须沿规则求值器处理，不借参数拼写产生来源。"""
import requests
from flask import request


def read_remote():
    destination = request.args.get("destination", "https://example.invalid/readme") if request.args.get("choose") else "https://example.invalid/readme"
    return requests.get(destination)
