"""原创身份负例：非请求类拥有相似名字/属性，不成为HTTP来源。"""
from http.server import HTTPServer
import subprocess


class OrdinaryPanel:
    def do_REVIEW(envelope):
        return subprocess.check_output("printf %s " + envelope.path, shell=True)


def configure(address):
    return HTTPServer(address, OrdinaryPanel)
