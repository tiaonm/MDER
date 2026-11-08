"""原创未支持守门：没有服务器绑定，不能仅凭do_/path拼写赋请求身份。"""
from http.server import BaseHTTPRequestHandler
import subprocess


class UnregisteredPanel(BaseHTTPRequestHandler):
    def do_REVIEW(envelope):
        return subprocess.check_output("printf %s " + envelope.path, shell=True)
