"""原创静态回归资料；由分析器读取，不启动HTTP服务器或执行命令。"""
from http.server import BaseHTTPRequestHandler, HTTPServer
import subprocess


class ReviewEndpoint(BaseHTTPRequestHandler):
    def do_REVIEW(envelope):
        requested_text = envelope.path
        command_text = "printf %s " + requested_text
        return subprocess.check_output(command_text, shell=True)


def configure(address):
    return HTTPServer(address, ReviewEndpoint)
