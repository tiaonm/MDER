"""原创正常对照：同一HTTP来源不等于shell解释器文本。"""
from http.server import BaseHTTPRequestHandler, HTTPServer
import subprocess


class ReviewEndpoint(BaseHTTPRequestHandler):
    def do_REVIEW(envelope):
        requested_text = envelope.path
        return subprocess.check_output(["review-display", requested_text], shell=False)


def configure(address):
    return HTTPServer(address, ReviewEndpoint)
