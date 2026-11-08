"""原创正常对照：连接身份成立，SQL文本与请求参数严格分槽。"""
from http.server import BaseHTTPRequestHandler, HTTPServer
import sqlite3


class RecordsHost(HTTPServer):
    def __init__(current, *args, **kwargs):
        super().__init__(*args, **kwargs)
        current.storage = sqlite3.connect(":memory:")


class RecordsEndpoint(BaseHTTPRequestHandler):
    def do_REVIEW(envelope):
        live_cursor = envelope.server.storage.cursor()
        requested_text = envelope.path
        return live_cursor.execute("SELECT title FROM records WHERE code = ?", [requested_text])


def configure(address):
    return RecordsHost(address, RecordsEndpoint)
