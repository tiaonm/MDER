"""原创跨实例字段回归：请求self.server到明确初始化的连接/游标。"""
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
        query_text = "SELECT title FROM records WHERE code = '" + requested_text + "'"
        return live_cursor.execute(query_text)


def configure(address):
    return RecordsHost(address, RecordsEndpoint)
