import xml.etree.ElementTree as configParser
from . import operations
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
class ReviewLedger:
    entries = []
    for configrow in configParser.parse("settings/views.xml").findall("attack"):
        selected = getattr(operations, configrow.findtext("class"))()
        entries.append(selected)
    observe(entries)
    def execute(current, envelope):
        for item in current.entries:
            item.execute(envelope)
class PreviewHandler(BaseHTTPRequestHandler):
    def do_GET(current):
        parsed = urlparse(current.path)
        current.params = parse_qs(parsed.query)
        return ReviewLedger().execute(current)
server = HTTPServer(("localhost", 0), PreviewHandler)
