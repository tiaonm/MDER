"""原创预览面板：保留多层普通包装、配置实参与循环调用形状。"""
import reviewkit
import reviewkit.activities
import xml.etree.ElementTree as catalogueXml
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs


class PanelBase:
    pass


class CataloguePanel(PanelBase):
    template = "{version}: {navigation}; {body}"
    entries = []
    for row in catalogueXml.parse("settings/catalogue.xml").findall("attack"):
        selected = getattr(reviewkit.activities, row.findtext("class"))(
            heading=row.findtext("heading"),
            route=row.findtext("route"),
            detail=row.findtext("detail", "plain catalogue description")
        )
        entries.append(selected)

    def __init__(current, envelope):
        current.envelope = envelope

    def get_version(current):
        return reviewkit.label

    def get_navigation(current):
        navigation = ""
        for entry in current.entries:
            navigation += "{}".format(entry.heading)
        return navigation

    def get_content(current):
        body = "Catalogue front page"
        version = current.get_version()
        navigation = current.get_navigation()
        for entry in current.entries:
            if current.envelope.path == entry.route:
                body = entry.lesson(current.envelope) + entry.execute(current.envelope)
                break
        return current.template.format(version=version, navigation=navigation, body=body)


class CatalogueRequest(BaseHTTPRequestHandler):
    def do_GET(current):
        parsed = urlsplit(current.path)
        current.fields = parse_qs(parsed.query)
        panel = CataloguePanel(current)
        return panel.get_content()


server = HTTPServer(("localhost", 0), CatalogueRequest)
