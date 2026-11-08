"""原创目录预览资料：仅作为静态分析输入，不运行本模块。"""
import sqlite3


class CatalogueAction:
    def __init__(current, heading, route, detail):
        current.heading = heading
        current.route = route
        current.detail = detail

    @staticmethod
    def caption(value):
        return "Catalogue " + value

    def lesson(current, envelope):
        return "Public catalogue preview"

    def execute(current, envelope):
        if envelope.review_mode == "summary":
            return "Read-only summary"
        try:
            return current.preview(envelope)
        except LookupError:
            return "Entry unavailable"

    def preview(current, envelope):
        return "No preview selected"


class FileCatalogue(CatalogueAction):
    def preview(current, envelope):
        return open(envelope.fields["entry"][0])


class QueryCatalogue(CatalogueAction):
    def preview(current, envelope):
        database = sqlite3.connect(":memory:")
        cursor = database.cursor()
        return cursor.execute("SELECT title FROM catalogue WHERE title = " + envelope.fields["title"][0])


class FixedCatalogue(CatalogueAction):
    def preview(current, envelope):
        return open("catalogue-summary.txt")
