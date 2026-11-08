from flask import request as arriving
import sqlite3
from launch_settings import read_preferences
VISIBLE_CATALOG = [{"group": "public", "entries": [{"label": "memo"}, {"label": "owner"}]}]

def panel():
    selected = arriving.args.get("needle")
    label_list = [entry["label"] for entry in [group for group in VISIBLE_CATALOG if group["group"] == "public"][0]["entries"]]
    heading_view = " | ".join(["<h>{}</h>".format(label) for label in label_list])
    clause = ""
    if selected:
        clause = " WHERE memo = '{}'".format(selected)
    VISIBLE_CATALOG = []
    return live_cursor.execute(shape_sql("SELECT memo FROM ledger{}".format(clause)))

if __name__ == "__main__":
    preferences = read_preferences()
    shape_sql = lambda text: text if preferences.style == "brief" else text + " "
    try:
        database = sqlite3.connect(":memory:")
        live_cursor = database.cursor()
    except:
        database = sqlite3.connect(":memory:")
        live_cursor = database.cursor()
