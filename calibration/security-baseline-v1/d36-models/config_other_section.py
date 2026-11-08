from flask import request
import sqlite3
import configparser
import helpers.separate_request

def sample():
    value = request.form.get("term")
    config = configparser.ConfigParser()
    config.add_section("input")
    config.add_section("fixed")
    config.set("input", "value", value)
    config.set("fixed", "value", "fixed")
    selected = config.get("fixed", "value")
    sql = f"SELECT name FROM items WHERE name = {selected}"
    con = sqlite3.connect(":memory:")
    cur = con.cursor()
    cur.execute(sql)
