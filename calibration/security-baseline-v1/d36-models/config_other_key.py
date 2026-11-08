from flask import request
import sqlite3
import configparser
import helpers.separate_request

def sample():
    value = request.form.get("term")
    config = configparser.ConfigParser()
    config.add_section("data")
    config.set("data", "input", value)
    config.set("data", "fixed", "fixed")
    selected = config.get("data", "fixed")
    sql = f"SELECT name FROM items WHERE name = {selected}"
    con = sqlite3.connect(":memory:")
    cur = con.cursor()
    cur.execute(sql)
