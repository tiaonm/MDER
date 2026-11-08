from flask import request
import sqlite3
import configparser
import helpers.separate_request

def sample():
    value = request.form.get("term")
    mapping = {}
    mapping["input"] = value
    mapping["fixed"] = "fixed"
    selected = mapping["fixed"]
    sql = f"SELECT name FROM items WHERE name = {selected}"
    con = sqlite3.connect(":memory:")
    cur = con.cursor()
    cur.execute(sql)
