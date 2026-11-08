from flask import request
import sqlite3
import configparser
import helpers.separate_request

def sample():
    wrapped = helpers.separate_request.request_wrapper(request)
    value = wrapped.get_form_parameter("term")
    sql = f"SELECT name FROM items WHERE name = {value}"
    con = sqlite3.connect(":memory:")
    cur = con.cursor()
    cur.execute(sql)
