# Static model data only; never import or execute. No application or entry point.
from flask import request
import subprocess

def fixture():
    value = request.form.get("fixture-value")
    mapping = {}
    mapping["entry"] = value
    picked = mapping["entry"]
    command = ""
    command += f"echo {picked}"
    subprocess.run(command, shell=True, capture_output=True)
