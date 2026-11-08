# Static model data only; never import or execute. No application or entry point.
from flask import request
import subprocess

def fixture():
    value = request.form.get("fixture-value")
    mapping = {}
    mapping["external"] = value
    mapping["constant"] = "fixture"
    picked = mapping["constant"]
    command = f"echo {picked}"
    subprocess.run(command, shell=True, capture_output=True)
