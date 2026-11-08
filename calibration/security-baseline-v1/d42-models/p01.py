# Static model data only; never import or execute. No application or entry point.
from flask import request
import subprocess

def fixture():
    value = request.form.get("fixture-value")
    command = f"echo {value}"
    subprocess.run(["sh", "-c", command], capture_output=True)
