# Static model data only; never import or execute. No application or entry point.
from flask import request
import subprocess

def fixture():
    value = request.form.get("fixture-value")
    subprocess.run(["/usr/bin/printf", "%s", value], shell=False, capture_output=True)
