# Static model data only; never import or execute. No application or entry point.
from flask import request
import subprocess

def fixture():
    value = request.form.get("fixture-value")
    items = []
    items.append("constant-a")
    items.append(value)
    items.append("constant-b")
    items.pop(0)
    picked = items[0]
    command = f"echo {picked}"
    args = []
    args.append("sh")
    args.append("-c")
    args.append(command)
    subprocess.run(args, capture_output=True)
