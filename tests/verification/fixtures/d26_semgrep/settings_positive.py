# Static rule examples only. Do not execute this file as an application.
import hashlib
import subprocess

# ruleid: PY.DJANGO.DEBUG-001
DEBUG = True

def query_example(request, cursor):
    statement = request.GET.get("statement")
    # ruleid: PY.SQL.DYNAMIC-001
    cursor.execute(statement)

def process_example(request):
    command = request.POST.get("command")
    # ruleid: PY.PROCESS.SHELL-001
    subprocess.run(command, shell=True)

def digest_example(data):
    # ruleid: PY.CRYPTO.WEAK-001
    return hashlib.md5(data).digest()
