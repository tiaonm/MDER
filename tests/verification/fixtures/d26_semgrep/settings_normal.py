# Normal contrasts for these narrow patterns; not a security certification.
import hashlib
import subprocess

# ok: PY.DJANGO.DEBUG-001
DEBUG = False

def query_example(request, cursor):
    identifier = request.GET.get("identifier")
    # ok: PY.SQL.DYNAMIC-001
    cursor.execute("SELECT value FROM items WHERE id = ?", (identifier,))

def process_example(request):
    argument = request.POST.get("argument")
    # ok: PY.PROCESS.SHELL-001
    subprocess.run(["example-tool", argument], shell=False)

def digest_example(data):
    # ok: PY.CRYPTO.WEAK-001
    return hashlib.sha256(data).digest()
