# Static model data only; never import or execute. No application or entry point.
import hashlib

def fixture(other=None):
    digest = hashlib.new("sha256")
    return digest
