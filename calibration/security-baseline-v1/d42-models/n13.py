# Static model data only; never import or execute. No application or entry point.
import hashlib

def fixture(other=None):
    digest = other.new("md5")
    return digest
