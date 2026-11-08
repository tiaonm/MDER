# Static model data only; never import or execute. No application or entry point.
def fixture():
    # hashlib.new("md5") is only text.
    return 'hashlib.new("md5")'
