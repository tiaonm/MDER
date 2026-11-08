"""Shape only; no stored canaries and no target access."""
from common import token_bytes
def validate_canaries(value):
    if type(value) is not dict or set(value)!={'password_canary','session_canary'}:raise ValueError('probe_shape')
    values=[value['password_canary'],value['session_canary']]
    for item in values:token_bytes(item)
    if values[0]==values[1]:raise ValueError('distinct_canaries_required')
    return values
