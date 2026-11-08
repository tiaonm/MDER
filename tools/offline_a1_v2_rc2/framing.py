"""Fixed Linux semgrep-core stream framing; no engine calls or coverage claims.

Only direct, single-config check_rules records may contain progress. This is
not a generic log scrubber: every accepted prefix byte belongs to a bounded
protocol record, and the entire remaining buffer must be one JSON object.
"""
try:
    from .common import EvidenceError, require, strict_json, digest
except ImportError:
    from common import EvidenceError, require, strict_json, digest

MAX_STREAM_BYTES = 512 * 1024
MAX_PREFIX_BYTES = 4096
MAX_PROGRESS_RECORDS = 64
MAX_COMPLETED_FILES = 1
JSON_WHITESPACE = b' \t\r\n'


def byte_span(raw, offset, length):
    return {'offset': offset, 'bytes': length,
            'sha256': digest(raw[offset:offset + length])}


def parse(raw, *, allow_core_progress):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_STREAM_BYTES,
            'FRAME_STREAM_SIZE')
    offset = 0
    progress = []
    dots = 0
    while offset < len(raw) and raw[offset:offset + 1] != b'{':
        require(allow_core_progress, 'CLI_REQUIRES_PURE_JSON')
        require(len(progress) < MAX_PROGRESS_RECORDS, 'FRAME_PROGRESS_LIMIT')
        end = raw.find(b'\n', offset, min(len(raw), MAX_PREFIX_BYTES) + 1)
        require(end != -1, 'FRAME_INCOMPLETE_OR_OVERSIZE_PREFIX')
        token = raw[offset:end]
        if token == b'.':
            kind, count = 'completed_file', 1
            dots += 1
            require(dots <= MAX_COMPLETED_FILES, 'FRAME_COMPLETED_SCOPE')
        else:
            require(0 < len(token) <= 10 and all(48 <= b <= 57 for b in token),
                    'FRAME_UNKNOWN_PREFIX')
            require(token == b'0' or token[:1] != b'0', 'FRAME_NONCANONICAL_COUNT')
            count = int(token)
            require(count == 0, 'FRAME_EXTRA_TARGETS_OUT_OF_SCOPE')
            kind = 'extra_targets'
        length = end + 1 - offset
        require(end + 1 <= MAX_PREFIX_BYTES, 'FRAME_PREFIX_LIMIT')
        progress.append({**byte_span(raw, offset, length), 'kind': kind, 'value': count})
        offset = end + 1
    require(offset < len(raw) and raw[offset:offset + 1] == b'{', 'FRAME_JSON_MISSING')
    body = raw[offset:]
    try:
        text = body.decode('utf-8', errors='strict')
    except UnicodeDecodeError as exc:
        raise EvidenceError('FRAME_INVALID_UTF8') from exc
    # Preserve duplicate-key/nonfinite/multiple-value rejection from common.
    value = strict_json(text)
    require(type(value) is dict, 'FRAME_OBJECT_REQUIRED')
    json_length = len(body.rstrip(JSON_WHITESPACE))
    audit = {'schema': 'offline-a1-strict-framing/v1',
             'mode': 'core-single-config' if allow_core_progress else 'cli-pure-json',
             'raw': byte_span(raw, 0, len(raw)),
             'progress': progress, 'progress_bytes': offset,
             'completed_file_records': dots, 'extra_targets': 0,
             'json': byte_span(raw, offset, json_length),
             'trailing_whitespace': byte_span(raw, offset + json_length, len(body) - json_length),
             'framing_only_not_acceptance': True, 'coverage_inferred_from_progress': False}
    return value, audit


def core_json(raw):
    return parse(raw, allow_core_progress=True)


def cli_json(raw):
    return parse(raw, allow_core_progress=False)
