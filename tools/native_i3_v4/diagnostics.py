"""有界stderr诊断采集/只读回读；诊断从不补成candidate或改变公共结果。"""
from bisect import bisect_right
import hashlib
import json
import re

PREFIX = b'NATIVE_I3_EVAL_DIAG '
MAX_EVENTS = 512
MAX_BYTES = 512 * 1024
MAX_LINE_BYTES = 8 * 1024
MAX_STDERR_BYTES = 4 * 1024 * 1024
BINDING_FIELDS = ('task_id', 'workspace', 'project_id', 'snapshot_id',
                  'composition_sha256', 'rule_pack_sha256', 'model_pack_sha256')
SPAN_FIELDS = frozenset(('start_byte', 'end_byte', 'start_line', 'end_line',
                        'start_column_byte', 'end_column_byte'))
# E事件保持原样，以下只是M内部stderr允许字段，不另造公共wire或宽松dict后门。
EVENT_FIELDS = frozenset(('schema', 'seq', 'stage', 'function_id', 'context', 'node_id',
    'operation', 'path', 'file_sha256', 'span', 'target', 'model_id', 'sources', 'unknowns',
    'init', 'types', 'normal_before', 'normal_after', 'sink_evaluated', 'args', 'argument_count',
    'reason', 'registered', 'observed', 'first_normal_stop', 'truncated', 'dropped', 'event_count',
    'registered_sites_count', 'observed_sites_count'))
STAGES = frozenset(('binding', 'evaluation', 'model', 'usage', 'publication', 'capability',
                    'site_summary', 'summary'))
ARGUMENT_FIELDS = frozenset(('slot', 'sources', 'unknowns', 'init', 'types'))
SHA = re.compile(r'[0-9a-f]{64}\Z')
TOKEN = re.compile(r'[A-Za-z0-9_.$:/#@+?*\-]{1,256}\Z')


class _DiagnosticError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def _require(value, code):
    if not value:
        # 只报固定原因码，不把事件原文、异常repr或秘密写回stderr。
        raise _DiagnosticError(code)


def _encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False).encode('utf-8')


def _document(raw):
    def pairs(values):
        result = {}
        for name, value in values:
            _require(name not in result, 'duplicate_key')
            result[name] = value
        return result
    return json.loads(raw.decode('utf-8'), object_pairs_hook=pairs,
        parse_constant=lambda _: _require(False, 'nonfinite_number'))


def _token(value, *, nullable=False):
    _require((nullable and value is None) or type(value) is str and TOKEN.fullmatch(value), 'label_invalid')


def _labels(value):
    # None是“未知/未取得”；只有生产者确实给出空集合时才保留[]。
    if value is None:
        return
    _require(type(value) is list and len(value) <= 64 and len(set(value)) == len(value), 'labels_invalid')
    for item in value:
        _token(item)


def _relative(value):
    _require(type(value) is str and 0 < len(value) <= 512 and ':' not in value
        and '\\' not in value and not value.startswith('/')
        and all(p not in ('', '.', '..') for p in value.split('/'))
        and not any(ord(c) < 32 for c in value), 'source_path_invalid')


def _scope(request):
    """沿用RuleJob或已有平台request，只提取准确身份，不从环境补值。"""
    _require(type(request) is dict, 'request_invalid')
    if 'task_id' in request:
        value = {key: request.get(key) for key in BINDING_FIELDS}
        files = request.get('files')
    else:
        spec, snapshot = request.get('specification'), request.get('snapshot')
        _require(type(spec) is dict and type(snapshot) is dict, 'request_invalid')
        value = {'task_id': request.get('id'), 'workspace': request.get('workspace'),
                 'project_id': spec.get('project_id'), 'snapshot_id': snapshot.get('id'),
                 **{key: spec.get(key) for key in BINDING_FIELDS if key.endswith('_sha256')}}
        files = spec.get('inputs')
    for key in BINDING_FIELDS:
        if key.endswith('_sha256'):
            _require(type(value[key]) is str and SHA.fullmatch(value[key]), 'binding_invalid')
        else:
            _token(value[key])
    _require(type(files) is list and 1 <= len(files) <= 5000, 'source_inventory_invalid')
    entries = {}
    for item in files:
        _require(type(item) is dict and {'path', 'bytes', 'sha256'} <= set(item), 'source_inventory_invalid')
        _relative(item['path'])
        _require(item['path'] not in entries and type(item['bytes']) is int
            and 0 <= item['bytes'] <= 2 * 1024 * 1024
            and type(item['sha256']) is str and SHA.fullmatch(item['sha256']), 'source_inventory_invalid')
        entries[item['path']] = {name: item[name] for name in ('path', 'bytes', 'sha256')}
    return value, entries


class _Verifier:
    def __init__(self, binding, entries, source_reader):
        self.binding, self.entries, self.reader = binding, entries, source_reader
        self.cache, self.last_seq, self.engine_summary_seen = {}, -1, False

    def source(self, event):
        path, source_sha, span = event.get('path'), event.get('file_sha256'), event.get('span')
        if path is None:
            _require(source_sha is None and span is None, 'source_fields')
            return
        _relative(path)
        entry = self.entries.get(path)
        _require(entry is not None and source_sha == entry['sha256'], 'source_identity')
        if span is None:
            return  # 无精确位置保持无精确位置，不由文件名补行号。
        _require(type(span) is dict and set(span) == SPAN_FIELDS, 'span_fields')
        lo, hi = span['start_byte'], span['end_byte']
        _require(type(lo) is int and type(hi) is int and 0 <= lo < hi <= entry['bytes'], 'span_range')
        for key in ('start_line', 'end_line', 'start_column_byte', 'end_column_byte'):
            _require(type(span[key]) is int and span[key] >= (1 if key.endswith('line') else 0), 'span_coordinates')
        _require(span['start_line'] <= span['end_line'] <= entry['bytes'] + 1
            and span['start_column_byte'] <= entry['bytes'] and span['end_column_byte'] <= entry['bytes']
            and (span['start_line'] != span['end_line'] or span['start_column_byte'] < span['end_column_byte']),
            'span_coordinates')
        if self.reader is None:
            return  # 明确只核清单范围；返回值另外标bounds_only，不谎称字节坐标已核。
        if entry['path'] not in self.cache:
            raw = self.reader(dict(entry))
            _require(type(raw) is bytes and len(raw) == entry['bytes']
                and hashlib.sha256(raw).hexdigest() == entry['sha256'], 'source_bytes_changed')
            raw.decode('utf-8-sig')
            # 同文件只核一次原SHA与换行索引，避免每事件重复扫描整文件。
            self.cache[entry['path']] = raw, [0] + [i + 1 for i, b in enumerate(raw) if b == 10]
        raw, starts = self.cache[entry['path']]
        for offset, line, col in ((lo, span['start_line'], span['start_column_byte']),
                                  (hi, span['end_line'], span['end_column_byte'])):
            _require(offset == len(raw) or not 128 <= raw[offset] < 192, 'span_utf8_boundary')
            index = bisect_right(starts, offset) - 1
            _require(line == index + 1 and col == offset - starts[index], 'span_coordinates')

    def event(self, event):
        _require(type(event) is dict and {'schema', 'seq', 'stage'} <= set(event)
            and set(event) <= EVENT_FIELDS, 'event_fields')
        _require(event['schema'] == 'e-eval-diag/1' and event['stage'] in STAGES, 'event_kind')
        _require(type(event['seq']) is int and self.last_seq < event['seq'] <= 1000000
                 and not self.engine_summary_seen, 'event_sequence')
        self.source(event)
        for name in ('function_id', 'node_id', 'operation', 'target', 'model_id', 'reason'):
            if name in event:
                _token(event[name], nullable=True)
        if 'context' in event:
            context = event['context']
            _require(context is None or type(context) is list and len(context) <= 64, 'context_invalid')
            if context is not None:
                for item in context:
                    _token(item)
        for name in ('normal_before', 'normal_after', 'sink_evaluated', 'registered', 'observed',
                     'first_normal_stop', 'truncated'):
            if name in event:
                _require(event[name] is None or type(event[name]) is bool, 'event_boolean')
        for name in ('sources', 'unknowns', 'init', 'types'):
            if name in event:
                _labels(event[name])
        for name in ('argument_count', 'dropped', 'event_count', 'registered_sites_count', 'observed_sites_count'):
            if name in event:
                _require(event[name] is None or type(event[name]) is int
                         and 0 <= event[name] <= 2147483647, 'event_count')
        if 'args' in event and event['args'] is not None:
            _require(type(event['args']) is list and len(event['args']) <= 8, 'arguments_invalid')
            slots = set()
            for value in event['args']:
                _require(type(value) is dict and 'slot' in value and set(value) <= ARGUMENT_FIELDS,
                         'argument_fields')
                slot = value['slot']
                _require(type(slot) is int and 0 <= slot < 128 and slot not in slots, 'argument_slot')
                slots.add(slot)
                for key in ('sources', 'unknowns', 'init', 'types'):
                    if key in value:
                        _labels(value[key])
        self.last_seq = event['seq']
        self.engine_summary_seen = event['stage'] == 'summary'


class DiagnosticCollector:
    """worker内部可调用observer；非法或超额诊断只丢弃，不改变引擎求值结果。"""
    def __init__(self, job, *, source_reader=None, max_events=MAX_EVENTS,
                 max_bytes=MAX_BYTES, max_line_bytes=MAX_LINE_BYTES):
        _require(type(max_events) is int and 1 <= max_events <= MAX_EVENTS
            and type(max_bytes) is int and 1024 <= max_bytes <= MAX_BYTES
            and type(max_line_bytes) is int and 512 <= max_line_bytes <= MAX_LINE_BYTES, 'diagnostic_limits')
        self.binding, entries = _scope(job)
        self.verifier = _Verifier(self.binding, entries, source_reader)
        self.max_events, self.max_bytes, self.max_line = max_events, max_bytes, max_line_bytes
        self.lines, self.size, self.dropped, self.invalid = [], 0, 0, 0
        self.truncated, self.closed, self.finished = False, False, None
        maximum_summary = {'kind': 'collector_summary', 'binding': self.binding,
            'summary': {'accepted_events': max_events - 1, 'dropped_events': 2147483647,
                        'invalid_events': 2147483647, 'truncated': False, 'closed': True}}
        self.reserve = len(PREFIX + _encoded(maximum_summary) + b'\n')
        _require(self.reserve <= max_line_bytes and self.reserve <= max_bytes, 'diagnostic_summary_limit')

    def observe(self, event):
        if self.closed:
            return False
        try:
            self.verifier.event(event)
            raw = PREFIX + _encoded({'kind': 'event', 'binding': self.binding, 'event': event}) + b'\n'
        except Exception:
            self.dropped += 1
            self.invalid += 1
            return False
        # 按当前真实binding预留最坏计数summary，保证超限或全空也能结束观察。
        if (len(self.lines) >= self.max_events - 1 or len(raw) > self.max_line
                or self.size + len(raw) + self.reserve > self.max_bytes):
            self.dropped += 1
            self.truncated = True
            return False
        self.lines.append(raw)
        self.size += len(raw)
        return True

    __call__ = observe

    def finish(self):
        if self.finished is not None:
            return self.finished
        self.closed = True
        value = {'kind': 'collector_summary', 'binding': self.binding,
                 'summary': {'accepted_events': len(self.lines), 'dropped_events': self.dropped,
                             'invalid_events': self.invalid, 'truncated': self.truncated, 'closed': True}}
        line = PREFIX + _encoded(value) + b'\n'
        _require(len(line) <= self.max_line and self.size + len(line) <= self.max_bytes, 'summary_limit')
        self.finished = b''.join(self.lines) + line
        return self.finished


def parse_eval_diagnostics(stderr_bytes, request, *, source_reader=None):
    """只读原stderr；完整仅指诊断传输闭合，绝非求值/安全或候选成立。"""
    _require(type(stderr_bytes) is bytes, 'stderr_not_bytes')
    value = {'state': 'missing', 'diagnostic_only': True, 'candidate_evidence': False,
             'security_confirmation': False, 'interpretation': 'diagnostic_transport_only',
             'stderr_ref': {'bytes': len(stderr_bytes), 'sha256': hashlib.sha256(stderr_bytes).hexdigest()},
             'events': [], 'summary': None, 'errors': [],
             'source_validation': 'exact_bytes' if source_reader is not None else 'bounds_only'}
    try:
        _require(len(stderr_bytes) <= MAX_STDERR_BYTES, 'stderr_limit')
        binding, entries = _scope(request)
        verifier = _Verifier(binding, entries, source_reader)
        offset, diagnostic_bytes, found = 0, 0, False
        for number, raw in enumerate(stderr_bytes.splitlines(keepends=True), 1):
            start = offset
            offset += len(raw)
            if not raw.startswith(PREFIX):
                continue
            found = True
            diagnostic_bytes += len(raw)
            _require(len(raw) <= MAX_LINE_BYTES and diagnostic_bytes <= MAX_BYTES, 'diagnostic_limit')
            _require(raw.endswith(b'\n'), 'diagnostic_partial_line')
            record = _document(raw[len(PREFIX):].removesuffix(b'\n').removesuffix(b'\r'))
            _require(type(record) is dict and record.get('binding') == binding, 'diagnostic_binding')
            region = {'line': number, 'start_byte': start, 'end_byte': offset}
            if record.get('kind') == 'event':
                _require(set(record) == {'kind', 'binding', 'event'} and value['summary'] is None
                    and len(value['events']) < MAX_EVENTS - 1, 'diagnostic_order')
                verifier.event(record['event'])
                value['events'].append({'event': record['event'], 'stderr_range': region})
            elif record.get('kind') == 'collector_summary':
                _require(set(record) == {'kind', 'binding', 'summary'} and value['summary'] is None,
                         'diagnostic_order')
                summary = record['summary']
                _require(type(summary) is dict and set(summary) == {'accepted_events', 'dropped_events',
                    'invalid_events', 'truncated', 'closed'}, 'summary_fields')
                for key in ('accepted_events', 'dropped_events', 'invalid_events'):
                    _require(type(summary[key]) is int and 0 <= summary[key] <= 1000000, 'summary_counts')
                _require(summary['accepted_events'] == len(value['events'])
                    and summary['invalid_events'] <= summary['dropped_events']
                    and type(summary['truncated']) is bool and summary['closed'] is True
                    and (not summary['truncated'] or summary['dropped_events'] > 0), 'summary_counts')
                value['summary'] = {'value': summary, 'stderr_range': region}
            else:
                _require(False, 'diagnostic_kind')
        if not found:
            return value
        _require(value['summary'] is not None, 'diagnostic_summary_missing')
        summary = value['summary']['value']
        if summary['invalid_events']:
            value['state'] = 'invalid'
            value['errors'] = ['producer_rejected_event']
        else:
            engine_summaries = [row['event'] for row in value['events'] if row['event']['stage'] == 'summary']
            engine_truncated = bool(engine_summaries and engine_summaries[0].get('truncated') is True)
            if not engine_summaries and not summary['truncated']:
                value['state'] = 'missing'
                value['errors'] = ['engine_summary_missing']
            else:
                value['state'] = 'truncated' if summary['truncated'] or engine_truncated else 'complete'
        return value
    except Exception as error:
        value['state'] = 'invalid'
        # 只保留已知验证码；JSON/解码/读者异常文本可能包含原字节，因此禁止回显。
        code = error.code if type(error) is _DiagnosticError else 'diagnostic_validation_error'
        value['errors'] = [code]
        return value
