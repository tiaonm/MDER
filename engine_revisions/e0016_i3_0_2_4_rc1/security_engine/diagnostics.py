"""有界、默认关闭的私有求值诊断；不改变分析值/预算，不写stderr或公共wire。"""
from contextlib import contextmanager
from contextvars import ContextVar
from hashlib import sha256
from itertools import islice
import json
import re


SCHEMA = 'e-eval-diag/1'
PREFIX = 'NATIVE_I3_EVAL_DIAG'
STAGES = frozenset(('binding', 'evaluation', 'model', 'usage', 'publication',
                    'capability', 'site_summary', 'summary'))
FIELDS = frozenset(('schema', 'seq', 'stage', 'function_id', 'context', 'node_id',
    'operation', 'path', 'file_sha256', 'span', 'target', 'model_id', 'sources',
    'unknowns', 'init', 'types', 'normal_before', 'normal_after', 'sink_evaluated',
    'args', 'argument_count', 'reason', 'registered', 'observed', 'first_normal_stop',
    'truncated', 'dropped', 'event_count', 'registered_sites_count', 'observed_sites_count'))
SPAN_KEYS = ('start_byte', 'end_byte', 'start_line', 'end_line',
             'start_column_byte', 'end_column_byte')
_B1_SPAN_KEYS = frozenset((*SPAN_KEYS, 'schema', 'protocol_version', 'workspace_id',
                           'project_id', 'snapshot_id', 'path', 'file_sha256'))
VALUE_KEYS = ('sources', 'unknowns', 'init', 'types')
_CODE = re.compile(r'[A-Za-z_][A-Za-z0-9_]{0,127}\Z')
_SHA = re.compile(r'[0-9a-f]{64}\Z')
_ACTIVE = ContextVar('security_engine_private_diagnostics', default=None)
_COUNTER_MAX = 2147483647


def _compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':'), allow_nan=False)


def _wire_size(value):
    # 与M逐行collector一致：prefix、一个空格、UTF-8 compact JSON和LF均占预算。
    return len((PREFIX + ' ' + _compact(value) + '\n').encode('utf-8'))


def _positive(value, maximum):
    if type(value) is not int or value < 1:
        raise ValueError('invalid_private_diagnostic_limit')
    return min(value, maximum)


class Session:
    """只保存白名单标量与有界图标识；分析对象仅在emit期间只读，不被留作引用。"""
    def __init__(self, observer, *, source_sha256s, function_ids, node_ids,
                 max_events, max_bytes, max_line_bytes):
        if not callable(observer):
            raise ValueError('private_diagnostic_observer_required')
        self.observer = observer
        self.max_events = _positive(max_events, 512)
        self.max_bytes = _positive(max_bytes, 524288)
        self.max_line_bytes = _positive(max_line_bytes, 8192)
        self.filters = (frozenset(source_sha256s), frozenset(function_ids), frozenset(node_ids))
        self.event_count = self.byte_count = self.dropped = 0
        self.truncated = self.closed = False
        self.first_stop_seen = False
        self._seen, self._registered, self._observed = set(), {}, set()
        self._stage_counts = {stage: 0 for stage in STAGES}
        self._summary_reserve = min(self.max_bytes, 384)
        # 按过滤后的函数/上下文保留首个确定normal-stop，最多八份且仍在原总预算内。
        # 小预算先压缩份数，不能为诊断扩容；无过滤时也不让第一个开放函数独占断点。
        self._stop_slots = min(8, max(1, (self.max_events - 1) // 8),
            max(1, (self.max_bytes - self._summary_reserve) // self.max_line_bytes))
        self._first_stops = set()
        available = max(0, self.max_events - 1 - self._stop_slots)
        weights = (('binding', 20), ('evaluation', 30), ('model', 15), ('usage', 10),
                   ('publication', 10), ('capability', 10), ('site_summary', 5))
        self._quota = {stage: available * weight // 100 for stage, weight in weights}
        for stage, _weight in weights:
            if sum(self._quota.values()) >= available:
                break
            self._quota[stage] += 1
        self._site_limit = 4096

    def _drop(self, *, truncated=True):
        self.dropped = min(_COUNTER_MAX, self.dropped + 1)
        self.truncated = self.truncated or truncated

    def _text(self, value, flag, maximum=256, *, code=False):
        if value is None:
            return None
        if type(value) is not str:
            flag[0] = True
            return None
        if code and not _CODE.fullmatch(value):
            flag[0] = True
            return 'non_code_identifier'
        # 先按字符限幅，再编码，避免诊断为截断一个超长字段而先分配其全量字节。
        raw = value[:maximum].encode('utf-8', errors='replace')
        if len(value) > maximum or len(raw) > maximum:
            flag[0] = True
            return raw[:maximum].decode('utf-8', errors='ignore')
        normalized = raw.decode('utf-8')
        flag[0] = flag[0] or normalized != value
        return normalized

    def _set(self, value, flag, *, code=False, limit=64):
        if value is None:
            return None
        if type(value) not in (tuple, list, set, frozenset):
            flag[0] = True
            return None
        # 不对任意对象调用repr/str；只读诊断不能运行待审对象协议。
        clean = set()
        if len(value) > 256:
            flag[0] = True
        for item in islice(value, 256):
            text = self._text(item, flag, 128, code=code)
            if text is not None:
                clean.add(text)
        rows = sorted(clean)
        if len(rows) > limit:
            flag[0] = True
        return rows[:limit]

    def _value(self, value, flag):
        if value is None:
            return {key: None for key in VALUE_KEYS}
        return {key: self._set(getattr(value, key, None), flag, code=key in ('unknowns', 'init'),
                              limit=64 if key == 'sources' else 32)
                for key in VALUE_KEYS}

    def _origin(self, origin, flag):
        if origin is None:
            return {'path': None, 'file_sha256': None, 'span': None}
        digest = getattr(origin, 'file_sha256', None)
        if type(digest) is not str or not _SHA.fullmatch(digest):
            digest = None
            flag[0] = True
        span = None
        if getattr(origin, 'kind', None) == 'span':
            pairs = getattr(origin, 'coordinates', ())
            if type(pairs) in (tuple, list):
                coordinates = dict(pairs)
                keys = set(coordinates)
                complete = len(pairs) == len(coordinates)
                if keys == _B1_SPAN_KEYS and complete:
                    # 生产Origin携带完整已准入B1 SourceSpan，不只六个数字。
                    # 复用公共schema核结构，身份还必须与真实Origin相同；只投影六坐标。
                    try:
                        from engine_protocol import validate
                        validate('se.source_span/1', coordinates)
                        complete = (coordinates['path'] == getattr(origin, 'path', None)
                                    and coordinates['file_sha256'] == digest)
                    except BaseException:
                        complete = False
                elif keys != set(SPAN_KEYS):
                    complete = False
                valid = (complete and digest is not None
                    and type(getattr(origin, 'path', None)) is str and bool(origin.path)) and all(type(coordinates.get(k)) is int
                    and 0 <= coordinates[k] <= 9223372036854775807 for k in SPAN_KEYS)
                if valid:
                    valid = (coordinates['start_byte'] <= coordinates['end_byte']
                        and 1 <= coordinates['start_line'] <= coordinates['end_line']
                        and (coordinates['start_line'] != coordinates['end_line']
                             or coordinates['start_column_byte'] <= coordinates['end_column_byte']))
                if valid:
                    span = {key: coordinates[key] for key in SPAN_KEYS}
                else:
                    flag[0] = True
            else:
                flag[0] = True
        return {'path': self._text(getattr(origin, 'path', None), flag, 1024),
                'file_sha256': digest, 'span': span}

    def _matches(self, digest, fid, nid):
        # 每个非空过滤维度都必须匹配；不做OR、substring或缺值补齐。
        return all(not allowed or value in allowed
                   for allowed, value in zip(self.filters, (digest, fid, nid)))

    def _site(self, event):
        fid, nid = event.get('function_id'), event.get('node_id')
        return (fid, nid) if fid is not None and nid is not None else None

    def _track(self, event):
        key = self._site(event)
        if key is None:
            return
        if event['stage'] == 'binding' and event.get('registered') is True:
            if key not in self._registered and len(self._registered) >= self._site_limit:
                self._drop()
            else:
                self._registered[key] = {k: event.get(k) for k in (
                    'function_id', 'node_id', 'operation', 'path', 'file_sha256',
                    'span', 'target', 'model_id')}
        if event['stage'] in ('evaluation', 'model') and event.get('observed') is not False:
            if len(self._observed) >= self._site_limit and key not in self._observed:
                self._drop()
            else:
                self._observed.add(key)

    def _fit(self, event):
        # 可变大集合先限幅；进一步减小仍显式truncated，不把未观察改写成空集合。
        for limit in (64, 16, 4, 1, 0):
            if limit != 64:
                event['truncated'] = True
                for record in (event, *(event.get('args') or ())):
                    for key in VALUE_KEYS:
                        rows = record.get(key)
                        if type(rows) is list and len(rows) > limit:
                            record[key] = rows[:limit] if limit else None
            if _wire_size(event) <= self.max_line_bytes:
                return event
        return None

    def _send(self, event, *, critical=False, closing=False):
        if self.closed or self.max_events == 1 and not closing:
            self._drop()
            return
        regular_cap = max(0, self.max_events - 1 - self._stop_slots)
        if self.event_count >= self.max_events - 1:
            self._drop()
            return
        stage = event['stage']
        if not critical and not closing and (self.event_count >= regular_cap
                or self._stage_counts[stage] >= self._quota.get(stage, 0)):
            self._drop()
            return
        event['seq'] = self.event_count + 1
        event = self._fit(event)
        if event is None:
            self._drop()
            return
        key = sha256(_compact({k: v for k, v in event.items()
                               if k not in ('seq', 'first_normal_stop')}).encode('utf-8')).digest()
        if key in self._seen:
            self._drop(truncated=False)
            return
        size = _wire_size(event)
        pending_stops = max(0, self._stop_slots - len(self._first_stops))
        stop_reserve = (min(pending_stops * self.max_line_bytes,
                            max(0, self.max_bytes - self._summary_reserve))
                        if not closing and self.max_events > 1 else 0)
        if self.byte_count + size + self._summary_reserve + stop_reserve > self.max_bytes:
            self._drop()
            return
        # 在交给observer之前按尝试扣账。打印后抛错不能证明该行未写，更不能返还
        # 配额无限重试；seq/event_count是观察器调用尝试，不是stderr落盘或求值证据。
        self._seen.add(key)
        self.event_count += 1
        self.byte_count += size
        self._stage_counts[stage] += 1
        self.truncated = self.truncated or bool(event.get('truncated'))
        try:
            # observer仅收到新字典，不能取得原Value/Origin/源码对象；异常不进分析控制流。
            self.observer(json.loads(_compact(event)))
        except BaseException:
            self._drop()

    def emit(self, stage, *, origin=None, function_id=None, context=None, node_id=None,
             operation=None, target=None, model_id=None, value=None,
             normal_before=None, normal_after=None, sink_evaluated=None, arguments=None,
             reason=None, registered=None, observed=None):
        if self.closed:
            return
        # 先按便宜的真实ID拒绝未选事件，再校跨度/值，避免宽项目消耗诊断序列化开销。
        # 非空维度仍是交集；缺函数/节点不会靠来源过滤或后续规范化补成匹配。
        if ((self.filters[1] and function_id not in self.filters[1])
                or (self.filters[2] and node_id not in self.filters[2])):
            return
        if self.filters[0] and getattr(origin, 'file_sha256', None) not in self.filters[0]:
            return
        flag = [False]
        event = {'schema': SCHEMA, 'stage': stage}
        event.update(self._origin(origin, flag))
        for key, actual in (('function_id', function_id), ('node_id', node_id),
                            ('operation', operation), ('target', target), ('model_id', model_id)):
            event[key] = self._text(actual, flag)
        if not self._matches(event['file_sha256'], function_id, node_id):
            return
        if stage not in STAGES:
            self._drop()
            return
        if stage == 'summary':
            self.finish()
            return
        if context is None:
            event['context'] = None
        elif type(context) is tuple:
            event['context'] = [self._text(v, flag, 128) for v in context[:16]]
            flag[0] = flag[0] or len(context) > 16
        else:
            event['context'] = None
            flag[0] = True
        event.update(self._value(value, flag))
        for key, actual in (('normal_before', normal_before), ('normal_after', normal_after),
                            ('sink_evaluated', sink_evaluated), ('registered', registered), ('observed', observed)):
            event[key] = actual if type(actual) is bool else None
        event['reason'] = self._text(reason, flag, 128, code=True)
        event['args'], event['argument_count'] = None, None
        if type(arguments) in (tuple, list):
            event['argument_count'] = len(arguments)
            event['args'] = [{'slot': at, **self._value(v, flag)} for at, v in enumerate(arguments[:8])]
            flag[0] = flag[0] or len(arguments) > 8
        elif arguments is not None:
            flag[0] = True
        self._track(event)
        stopped = stage == 'evaluation' and normal_before is True and normal_after is False
        stop_key = (event['function_id'], tuple(event['context']) if event['context'] is not None else None)
        critical = stopped and stop_key not in self._first_stops and len(self._first_stops) < self._stop_slots
        if critical:
            self._first_stops.add(stop_key)
        self.first_stop_seen = self.first_stop_seen or stopped
        event['first_normal_stop'] = critical
        event['truncated'] = flag[0]
        self._send(event, critical=critical)

    def finish(self):
        if self.closed:
            return
        for key, metadata in self._registered.items():
            if key in self._observed:
                continue
            event = {'schema': SCHEMA, 'stage': 'site_summary', **metadata,
                     'reason': 'registered_eval_not_observed', 'registered': True,
                     'observed': False, 'truncated': False}
            self._send(event, closing=True)
        summary = {'schema': SCHEMA, 'seq': self.event_count + 1, 'stage': 'summary',
                   'event_count': self.event_count + 1, 'dropped': self.dropped,
                   'truncated': self.truncated, 'registered_sites_count': len(self._registered),
                   'observed_sites_count': len(self._observed & self._registered.keys()),
                   'first_normal_stop': self.first_stop_seen}
        size = _wire_size(summary)
        if size <= self.max_line_bytes and self.byte_count + size <= self.max_bytes:
            self.byte_count += size
            self.event_count += 1
            try:
                self.observer(json.loads(_compact(summary)))
            except BaseException:
                self._drop()
        else:
            self._drop()
        self.closed = True


@contextmanager
def capture(observer, *, source_sha256s=(), function_ids=(), node_ids=(),
            max_events=512, max_bytes=524288, max_line_bytes=8192):
    session = Session(observer, source_sha256s=source_sha256s, function_ids=function_ids,
                      node_ids=node_ids, max_events=max_events, max_bytes=max_bytes,
                      max_line_bytes=max_line_bytes)
    token = _ACTIVE.set(session)
    try:
        yield session
    finally:
        _ACTIVE.reset(token)
        try:
            session.finish()
        except BaseException:
            # 清理诊断也不覆盖原分析异常；不透传异常文本/堆或待审源码。
            session._drop()
            session.closed = True


def emit(stage, *, origin=None, function_id=None, context=None, node_id=None,
         operation=None, target=None, model_id=None, value=None, normal_before=None,
         normal_after=None, sink_evaluated=None, arguments=None, reason=None,
         registered=None, observed=None):
    session = _ACTIVE.get()
    if session is None:
        return  # 默认关闭不触碰Origin、Value或任何分析状态。
    try:
        session.emit(stage, origin=origin, function_id=function_id, context=context,
                     node_id=node_id, operation=operation, target=target, model_id=model_id,
                     value=value, normal_before=normal_before, normal_after=normal_after,
                     sink_evaluated=sink_evaluated, arguments=arguments, reason=reason,
                     registered=registered, observed=observed)
    except BaseException:
        session._drop()  # 错误对象协议/序列化/observer错误都不改变分析返回或预算。
