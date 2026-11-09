"""JS 获准内存原件及原位；解析器 UTF-16 范围不直接充当公共 UTF-8 定位。"""
from hashlib import sha256
import json

import engine_protocol as ep
from security_engine.source import prepare_owned
from security_engine.semantics.ir import Origin, SourcePermit


class Origins:
    """只持有调用方交付的 bytes；不会按 AST 路径打开目标或规范化掉 BOM/CRLF。"""
    def __init__(self, files):
        rows = [(path, sha256(raw).hexdigest(), len(raw)) for path, raw in sorted(files.items())]
        identity = sha256(json.dumps(rows, separators=(',', ':')).encode('utf-8')).hexdigest()
        self.binding = {'workspace_id': 'w.d155.owned-memory', 'project_id': 'p.' + identity,
                        'snapshot_id': 's.' + identity}
        manifest = {**self.binding, 'files': [{'path': path, 'language_hint': 'javascript',
            'content_ref': {'schema': 'se.content_ref/1', 'protocol_version': ep.PROTOCOL_VERSION,
                **self.binding, 'content_id': 'c.' + digest, 'bytes': size, 'sha256': digest}}
            for path, digest, size in rows]}
        self.sources = {path: prepare_owned(manifest, path, files[path]) for path, _, _ in rows}
        self.permit = SourcePermit(tuple(sorted(self.binding.items())),
            frozenset((path, digest, 'javascript') for path, digest, _ in rows),
            'experience-js/0.1.0-rc1')

    def point(self, path, node, role='expression'):
        """只消费已校准的原字节范围；Program 空输入使用锚而不伪造非空 span。"""
        source = self.sources.get(path)
        if source is None or type(node) is not dict:
            raise ValueError('js_point_source_unknown')
        lo, hi = node.get('start_byte'), node.get('end_byte')
        if type(lo) is not int or type(hi) is not int or not 0 <= lo <= hi <= len(source.raw):
            raise ValueError('js_point_range')
        start, end = source.prepared.point(lo), source.prepared.point(hi)
        return {'path': path, 'source_sha256': source.sha256, 'start_byte': lo, 'end_byte': hi,
                'start_line': start[0], 'end_line': end[0], 'role': role}

    def origin(self, point):
        """原 SHA、边界、行号与快照闭合后才建立真实 E IR Origin。"""
        source = self.sources.get(point.get('path')) if type(point) is dict else None
        if source is None or point.get('source_sha256') != source.sha256:
            raise ValueError('js_origin_identity')
        lo, hi = point.get('start_byte'), point.get('end_byte')
        if type(lo) is not int or type(hi) is not int or not 0 <= lo <= hi <= len(source.raw):
            raise ValueError('js_origin_range')
        a, b = source.prepared.point(lo), source.prepared.point(hi)
        if point.get('start_line') != a[0] or point.get('end_line') != b[0]:
            raise ValueError('js_origin_line')
        if lo == hi:
            anchor = {'schema': 'se.diagnostic_anchor/1', 'protocol_version': ep.PROTOCOL_VERSION,
                **self.binding, 'path': source.path, 'file_sha256': source.sha256,
                'offset': lo, 'line': a[0], 'column_byte': a[1]}
            ep.validate('se.diagnostic_anchor/1', anchor)
            return Origin('anchor', source.path, source.sha256, tuple(sorted(anchor.items())))
        span = {'schema': 'se.source_span/1', 'protocol_version': ep.PROTOCOL_VERSION,
                **self.binding, 'path': source.path, 'file_sha256': source.sha256,
                'start_byte': lo, 'end_byte': hi, 'start_line': a[0], 'end_line': b[0],
                'start_column_byte': a[1], 'end_column_byte': b[1]}
        ep.validate_prepared_span(span, source.prepared)
        return Origin('span', source.path, source.sha256, tuple(sorted(span.items())))
