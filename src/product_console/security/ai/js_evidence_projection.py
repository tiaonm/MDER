"""把已绑定JS生产者的半开原位严格投影为平台的覆盖行表示。

公共E原位的结束行取 ``end_byte`` 边界，平台的问题区间则取最后覆盖字节。
本模块只转换这两种表示，不改公共Origin、风险语义或原始分析结果，也不
打开源码路径、运行解析器。调用方仍须核定方法摘要与实际生产者身份。
"""
from bisect import bisect_right
from copy import deepcopy
from hashlib import sha256
import json


PROJECTION_SCHEMA = 'm.javascript-location-projection/1'
PROJECT_SCHEMA = 'm.javascript-analysis-projection/1'
RECIPE_IDS = frozenset({'javascript-request-flow/0.1.0-rc1',
                        'javascript-request-flow/0.2.0-rc1',
                        'javascript-request-flow/0.3.0-rc1',
                        'javascript-request-flow/0.3.0-rc2'})
_KEY = 'location_projection'
_COORDS = ('start_line', 'end_line', 'start_byte', 'end_byte')
_IDENTITY = ('path', 'source_sha256', *_COORDS)


def _require(condition, reason):
    if not condition:
        raise ValueError('JS_PROJECTION_' + reason)


def _encoded(value):
    """JSON摘要只用于原件和投影的互认，不把自报摘要当成签名或发布准入。"""
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True,
                          separators=(',', ':'), allow_nan=False).encode('utf8')
    except (TypeError, ValueError, UnicodeError, RecursionError) as error:
        raise ValueError('JS_PROJECTION_JSON') from error


def _path(value):
    _require(type(value) is str and bool(value) and value == value.strip()
             and not any(char in value for char in ('\\', ':', '\x00'))
             and not any(ord(char) < 32 or ord(char) == 127 for char in value)
             and not value.startswith('/')
             and all(part not in {'', '.', '..'} for part in value.split('/')), 'PATH')


class _Sources:
    """一次建立原字节行索引，避免同项目数千证据点重复解码/扫描全文。"""
    def __init__(self, sources):
        _require(type(sources) is dict and len(sources) <= 128, 'SOURCES')
        _require(all(type(raw) is bytes and len(raw) <= 262144 for raw in sources.values())
                 and sum(map(len, sources.values())) <= 4194304, 'SOURCE_BUDGET')
        self.rows = {}
        for path, raw in sources.items():
            _path(path)
            try:
                raw.decode('utf8')
            except UnicodeError as error:
                raise ValueError('JS_PROJECTION_UTF8') from error
            self.rows[path] = (raw, sha256(raw).hexdigest(),
                               tuple([0] + [i + 1 for i, byte in enumerate(raw) if byte == 10]))

    def row(self, point):
        _require(type(point) is dict, 'POINT')
        path = point.get('path')
        _path(path)
        _require(path in self.rows, 'SOURCE_SCOPE')
        raw, digest, starts = self.rows[path]
        _require(point.get('source_sha256') == digest, 'SOURCE_SHA')
        return raw, starts

    @staticmethod
    def line(starts, offset):
        return bisect_right(starts, offset)

    @staticmethod
    def boundary(raw, offset):
        # hi-1只用来数覆盖行，绝不把它作为公共标量边界：它可能处于UTF8字符内部。
        _require(not (offset < len(raw) and raw[offset] & 0xC0 == 0x80), 'UTF8_BOUNDARY')
        _require(not (0 < offset < len(raw) and raw[offset - 1:offset + 1] == b'\r\n'),
                 'CRLF_BOUNDARY')

    def project(self, point, allow_file_gap=False):
        """同时返回严格投影及还原原件；已有投影也重新核字节/回执，不信任标签。"""
        raw, starts = self.row(point)
        original = deepcopy(point)
        receipt = original.pop(_KEY, None)
        _require(_KEY not in point or type(receipt) is dict, 'RECEIPT_TYPE')
        if receipt is not None:
            _require(all(type(point.get(name)) is int for name in _COORDS), 'PROJECTED_POINT_FIELDS')
            _require(type(receipt) is dict and set(receipt) == {
                'schema', 'input_lines', 'output_lines', 'original_location'}, 'RECEIPT_FIELDS')
            _require(receipt.get('schema') == PROJECTION_SCHEMA
                     and receipt.get('input_lines') == 'half_open_end_boundary'
                     and receipt.get('output_lines') == 'last_covered_byte', 'RECEIPT_CONVENTION')
            old = receipt.get('original_location')
            keys = {*_IDENTITY, *({'role'} if 'role' in point else set())}
            _require(type(old) is dict and set(old) == keys, 'ORIGINAL_LOCATION_FIELDS')
            _require(old.get('path') == point['path']
                     and old.get('source_sha256') == point['source_sha256'], 'ORIGINAL_IDENTITY')
            if 'role' in point:
                _require(old['role'] == point['role'], 'ORIGINAL_ROLE')
            original.update(old)
            self.row(original)

        present = [name in original for name in _COORDS]
        absent = not any(present)
        null = all(present) and all(original[name] is None for name in _COORDS)
        anchor = (all(present) and all(type(original[name]) is int for name in _COORDS)
                  and [original[name] for name in _COORDS] == [1, 1, 0, 0]
                  and original.get('role') == 'diagnostic_anchor'
                  and original.get('location_precision') == 'file_anchor_without_AST')
        if allow_file_gap and (absent or null or anchor):
            _require(type(original.get('reason')) is str and bool(original['reason']), 'GAP_REASON')
            _require(receipt is None, 'FILE_GAP_RECEIPT')
            return original, deepcopy(original), False
        _require(all(present) and all(type(original[name]) is int for name in _COORDS),
                 'POINT_FIELDS')
        lo, hi = original['start_byte'], original['end_byte']
        _require(0 <= lo < hi <= len(raw), 'POINT_BYTES')
        self.boundary(raw, lo)
        self.boundary(raw, hi)
        _require(original['start_line'] == self.line(starts, lo)
                 and original['end_line'] == self.line(starts, hi), 'E_BOUNDARY_LINES')
        _require(original.get('location_precision') != 'file_anchor_without_AST', 'ANCHOR_UPGRADE')
        position = {key: original[key] for key in _IDENTITY}
        if 'role' in original:
            _require(type(original['role']) is str, 'ROLE')
            position['role'] = original['role']
        expected = {'schema': PROJECTION_SCHEMA, 'input_lines': 'half_open_end_boundary',
                    'output_lines': 'last_covered_byte', 'original_location': position}
        projected = deepcopy(original)
        projected['end_line'] = self.line(starts, hi - 1)
        projected[_KEY] = expected
        if receipt is not None:
            _require(receipt == expected and point == projected, 'PROJECTED_POINT_CHANGED')
        return projected, original, True


def project_point(point, sources, *, allow_file_gap=False):
    """投影一个准确JS位置；返回新对象，原输入和公共边界坐标保持原样。"""
    return _Sources(sources).project(point, allow_file_gap)[0]


def validate_projected_point(point, sources, *, allow_file_gap=False):
    """核验M投影，不接受无回执的精确平面；文件级gap返回False，精确跨度True。"""
    projected, _, precise = _Sources(sources).project(point, allow_file_gap)
    _require(not precise or (_KEY in point and point == projected), 'PROJECTION_REQUIRED')
    return precise


def _items(container, key, *, required=False):
    if key not in container and not required:
        return []
    value = container.get(key)
    _require(type(value) is list and len(value) <= 10000, 'COLLECTION_' + key.upper())
    _require(all(type(item) is dict for item in value), 'ITEM_' + key.upper())
    return value


def _locations(result):
    """只走协议中明确的平面位置集合，保留公共E摘要/解析器回执的原表示。"""
    def evidence(item, depth=0):
        _require(depth < 8, 'EVIDENCE_DEPTH')
        for child in _items(item, 'evidence'):
            yield child, False
            yield from evidence(child, depth + 1)
    for row in result['files']:
        for field in ('candidates', 'gaps', 'coverage_limitations', 'not_applicable'):
            for item in _items(row, field, required=field in {'candidates', 'gaps'}):
                yield item, field != 'candidates'
                yield from evidence(item)
    for item in _items(result, 'coverage'):
        # 全局coverage可以不含位置；只有具名的源码not_applicable位置才需要转换。
        if item.get('state') == 'not_applicable' and 'source_sha256' in item:
            yield item, True
            yield from evidence(item)
    for edge in _items(result, 'cross_file_evidence', required=True):
        yield from evidence(edge)
    for item in _items(result, 'context_evidence'):
        if any(name in item for name in _COORDS):
            yield item, False
            yield from evidence(item)


def project_analysis(output, sources, recipe_id):
    """消费准确JS结果并生成严格的M平面副本；不读取磁盘、不重跑分析或补候选。

    重复调用须验证每处原位回执及完整原结果摘要。任何混合/伪造投影、身份
    不一致或非法边界都会失败，不能用已有投影标志跳过原字节核对。
    """
    _require(type(recipe_id) is str and recipe_id in RECIPE_IDS, 'RECIPE')
    _require(type(output) is dict and output.get('schema') == 'experience-project-review/1'
             and output.get('recipe_id') == recipe_id
             and output.get('source_execution') is False
             and output.get('security_confirmation') is False, 'PROJECT_IDENTITY')
    index = _Sources(sources)
    files = _items(output, 'files', required=True)
    selected = {name for name in sources if name.lower().endswith(('.js', '.mjs', '.cjs'))}
    _require(all(type(row.get('path')) is str for row in files), 'FILE_PATH')
    _require(len(files) == len(selected) and {row.get('path') for row in files} == selected,
             'FILE_COVERAGE')
    for row in files:
        index.row(row)
        _require(row.get('schema') == 'experience-source-review/1'
                 and row.get('recipe_id') == recipe_id
                 and row.get('source_execution') is False
                 and row.get('security_confirmation') is False, 'FILE_IDENTITY')
    # JSON树没有Python对象别名语义；先按实际wire形态复制，确保同一位置对象被
    # 多条证据链引用时也逐处处理，不因deepcopy保留别名而把第二处误当混合投影。
    wire = _encoded(output)
    _require(len(wire) <= 16 * 1024 ** 2, 'OUTPUT_BUDGET')
    canonical = json.loads(wire)
    projected, original = deepcopy(canonical), deepcopy(canonical)
    root_receipt = original.pop(_KEY, None)
    _require(_KEY not in output or type(root_receipt) is dict, 'PROJECT_RECEIPT_TYPE')
    if root_receipt is not None:
        _require(type(root_receipt) is dict
                 and type(root_receipt.get('precise_point_count')) is int, 'PROJECT_RECEIPT_FIELDS')
    projected.pop(_KEY, None)
    projected_points = list(_locations(projected))
    original_points = list(_locations(original))
    _require(len(projected_points) == len(original_points) <= 10000, 'POSITION_BUDGET')
    precise_count = 0
    for (point, allow_gap), (raw_point, _) in zip(projected_points, original_points):
        _require(root_receipt is not None or _KEY not in point, 'MIXED_PROJECT_REPRESENTATION')
        flat, raw, precise = index.project(point, allow_gap)
        point.clear()
        point.update(flat)
        raw_point.clear()
        raw_point.update(raw)
        precise_count += int(precise)
    # 非位置上下文仍核来源身份/大小；原E摘要及parser输出引用完全不重写。
    for context in _items(original, 'context_evidence'):
        index.row(context)
        if 'bytes' in context:
            _require(type(context['bytes']) is int
                     and context['bytes'] == len(sources[context['path']]), 'CONTEXT_BYTES')
    receipt = {'schema': PROJECT_SCHEMA, 'recipe_id': recipe_id,
               'raw_output_sha256': sha256(_encoded(original)).hexdigest(),
               'precise_point_count': precise_count,
               'input_lines': 'half_open_end_boundary', 'output_lines': 'last_covered_byte'}
    _require(root_receipt is None or root_receipt == receipt, 'PROJECT_RECEIPT_CHANGED')
    projected[_KEY] = receipt
    return projected
