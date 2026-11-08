"""准确API的受限使用槽投影；不递归搜集任意字段污点，也不执行源代码。"""
from dataclasses import dataclass
import ntpath
import posixpath

from security_engine.semantics.domain import Value
from .arguments import primary_argument


@dataclass(frozen=True)
class Selection:
    index: int | None
    value: Value | None
    conditions: tuple[str, ...] = ()
    gaps: tuple[str, ...] = ()
    suppressed: bool = False


_HTTP_OPTIONS = frozenset(('http.request', 'http.get', 'https.request', 'https.get'))
_DESTINATION_FIELDS = frozenset(('hostname', 'host', 'protocol', 'port'))


def _shape(request):
    labels = request.labels or ('',) * len(request.arguments)
    if (len(request.arguments) > 128 or len(labels) != len(request.arguments)
            or any(type(label) is not str or label in ('*', '**') for label in labels)):
        return False
    names = [label for label in labels if label]
    return len(names) == len(set(names))


def _slot(request, position, keywords):
    return primary_argument(request, {'argument': position, 'keywords': keywords})


def _fields(value, names, state, bounds):
    """只读有界plain对象的具名字段；未知属性/别名单列，不能污染指定槽位。"""
    gaps, found = set(value.unknowns), []
    points = value.points
    if len(points) != 1:
        gaps.add('usage_object_receiver_not_unique')
    if len(points) > bounds.points_to:
        return None, tuple(sorted(gaps | {'usage_object_alias_budget'}))
    heap = dict(state.heap)
    for address in sorted(points):
        obj = heap.get(address)
        if obj is None or not obj.plain:
            gaps.add('usage_object_not_plain_or_missing')
            continue
        if obj.escaped:
            gaps.add('usage_object_escaped')
        if obj.unknown_field is not None:
            gaps.add('usage_object_unknown_field')
        if len(obj.fields) > bounds.fields:
            gaps.add('usage_object_field_budget')
            continue
        # 未知字段不能被当作已知host/text：它也可能是headers或绑定参数。
        found.extend(child for name, child in obj.fields if name in names)
    if not found:
        return None, tuple(sorted(gaps | {'usage_named_fields_unresolved'}))
    result = found[0]
    for child in found[1:]:
        result = result.join(child, bounds)
    return result, tuple(sorted(gaps | set(result.unknowns)))


def _absolute_literal_root(value):
    if value.sources or value.unknowns or value.points or not value.constants or len(value.constants) != 1:
        return False
    atom = next(iter(value.constants))
    if atom.kind != 'str' or type(atom.value) is not str or not atom.value or '\x00' in atom.value:
        return False
    # 只做词法绝对根判断，既不访问宿主路径，也不假定文件/符号链接存在。
    drive, _tail = ntpath.splitdrive(atom.value)
    return posixpath.isabs(atom.value) or bool(drive and ntpath.isabs(atom.value))


def _flask_directory(request):
    directory_at = _slot(request, 0, ('directory',))
    path_at = _slot(request, 1, ('path',))
    if directory_at is None or path_at is None:
        return Selection(directory_at, None, gaps=('file_response_directory_or_path_argument_unresolved',))
    directory, path = request.arguments[directory_at], request.arguments[path_at]
    condition = ('仅按已绑定Flask send_from_directory的目录包含语义；实际框架版本、目录授权与文件系统边界须复核。',)
    if directory.sources:
        # 允许的子文件名不等于允许攻击者决定根目录；证据应指向实际directory槽。
        return Selection(directory_at, directory, condition,
                         tuple(sorted(set(directory.unknowns) | {'file_response_directory_source_controlled'})))
    if not _absolute_literal_root(directory):
        return Selection(directory_at, directory, condition,
                         tuple(sorted(set(directory.unknowns) | {'file_response_root_not_explicit_literal_absolute'})))
    if path.points or path.unknowns:
        return Selection(path_at, path, condition,
                         tuple(sorted(set(path.unknowns) | {'file_response_child_path_shape_unknown'})))
    return Selection(path_at, path, condition,
                     ('file_response_filesystem_policy_not_verified',), suppressed=True)


def select_usage(request, model, target, bounds):
    """返回原实参索引及受限值；证明仍由实际argument_steps回溯，不合成证据。"""
    if not _shape(request):
        return Selection(None, None, gaps=('usage_argument_shape_unknown',))
    if target == 'flask.send_from_directory':
        return _flask_directory(request)
    index = primary_argument(request, model)
    if index is None:
        return Selection(None, None, gaps=('usage_primary_argument_unresolved',))
    value = request.arguments[index]
    if model.get('rule') == 'native.path' and value.types and value.types <= {'int', 'number', 'bool'}:
        return Selection(index, None, gaps=('file_descriptor_or_nonpath_scalar_not_path',))
    if target == 'flask.send_file' and value.points:
        # 流/文件对象不能靠任意filename字段伪装成已证明的路径。
        return Selection(index, None, gaps=('file_response_object_not_path',))
    if model.get('condition') == 'query_text' and value.points:
        if target not in ('pg.Pool.query', 'pg.Client.query'):
            # text/values配置是node-postgres的具名接口，不套给DB-API或Sequelize ORM对象。
            return Selection(index, None, gaps=('query_object_not_supported_sql_text',))
        selected, gaps = _fields(value, frozenset(('text',)), request.state, bounds)
        return Selection(index, selected, ('查询配置仅投影text字段；values等参数载荷不当成查询结构。',), gaps)
    if target in _HTTP_OPTIONS and value.points:
        selected, gaps = _fields(value, _DESTINATION_FIELDS, request.state, bounds)
        return Selection(index, selected,
                         ('请求选项仅投影hostname/host/protocol/port；headers、auth、body及path不作目的主机来源。',), gaps)
    if target in _HTTP_OPTIONS and len(request.arguments) > 1 and request.arguments[1].points:
        return Selection(index, value, gaps=('request_url_options_override_not_projected',))
    if model.get('rule') in ('native.path','native.ssrf') and value.points:
        # 未声明的PathLike/Buffer/URL/Request对象不按任意同名字段强行投影。
        return Selection(index, None, gaps=tuple(sorted(set(value.unknowns) | {'usage_path_or_url_object_not_supported'})))
    gaps = set(value.unknowns)
    if model.get('rule') == 'native.path' and value.sources:
        # 仅有路径使用关系不是目录包含证明；动态/缺失root必须进入结构化缺口。
        gaps.add('file_path_containment_not_proven')
    return Selection(index, value, gaps=tuple(sorted(gaps)))
