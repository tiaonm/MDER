"""精确注册路径API的私有调用语义；规范化、绝对化或join从不等同安全净化。"""
from .arguments import flow_arguments
from security_engine.semantics.transfer import combine
from security_engine.semantics.domain import Value
from dataclasses import replace


PATH_CLASSES = frozenset(('pathlib.Path',))
PATH_METHODS = frozenset(('open', 'read_text', 'read_bytes', 'write_text', 'write_bytes',
                         'joinpath', 'resolve', 'absolute', 'expanduser'))
VARIADIC = frozenset(('os.path.join', 'posixpath.join', 'ntpath.join', 'path.join', 'path.resolve',
                     'path.posix.join', 'path.posix.resolve', 'path.win32.join', 'path.win32.resolve',
                     'pathlib.Path.joinpath'))


def receiver_argument(target, model):
    owner, _, name = (target or '').rpartition('.')
    return owner in PATH_CLASSES and name in PATH_METHODS and model['role'] in ('sink', 'flow')


def effect_indices(request, model, target):
    # 变参只向精确注册的路径组合函数开放；不将任意空returns_from当成全参数传播。
    if target not in VARIADIC and target not in PATH_CLASSES:
        return flow_arguments(request, model)
    labels = request.labels or ('',) * len(request.arguments)
    if len(labels) != len(request.arguments) or not request.arguments or len(labels) > 128 or any(labels):
        return None
    return tuple(range(len(request.arguments)))


def carried_value(request, model, target, bounds):
    """保留路径载体及真实参数证明；构造不创建宿主文件对象，也不是清洗。"""
    if target in PATH_CLASSES and not request.arguments and not request.labels:
        return Value(types=frozenset(('object', model['returns_class'])),
                     unknowns=frozenset(('path_current_directory_unresolved',))), ()
    indices = effect_indices(request, model, target)
    if indices is None:
        return combine(request.arguments, bounds).lose('model_argument_shape_unknown'), tuple(request.argument_steps)
    value = combine([request.arguments[i] for i in indices], bounds)
    types = frozenset(('object', model['returns_class'])) if model['returns_class'] else frozenset((model['returns_type'],))
    value = replace(value, constants=value.constants if len(indices) == 1 else None,
                    points=frozenset(), functions=frozenset(), types=types, guarantees=frozenset())
    return value, tuple(request.argument_steps[i] for i in indices if i < len(request.argument_steps))


def divided_path(left, right, bounds):
    """只有实际已建模Path载体才有路径/语义；不是任意对象的运算符推测。"""
    if 'pathlib.Path' not in left.types:
        return None
    value = left.join(right, bounds)
    return replace(value, constants=None, points=frozenset(), functions=frozenset(),
                   types=frozenset(('object','pathlib.Path')), guarantees=frozenset())
