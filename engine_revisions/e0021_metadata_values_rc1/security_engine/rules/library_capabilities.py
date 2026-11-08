"""stdlib能力与普通值的私有分类；不因包名前缀把常量消费当作模块逃逸。"""
from dataclasses import dataclass


# 固定源码依据：已安装CPython 3.12.3 Lib/http/__init__.py，SHA256
# 420e7f74a3b5062b7cd1eb820962980fcca3cdea512c1fd6b641326f70a54f4e。
# 这里只保留标准枚举成员名称事实，不import/枚举宿主HTTPStatus，也不信任项目同名类。
HTTP_STATUS_MEMBERS = frozenset('''
CONTINUE SWITCHING_PROTOCOLS PROCESSING EARLY_HINTS
OK CREATED ACCEPTED NON_AUTHORITATIVE_INFORMATION NO_CONTENT RESET_CONTENT PARTIAL_CONTENT
MULTI_STATUS ALREADY_REPORTED IM_USED
MULTIPLE_CHOICES MOVED_PERMANENTLY FOUND SEE_OTHER NOT_MODIFIED USE_PROXY TEMPORARY_REDIRECT PERMANENT_REDIRECT
BAD_REQUEST UNAUTHORIZED PAYMENT_REQUIRED FORBIDDEN NOT_FOUND METHOD_NOT_ALLOWED NOT_ACCEPTABLE
PROXY_AUTHENTICATION_REQUIRED REQUEST_TIMEOUT CONFLICT GONE LENGTH_REQUIRED PRECONDITION_FAILED
REQUEST_ENTITY_TOO_LARGE REQUEST_URI_TOO_LONG UNSUPPORTED_MEDIA_TYPE REQUESTED_RANGE_NOT_SATISFIABLE
EXPECTATION_FAILED IM_A_TEAPOT MISDIRECTED_REQUEST UNPROCESSABLE_ENTITY LOCKED FAILED_DEPENDENCY TOO_EARLY
UPGRADE_REQUIRED PRECONDITION_REQUIRED TOO_MANY_REQUESTS REQUEST_HEADER_FIELDS_TOO_LARGE UNAVAILABLE_FOR_LEGAL_REASONS
INTERNAL_SERVER_ERROR NOT_IMPLEMENTED BAD_GATEWAY SERVICE_UNAVAILABLE GATEWAY_TIMEOUT HTTP_VERSION_NOT_SUPPORTED
VARIANT_ALSO_NEGOTIATES INSUFFICIENT_STORAGE LOOP_DETECTED NOT_EXTENDED NETWORK_AUTHENTICATION_REQUIRED
'''.split())

MODULES = frozenset(('os', 'os.path', 're', 'http', 'http.cookies', 'http.server',
                     'urllib', 'urllib.parse', 'argparse', 'codecs'))
FUNCTIONS = frozenset(('os.getenv', 're.sub', 'urllib.parse.quote_plus',
                       'codecs.register', 'codecs.unregister', 'codecs.register_error'))
CLASSES = frozenset(('http.HTTPStatus', 'http.cookies.BaseCookie', 'http.cookies.Morsel',
                     'http.cookies.SimpleCookie', 'http.server.BaseHTTPRequestHandler',
                     'http.server.SimpleHTTPRequestHandler', 'http.server.HTTPServer',
                     'http.server.ThreadingHTTPServer', 'argparse.ArgumentParser'))
QUOTE_OPTIONS = ('string', 'safe', 'encoding', 'errors')
ENCODINGS = frozenset(('utf-8', 'utf8', 'ascii', 'us-ascii', 'latin-1', 'latin1', 'iso-8859-1'))
ERROR_HANDLERS = frozenset(('strict', 'ignore', 'replace', 'backslashreplace', 'xmlcharrefreplace',
                            'namereplace', 'surrogatepass', 'surrogateescape'))


def literal_string(expression):
    return (expression is not None and expression.kind == 'literal' and expression.atom is not None
            and expression.atom[0] == 'str' and type(expression.atom[1]) is str
            and len(expression.atom[1]) <= 4096)


def quote_option(name, expression):
    """可选参数仅字面内建str；未知codec/error handler不能借字面量包装任意回调。"""
    if not literal_string(expression):
        return False
    text = expression.atom[1]
    return (name == 'safe' or name == 'encoding' and text.lower().replace('_', '-') in ENCODINGS
            or name == 'errors' and text in ERROR_HANDLERS)


def library_root(expression):
    while expression.kind == 'field' and expression.args:
        expression = expression.args[0]
    return expression


class LibraryCapabilities:
    """源码导入身份、成员写与实际capability传出分别证明，不创建运行时库对象。"""
    def __init__(self, bindings):
        self.b, self.h = bindings, bindings.python_http
        self.integrity = {}
        self._codec_hooks = None

    def _alias(self, expression, fn, seen=frozenset()):
        if expression is None or expression.kind != 'name' or len(seen) >= 16:
            return expression, fn
        cell = self.b.resolver.cell(fn.id, expression.name, self.b.scopes.get(expression.id, fn.id))
        rows = self.b.definitions.get(cell, ())
        if (cell in seen or len(rows) != 1 or rows[0][0] not in ('assign', 'declare')
                or rows[0][1] is None):
            return expression, fn
        return self._alias(rows[0][1], self.b.functions[rows[0][2]], seen | {cell})

    def imported_package(self, expression, fn):
        root, owner, seen = expression, fn, set()
        for _ in range(16):
            if root is None:
                return None
            key = (owner.id, root.id)
            if key in seen:
                return None
            seen.add(key)
            plain = library_root(root)
            resolved, next_owner = self._alias(plain, owner)
            if resolved is plain:
                root, owner = plain, next_owner
                break
            root, owner = resolved, next_owner
        else:
            return None
        if root.kind != 'name':
            return None
        cell = self.b.resolver.cell(owner.id, root.name, self.b.scopes.get(root.id, owner.id))
        spec = self.b.imports.get(cell)
        return (spec.module or '').split('.')[0] if spec is not None else None

    def category(self, expression, fn):
        """分类是静态身份而非纯度证明；unknown库成员仍按可能capability保守处理。"""
        package = self.imported_package(expression, fn)
        if package is None:
            return 'nonlibrary'
        target = self.b.qualify(expression, fn) or ''
        if target == 'os.name':
            return 'value'
        prefix = 'http.HTTPStatus.'
        if target.startswith(prefix) and target[len(prefix):] in HTTP_STATUS_MEMBERS:
            return 'value'
        if target in MODULES:
            return 'module'
        if target in FUNCTIONS:
            return 'function'
        if target in CLASSES:
            return 'class'
        # 包名和成员拼写不足以证明是普通值；尤其未知HTTPStatus成员不能享常量豁免。
        return 'unknown'

    def _name_values(self, expression, fn, seen):
        """may定义只用于追cap来源；多写不挑第一个，循环边不抹掉其它定义分支。"""
        cell = self.b.resolver.cell(fn.id, expression.name, self.b.scopes.get(expression.id, fn.id))
        if cell in seen:
            return (), seen
        rows = self.b.definitions.get(cell, ())
        values = tuple((value, self.b.functions[owner]) for kind, value, owner, _scope in rows
                       if kind in ('assign', 'declare') and value is not None)
        return values, seen | {cell}

    def _escaping(self, expression, fn, package, depth=0, seen=frozenset()):
        self.b.budget.poll(depth=depth)
        if depth >= 24:
            return True  # 身份追踪超界不反向证明“没有cap”。
        own = self.imported_package(expression, fn)
        if own == package:
            return self.category(expression, fn) != 'value'
        if expression.kind == 'name':
            values, nested = self._name_values(expression, fn, seen)
            return any(self._escaping(value, owner, package, depth + 1, nested) for value, owner in values)
        # 显式普通容器/结果分支也可能把模块包进去传出；不只认裸Name。
        if expression.kind in ('array', 'object', 'set', 'logical', 'conditional', 'spread', 'assign_expr'):
            return any(self._escaping(child, fn, package, depth + 1, seen) for child in expression.args)
        if expression.kind == 'field' and expression.args:
            if expression.name:
                # container[0].member没有已证普通值分类时，不能凭丢掉container关系授豁免。
                return self._library_reference(expression.args[0], fn, package, depth + 1, seen)
            return any(self._escaping(child, fn, package, depth + 1, seen) for child in expression.args)
        return False

    def _library_reference(self, expression, fn, package, depth=0, seen=frozenset()):
        """写入接收者用的来源追踪：普通枚举也是库对象，成员写不享只读消费豁免。"""
        self.b.budget.poll(depth=depth)
        if depth >= 24:
            return True
        if self.imported_package(expression, fn) == package:
            return True
        if expression.kind == 'name':
            values, nested = self._name_values(expression, fn, seen)
            return any(self._library_reference(value, owner, package, depth + 1, nested)
                       for value, owner in values)
        if expression.kind in ('array', 'object', 'set', 'logical', 'conditional', 'spread', 'field', 'assign_expr'):
            return any(self._library_reference(child, fn, package, depth + 1, seen) for child in expression.args)
        return False

    def _may_codec_mutator(self, expression, fn, depth=0, seen=frozenset()):
        """callee按有限may别名追踪；conditional或多写不能隐去可能注册回调的分支。"""
        self.b.budget.poll(depth=depth)
        if depth >= 24:
            return True
        mutators = frozenset(('register', 'unregister', 'register_error'))
        target = self.b.qualify(expression, fn)
        if target in ('codecs.register', 'codecs.unregister', 'codecs.register_error'):
            return True
        if expression.kind == 'name':
            cell = self.b.resolver.cell(fn.id, expression.name, self.b.scopes.get(expression.id, fn.id))
            spec = self.b.imports.get(cell)
            if spec is not None and spec.module == 'codecs' and spec.imported in mutators:
                return True
            values, nested = self._name_values(expression, fn, seen)
            return any(self._may_codec_mutator(value, owner, depth + 1, nested) for value, owner in values)
        if expression.kind == 'field' and expression.args:
            if expression.name in mutators and self._library_reference(expression.args[0], fn, 'codecs', depth + 1, seen):
                return True
            if not expression.name:
                return any(self._may_codec_mutator(child, fn, depth + 1, seen) for child in expression.args)
        if expression.kind in ('array', 'object', 'set', 'logical', 'conditional', 'spread', 'assign_expr'):
            children = expression.args[1:] if expression.kind == 'conditional' else expression.args
            return any(self._may_codec_mutator(child, fn, depth + 1, seen) for child in children)
        return False

    def intact(self, target):
        if target in self.integrity:
            return self.integrity[target]
        first = target.split('.')[0]
        if any(path == first + '.py' or path.startswith(first + '/') for path in self.b.units):
            self.integrity[target] = False
            return False
        good = True
        for fn in self.b.program.functions:
            if fn.language != 'python':
                continue
            for statement in self.b.statements(fn.body):
                self.b.budget.poll()
                for assigned in statement.targets:
                    if assigned.kind == 'field':
                        if (self.imported_package(assigned, fn) == first
                                or assigned.name and assigned.args
                                and self._library_reference(assigned.args[0], fn, first)):
                            good = False
                # 单Name局部/模块别名可继续追踪；字段、解构或类体存储不能假定未传出。
                simple = (statement.kind in ('assign', 'declare') and len(statement.targets) == 1
                          and statement.targets[0].kind == 'name' and fn.kind != 'class_body')
                if ((statement.kind in ('assign', 'declare', 'augment') and not simple
                     or statement.kind == 'return') and any(self._escaping(value, fn, first)
                                                             for value in statement.expressions)):
                    good = False
                for call in self.h._expressions(statement):
                    if call.kind != 'call' or not call.args:
                        continue
                    # setter即便操作已知枚举实例也是真写，不能借普通值豁免掩盖成员修改。
                    callee = call.args[0]
                    if (callee.kind == 'name' and callee.name in ('setattr', 'delattr') and len(call.args) >= 2
                            and self._library_reference(call.args[1], fn, first)):
                        good = False
                    if any(self._escaping(arg, fn, first) for arg in call.args[1:]):
                        good = False
        self.integrity[target] = good
        return good

    def quote_codecs_intact(self):
        """只读看注册/改写/传出，不调用codecs.lookup或任何编码器。"""
        if self._codec_hooks is not None:
            return self._codec_hooks
        good = self.intact('codecs.register')
        for fn in self.b.program.functions:
            if fn.language != 'python':
                continue
            for statement in self.b.statements(fn.body):
                for call in self.h._expressions(statement):
                    self.b.budget.poll()
                    if call.kind == 'call' and call.args:
                        if self._may_codec_mutator(call.args[0], fn):
                            good = False
        self._codec_hooks = good
        return good


@dataclass(frozen=True)
class QuotePlusShape:
    guard: object
    arguments: tuple
    argument_names: tuple
    text: object
    safe: object = None
    encoding: object = None
    errors: object = None


def quote_plus_shape(bindings, expression, function, *, capabilities=None):
    """只证明精确库及实参形状；调用者另证text为plain str，不重放initializer。"""
    if function.language != 'python' or expression.kind != 'call' or not 2 <= len(expression.args) <= 5:
        return None
    if bindings.qualify(expression.args[0], function) != 'urllib.parse.quote_plus':
        return None
    capabilities = capabilities if capabilities is not None else LibraryCapabilities(bindings)
    if not capabilities.intact('urllib.parse.quote_plus') or not capabilities.quote_codecs_intact():
        return None
    labels = expression.labels or ('',) * (len(expression.args) - 1)
    if len(labels) != len(expression.args) - 1:
        return None
    names, mapped, positional, keywords = [], {}, 0, False
    for argument, label in zip(expression.args[1:], labels):
        bindings.budget.poll()
        if label in ('*', '**') or label and label not in QUOTE_OPTIONS:
            return None
        if label:
            name, keywords = label, True
        else:
            if keywords or positional >= len(QUOTE_OPTIONS):
                return None
            name = QUOTE_OPTIONS[positional]
            positional += 1
        if name in mapped or name != 'string' and not quote_option(name, argument):
            return None
        mapped[name] = argument
        names.append(name)
    if 'string' not in mapped:
        return None
    return QuotePlusShape(library_root(expression.args[0]), tuple(expression.args[1:]), tuple(names),
                          mapped['string'], mapped.get('safe'), mapped.get('encoding'), mapped.get('errors'))
