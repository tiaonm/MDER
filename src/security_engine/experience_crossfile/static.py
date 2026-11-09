"""在调用方已交付的内存字节上定位模块；不查磁盘/sys.path、不导入项目。"""
import ast
from hashlib import sha256
import json
from pathlib import PurePosixPath

import engine_protocol as ep
from security_engine.source import prepare_owned
from security_engine.semantics.ir import Origin, SourcePermit


class SourceScope:
    """将同次获准原字节组合成一个私有snapshot；所有跨源原位都重新校验。"""
    def __init__(self, files):
        rows = [(p, sha256(raw).hexdigest(), len(raw)) for p, raw in sorted(files.items())]
        identity = sha256(json.dumps(rows, separators=(',', ':')).encode()).hexdigest()
        self.binding = {'workspace_id': 'w.d154.owned-memory', 'project_id': 'p.' + identity,
            'snapshot_id': 's.' + identity}
        manifest = {**self.binding, 'files': [{'path': p, 'language_hint': 'python', 'content_ref': {
            'schema': 'se.content_ref/1', 'protocol_version': ep.PROTOCOL_VERSION, **self.binding,
            'content_id': 'c.' + digest, 'bytes': size, 'sha256': digest}} for p, digest, size in rows]}
        self.sources = {p: prepare_owned(manifest, p, files[p]) for p, _, _ in rows}
        self.permit = SourcePermit(tuple(sorted(self.binding.items())),
            frozenset((p, digest, 'python') for p, digest, _ in rows), 'private-static-crossfile/0.1.0-rc1')

    def origin(self, point):
        """只消费许可map，不因外部point.path任意读取文件；拒绝错SHA、越界和错行。"""
        source = self.sources.get(point.get('path')) if type(point) is dict else None
        if source is None or point.get('source_sha256') != source.sha256:
            raise ValueError('cross_file_point_identity')
        lo, hi = point.get('start_byte'), point.get('end_byte')
        if type(lo) is not int or type(hi) is not int or not 0 <= lo < hi <= len(source.raw):
            raise ValueError('cross_file_point_range')
        a, b = source.prepared.point(lo), source.prepared.point(hi)
        if point.get('start_line') != a[0] or point.get('end_line') != b[0]:
            raise ValueError('cross_file_point_line')
        span = {'schema': 'se.source_span/1', 'protocol_version': ep.PROTOCOL_VERSION, **self.binding,
            'path': source.path, 'file_sha256': source.sha256, 'start_byte': lo, 'end_byte': hi,
            'start_line': a[0], 'end_line': b[0], 'start_column_byte': a[1], 'end_column_byte': b[1]}
        ep.validate_prepared_span(span, source.prepared)
        return Origin('span', source.path, source.sha256, tuple(sorted(span.items())))


class StaticModules:
    """仅标准显式包布局；命名空间包、模块/包二义性及循环不猜运行时结果。"""
    def __init__(self, files, trees):
        self.files, self.trees = files, trees
        self.edges = {path: set() for path in trees}
        # 星号导入污染的是当时的符号表，并不等同于模块永远不可分析。
        # 两类事实分开保存；unsafe 仍保留旧的完整缺口清单供 inventory 展示。
        self.hard_unsafe = set()
        self.star_paths = set()
        self.unsafe = set()
        self._ordered_exports = {}
        for path, tree in trees.items():
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = [(alias.name, 0) for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    names = [(node.module or '', node.level)]
                else:
                    continue
                for name, level in names:
                    result = self.resolve(path, name, level)
                    if result['status'] == 'local_static' and not (isinstance(node, ast.ImportFrom) and
                            not node.module and node.level and result['path'] == path):
                        self.edges[path].add(result['path'])
                if isinstance(node, ast.ImportFrom):
                    for alias in node.names:
                        if alias.name == '*':
                            continue
                        child = self.resolve(path, ((node.module + '.') if node.module else '') + alias.name, node.level)
                        if child['status'] == 'local_static':
                            self.edges[path].add(child['path'])
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == '__getattr__':
                    self.hard_unsafe.add(path)
                if isinstance(node, ast.ImportFrom) and any(a.name == '*' for a in node.names):
                    self.star_paths.add(path)
                if any(isinstance(part, ast.Name) and isinstance(part.ctx, (ast.Store, ast.Del)) and
                       part.id in {'__path__', '__getattr__', '__all__'} for part in ast.walk(node)
                       if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))):
                    self.hard_unsafe.add(path)
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and any(
                    isinstance(part, ast.Call) and (isinstance(part.func, ast.Name) and part.func.id in
                    {'exec', 'eval', '__import__', 'globals', 'locals', 'setattr', 'delattr'} or
                    isinstance(part.func, ast.Attribute) and part.func.attr == 'import_module') for part in ast.walk(node)):
                    self.hard_unsafe.add(path)
            star, bindings, opaque_header = self._export_order(tree)
            self._ordered_exports[path] = (star, bindings)
            if star:
                self.star_paths.add(path)
            if opaque_header:
                # 未执行的未知定义头能改模块对象本身，不能靠后续 def 恢复可信。
                self.hard_unsafe.add(path)
            # 分支中的特殊导出写入同样不能靠后续普通 def 洗成安全模块。
            if any(name in {'__path__', '__getattr__', '__all__'}
                   for node in tree.body for name in self._written_names(node)[0]):
                self.hard_unsafe.add(path)
        self.unsafe.update(self.hard_unsafe | self.star_paths)
        self.cycles = set()
        def visit(path, trail):
            if path in trail:
                self.cycles.update(trail[trail.index(path):])
                return
            if len(trail) >= 128:
                self.cycles.update(trail)
                return
            if path in done:
                return
            for target in sorted(self.edges.get(path, ())):
                visit(target, trail + [path])
            done.add(path)
        done = set()
        for path in sorted(trees):
            visit(path, [])

    def module_safe(self, path):
        """只判模块级硬阻断；star 的逐符号不确定性由 export_safe 保留。"""
        return path in self.trees and path not in self.hard_unsafe and path not in self.cycles

    def export_safe(self, path, name):
        """判查找是否受污染，不凭此创建值，也不保证该符号确实存在。

        无 star 的安全缺席返回 True，保留显式包的 child 模块查找；star 后
        未见确定绑定则必须返回 False，不能借旧 module_env 或子模块回退猜值。
        """
        if not self.module_safe(path) or type(name) is not str or not name.isidentifier():
            return False
        star, bindings = self._ordered_exports[path]
        return bindings.get(name, not star)

    def declaration_evidence(self, path, name):
        """只返回唯一顶层语法声明；不是 import 最终对象或可执行绑定的证明。

        调用方须先用 resolve 定位唯一获准模块，再以原 node 生成原文 point/SHA。
        未知定义头不抹去已经存在的声明位置，但 module_safe/export_safe 的硬门
        完全不变。重复声明、重绑、条件写入和星导入都不选择一个“看起来最后”的值。
        """
        if (type(path) is not str or path not in self.files or path not in self.trees or
                type(name) is not str or not name.isidentifier()):
            return None
        found = None
        for node in self.trees[path].body:
            written, has_star = self._written_names(node)
            if has_star:
                return None
            if name not in written:
                continue
            kind = None
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
                kind = 'async_function' if isinstance(node, ast.AsyncFunctionDef) else 'function'
                # 头部海象可再次写同名；不把集合去重后的“一个名字”误称一次声明。
                headers = [*node.decorator_list, *node.args.defaults,
                           *(v for v in node.args.kw_defaults if v is not None), node.returns]
                args = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
                args += [arg for arg in (node.args.vararg, node.args.kwarg) if arg is not None]
                headers.extend(arg.annotation for arg in args if arg.annotation is not None)
                if any(isinstance(part, ast.Name) and part.id == name and
                       isinstance(part.ctx, (ast.Store, ast.Del))
                       for header in headers if header is not None for part in ast.walk(header)):
                    return None
            elif isinstance(node, ast.ClassDef) and node.name == name:
                kind = 'class'
                headers = [*node.decorator_list, *node.bases,
                           *(keyword.value for keyword in node.keywords)]
                if any(isinstance(part, ast.Name) and part.id == name and
                       isinstance(part.ctx, (ast.Store, ast.Del))
                       for header in headers for part in ast.walk(header)):
                    return None
                if any(isinstance(part, ast.Global) and name in part.names
                       for statement in node.body for part in ast.walk(statement)):
                    return None
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                aliases = [alias for alias in node.names if (alias.asname or
                           (alias.name.split('.')[0] if isinstance(node, ast.Import) else alias.name)) == name]
                if len(aliases) == 1:
                    kind = 'import'
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                # 只给简单具名目标定位；解构、重复 target 和 RHS 海象写入保持未知。
                if (sum(isinstance(target, ast.Name) and target.id == name for target in targets) == 1 and
                    sum(isinstance(part, ast.Name) and part.id == name and
                        isinstance(part.ctx, (ast.Store, ast.Del)) for part in ast.walk(node)) == 1):
                    kind = 'assignment'
            if kind is None or found is not None:
                return None
            found = {'path': path, 'name': name, 'kind': kind, 'node': node}
        return found

    @staticmethod
    def _written_names(node):
        """收集模块语句可能写入的名字；不把函数/类的局部变量误当模块重绑。"""
        names, stars = set(), []

        class Writes(ast.NodeVisitor):
            def visit_Name(self, part):
                if isinstance(part.ctx, (ast.Store, ast.Del)):
                    names.add(part.id)

            def visit_Import(self, part):
                names.update(alias.asname or alias.name.split('.')[0] for alias in part.names)

            def visit_ImportFrom(self, part):
                for alias in part.names:
                    if alias.name == '*':
                        stars.append(part)
                    else:
                        names.add(alias.asname or alias.name)

            def visit_FunctionDef(self, part):
                names.add(part.name)
                # 默认值、注解、装饰器在定义时求值；仅跳过尚未调用的函数体。
                for value in [*part.decorator_list, *part.args.defaults,
                              *(v for v in part.args.kw_defaults if v is not None),
                              *(arg.annotation for arg in [*part.args.posonlyargs,
                                *part.args.args, *part.args.kwonlyargs] if arg.annotation is not None),
                              part.returns]:
                    if value is not None:
                        self.visit(value)
                for arg in (part.args.vararg, part.args.kwarg):
                    if arg is not None and arg.annotation is not None:
                        self.visit(arg.annotation)

            visit_AsyncFunctionDef = visit_FunctionDef

            def visit_ClassDef(self, part):
                names.add(part.name)
                for value in [*part.decorator_list, *part.bases,
                              *(keyword.value for keyword in part.keywords)]:
                    self.visit(value)
                # 类体普通赋值属于类命名空间；显式 global 则仍是模块写入。
                globals_ = {name for statement in part.body if isinstance(statement, ast.Global)
                            for name in statement.names}
                if globals_:
                    for statement in part.body:
                        names.update(StaticModules._written_names(statement)[0] & globals_)

            def visit_Lambda(self, part):
                for value in [*part.args.defaults, *(v for v in part.args.kw_defaults if v is not None)]:
                    self.visit(value)

            def visit_ExceptHandler(self, part):
                if part.name:
                    names.add(part.name)
                self.generic_visit(part)

            def visit_MatchAs(self, part):
                if part.name:
                    names.add(part.name)
                self.generic_visit(part)

            def visit_MatchStar(self, part):
                if part.name:
                    names.add(part.name)

            def visit_MatchMapping(self, part):
                if part.rest:
                    names.add(part.rest)
                self.generic_visit(part)

            def visit_comprehension(self, part):
                # 推导式迭代变量不泄漏到模块；内部海象表达式仍保守计入。
                self.visit(part.iter)
                for condition in part.ifs:
                    self.visit(condition)

        Writes().visit(node)
        return names, bool(stars)

    @classmethod
    def _export_order(cls, tree):
        """按源码执行顺序保守证明最后绑定，不解释或执行导入、调用与分支。"""
        star, bindings = False, {}

        def header_literal(value):
            # 定义头和赋值注解会立即求值；只接受无需用户运算/查找的字面树。
            # 特别不能用“没有海象写入”替代无未知调用，也不执行 literal_eval。
            if isinstance(value, ast.Constant):
                return type(value.value) in {str, bytes, int, float, complex, bool, type(None), type(Ellipsis)}
            if isinstance(value, ast.UnaryOp) and isinstance(value.operand, ast.Constant):
                value_type = type(value.operand.value)
                return (isinstance(value.op, (ast.UAdd, ast.USub)) and
                        value_type in {int, float, complex, bool} or
                        isinstance(value.op, ast.Invert) and value_type in {int, bool})
            if isinstance(value, (ast.Tuple, ast.List)):
                return all(header_literal(item) for item in value.elts)
            if isinstance(value, ast.Set):
                return all(header_hashable(item) for item in value.elts)
            if isinstance(value, ast.Dict):
                return all(key is not None and header_hashable(key) and header_literal(item)
                           for key, item in zip(value.keys, value.values))
            return False

        def header_hashable(value):
            # 不把 {[...]: ...} 这类必然异常的“纯字面”当成已完成函数定义。
            if isinstance(value, (ast.Constant, ast.UnaryOp)):
                return header_literal(value)
            return isinstance(value, ast.Tuple) and all(header_hashable(item) for item in value.elts)

        def function_header_safe(node):
            if node.decorator_list or getattr(node, 'type_params', ()):
                return False
            args = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
            args += [arg for arg in (node.args.vararg, node.args.kwarg) if arg is not None]
            values = [*node.args.defaults, *(v for v in node.args.kw_defaults if v is not None),
                      *(arg.annotation for arg in args if arg.annotation is not None)]
            if node.returns is not None:
                values.append(node.returns)
            return all(header_literal(value) for value in values)

        def declaration_headers_safe(node):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                # 函数体还未调用；内部声明头不能污染当前模块初始化。
                return function_header_safe(node)
            if isinstance(node, ast.AnnAssign) and not header_literal(node.annotation):
                return False
            # 分支和类体中的声明可能在初始化时求值，也必须保留 unknown。
            return all(declaration_headers_safe(child) for child in ast.iter_child_nodes(node))

        opaque_header = not all(declaration_headers_safe(node) for node in tree.body)

        def plain_value(value):
            if isinstance(value, ast.Constant):
                return type(value.value) in {str, bytes, int, float, complex, bool, type(None), type(Ellipsis)}
            if isinstance(value, ast.Name):
                # 安全缺席不是已绑定身份；star 以前的旧别名已在污染时清除。
                return bindings.get(value.id, False)
            if isinstance(value, (ast.Tuple, ast.List, ast.Set)):
                return all(plain_value(item) for item in value.elts)
            if isinstance(value, ast.Dict):
                return all(key is not None and plain_value(key) and plain_value(item)
                           for key, item in zip(value.keys, value.values))
            return False

        for node in tree.body:
            names, has_star = cls._written_names(node)
            safe_header = (not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or
                           function_header_safe(node))
            safe_annotation = not isinstance(node, ast.AnnAssign) or header_literal(node.annotation)
            # RHS 先于赋值目标求值；a = a 可保留已证明的旧值，动态 RHS 不行。
            literal = (isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None and
                       plain_value(node.value) and safe_annotation)
            if has_star:
                star = True
                bindings.clear()
            if isinstance(node, ast.AnnAssign) and node.value is None:
                # 无 RHS 的简单注解没有绑定目标；注解本身的海象写入仍未知。
                names.discard(node.target.id if isinstance(node.target, ast.Name) else None)
            for name in names:
                bindings[name] = False
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                bindings[node.name] = safe_header
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    bindings[alias.asname or alias.name.split('.')[0]] = True
            elif isinstance(node, ast.ImportFrom) and not has_star:
                for alias in node.names:
                    bindings[alias.asname or alias.name] = True
            elif literal:
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    if isinstance(target, ast.Name):
                        bindings[target.id] = True
        return star, bindings, opaque_header

    def resolve(self, current, module, level=0):
        """绝对导入只从获准根找；相对导入必须在显式__init__.py包链中。"""
        # 根__init__.py代表获准快照本身就是一个包；不知道外部包名也能核同包相对关系。
        # 旧协调器生成匿名根包子属性时使用'.child'私有标识；这里只在实际root包中规范它。
        root_package = '__init__.py' in self.files
        if not level and current == '__init__.py' and root_package and module.startswith('.') and not module.startswith('..'):
            module = module[1:]
        parts = module.split('.') if module else []
        if any(not part.isidentifier() for part in parts):
            return {'status': 'dynamic_or_invalid_module'}
        if level:
            package = list(PurePosixPath(current).parent.parts)
            if level > len(package) + int(root_package):
                return {'status': 'relative_package_unknown'}
            for n in range(1, len(package) + 1):
                if '/'.join(package[:n]) + '/__init__.py' not in self.files:
                    return {'status': 'relative_package_unknown'}
            parts = package[:max(0, len(package) - level + 1)] + parts
        if not parts:
            if level and root_package:
                return {'status': 'local_static', 'path': '__init__.py', 'module': '', 'package_initializers': []}
            return {'status': 'module_not_provided'}
        stem = '/'.join(parts)
        choices = [path for path in (stem + '.py', stem + '/__init__.py') if path in self.files]
        if len(choices) > 1:
            return {'status': 'ambiguous_module_package'}
        if not choices:
            return {'status': 'module_not_provided'}
        parents = ['/'.join(parts[:n]) + '/__init__.py' for n in range(1, len(parts))]
        if any(path not in self.files for path in parents):
            return {'status': 'namespace_package_unknown'}
        if level and root_package and choices[0] != '__init__.py':
            parents = ['__init__.py', *parents]
        return {'status': 'local_static', 'path': choices[0], 'module': '.'.join(parts), 'package_initializers': parents}

    def inventory(self):
        """用于覆盖与缺口展示的真实静态图，不声称运行时模块查找已验证。"""
        return {'module_count': len(self.trees), 'edges': [{'from': p, 'to': q}
            for p in sorted(self.edges) for q in sorted(self.edges[p])],
            'cyclic_paths': sorted(self.cycles), 'dynamic_export_paths': sorted(self.unsafe),
            'resolution_basis': 'provided_root_and_explicit_packages_not_runtime_sys_path'}
