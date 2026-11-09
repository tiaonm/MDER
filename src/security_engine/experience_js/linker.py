"""有限 CJS/ESM 原文链接；只按内存快照建立静态关系，不模拟 Node resolver/hooks。"""
from pathlib import PurePosixPath
import time


EXTERNAL_MODELS = frozenset({'express', 'mysql', 'mysql2', 'child_process', 'http', 'https'})
FUNCTIONS = frozenset({'FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression'})


def children(node):
    if type(node) is dict:
        for value in node.values():
            if type(value) is dict and type(value.get('type')) is str:
                yield value
            elif type(value) is list:
                yield from (part for part in value if type(part) is dict and type(part.get('type')) is str)


def name(node):
    return node.get('name') if type(node) is dict and node.get('type') == 'Identifier' else None


def member(node):
    """只还原静态 Identifier 成员链；computed/optional 不授予模块能力。"""
    if type(node) is not dict:
        return None
    if node.get('type') == 'Identifier':
        return (node.get('name'),)
    if node.get('type') == 'MemberExpression' and not node.get('computed') and not node.get('optional'):
        parent, field = member(node.get('object')), name(node.get('property'))
        if parent and field:
            return (*parent, field)
    return None


def pattern_names(node):
    if type(node) is not dict:
        return []
    kind = node.get('type')
    if kind == 'Identifier':
        return [node['name']]
    if kind in ('ArrayPattern', 'ObjectPattern'):
        values = node.get('elements', []) if kind == 'ArrayPattern' else node.get('properties', [])
        return [item for value in values for item in pattern_names(value)]
    if kind in ('Property', 'AssignmentPattern', 'RestElement'):
        return pattern_names(node.get('value') if kind == 'Property' else node.get('left', node.get('argument')))
    return []


def export_reference(node):
    """包含容器的导出对象引用也算逃逸；不只识别最外层 member 的简单形状。"""
    pending = [node]
    while pending:
        part = pending.pop()
        if type(part) is not dict:
            continue
        if name(part) in {'module', 'exports'}:
            return True
        if part.get('type') not in FUNCTIONS:
            pending.extend(children(part))
    return False


class Linker:
    """进口/出口 descriptor 只是静态 AST 关系；调用值及参数返回仍由 E flow 求证。"""
    def __init__(self, files, trees, *, deadline=None, external_models=None):
        self.files, self.trees = files, trees
        self.deadline = deadline if deadline is not None else time.monotonic() + 5.0
        self.external_models = frozenset(external_models) if external_models is not None else EXTERNAL_MODELS
        self.edges = {path: set() for path in trees}
        self.cycles, self.poison = set(), {}
        self.issues = {path: [] for path in trees}
        self._imports, self._exports, self._bindings, self._nodes = {}, {}, {}, {}
        population = 0
        for path, tree in trees.items():
            pending, nodes = [tree], []
            while pending:
                node = pending.pop()
                nodes.append(node)
                population += 1
                if population > 200000 or time.monotonic() >= self.deadline:
                    raise ValueError('js_linker_budget')
                pending.extend(children(node))
            self._nodes[path] = nodes
            self._imports[path], self._exports[path], self._bindings[path] = [], {}, {}
        for path, tree in trees.items():
            self._index(path, tree)
        done = set()

        def visit(path, trail):
            if path in trail:
                self.cycles.update(trail[trail.index(path):])
                return
            if len(trail) >= 128:
                self.cycles.update(trail)
                return
            if path in done:
                return
            if time.monotonic() >= self.deadline:
                raise ValueError('js_linker_budget')
            for target in sorted(self.edges[path]):
                visit(target, trail + [path])
            done.add(path)
        for path in sorted(trees):
            visit(path, [])

    def resolve(self, current, specifier):
        """只允许唯一快照相对路径；不执行 package.json、目录入口脚本或 node_modules。"""
        if type(specifier) is not str or not specifier or any(c in specifier for c in '\\?#%\x00'):
            return {'status': 'unknown', 'reason': 'dynamic_or_unsupported_module'}
        if not specifier.startswith(('./', '../')):
            canonical = specifier[5:] if specifier.startswith('node:') else specifier
            if canonical not in self.external_models or (specifier.startswith('node:') and canonical not in {'child_process', 'http', 'https'}):
                return {'status': 'unknown', 'reason': 'external_module_unmodeled'}
            shadows = [path for path in self.files if path in {
                canonical + suffix for suffix in ('.js', '.cjs', '.mjs', '/index.js', '/index.cjs', '/index.mjs')}
                or path.startswith('node_modules/' + canonical + '/')]
            if shadows:
                return {'status': 'unknown', 'reason': 'external_model_shadow', 'shadow_paths': sorted(shadows)}
            return {'status': 'external_model', 'path': None, 'module': canonical}
        parts = list(PurePosixPath(current).parent.parts)
        for part in specifier.split('/'):
            if part in ('', '.'):
                continue
            if part == '..':
                if not parts:
                    return {'status': 'unknown', 'reason': 'relative_root_escape'}
                parts.pop()
            else:
                if ':' in part:
                    return {'status': 'unknown', 'reason': 'dynamic_or_unsupported_module'}
                parts.append(part)
        stem = '/'.join(parts)
        if not stem:
            return {'status': 'unknown', 'reason': 'module_not_provided'}
        suffix = PurePosixPath(stem).suffix
        if suffix:
            choices = [stem] if suffix in {'.js', '.cjs', '.mjs'} and stem in self.files else []
        else:
            if stem + '/package.json' in self.files:
                return {'status': 'unknown', 'reason': 'package_resolution_unknown'}
            choices = [stem + end for end in ('.js', '.cjs', '.mjs', '/index.js', '/index.cjs', '/index.mjs')
                       if stem + end in self.files]
        if len(choices) != 1:
            return {'status': 'unknown', 'reason': 'ambiguous_module' if choices else 'module_not_provided'}
        path = choices[0]
        if path not in self.trees:
            return {'status': 'unknown', 'reason': 'target_parse_unknown', 'path': path}
        if current in self.cycles or path in self.cycles:
            return {'status': 'unknown', 'reason': 'module_cycle', 'path': path}
        return {'status': 'local_static', 'path': path}

    def _issue(self, path, reason, node):
        self.issues[path].append({'reason': reason, 'node': node})

    def _bad(self, path, reason, node):
        self.poison.setdefault(path, reason)
        self._issue(path, reason, node)

    def _require(self, path, node):
        if (type(node) is not dict or node.get('type') != 'CallExpression' or
            name(node.get('callee')) != 'require' or node.get('optional')):
            return None
        if 'require' in self._bindings[path]:
            return {'status': 'unknown', 'reason': 'require_shadowed', 'node': node}
        args = node.get('arguments', [])
        if (len(args) != 1 or args[0].get('type') != 'Literal' or type(args[0].get('value')) is not str):
            return {'status': 'unknown', 'reason': 'dynamic_require', 'node': node}
        specifier = args[0]['value']
        return {**self.resolve(path, specifier), 'specifier': specifier, 'node': node}

    def _import_row(self, path, local, imported, kind, reference, node):
        resolution = self.resolve(path, reference)
        row = {'local': local, 'imported': imported, 'kind': kind, 'specifier': reference,
               'target': resolution.get('path'), 'node': node, **resolution}
        self._imports[path].append(row)
        if resolution['status'] == 'local_static':
            self.edges[path].add(resolution['path'])
        else:
            if resolution['status'] != 'external_model':
                self._issue(path, resolution.get('reason', 'import_unknown'), node)

    def _put(self, path, exported, expression, node, *, local=None):
        if type(exported) is not str or not exported or exported in self._exports[path]:
            self._bad(path, 'ambiguous_export', node)
            return
        descriptor = {'status': 'static', 'kind': 'function' if expression.get('type') in FUNCTIONS else 'value',
                      'node': expression, 'declaration': node}
        if local:
            descriptor['local'] = local
        self._exports[path][exported] = descriptor

    def _index(self, path, tree):
        body = tree.get('body', [])
        # 先完整登记模块词法声明，避免先用 require、后声明 require 的遮蔽漏门。
        for statement in body:
            node = statement.get('declaration') if statement.get('type') in {'ExportNamedDeclaration', 'ExportDefaultDeclaration'} else statement
            if type(node) is not dict:
                continue
            if node.get('type') in {'FunctionDeclaration', 'ClassDeclaration'} and name(node.get('id')):
                self._bindings[path].setdefault(name(node['id']), []).append(node)
            elif node.get('type') == 'VariableDeclaration':
                for declaration in node.get('declarations', []):
                    for local in pattern_names(declaration.get('id')):
                        self._bindings[path].setdefault(local, []).append(declaration.get('init'))
            elif node.get('type') == 'ImportDeclaration':
                for specifier in node.get('specifiers', []):
                    self._bindings[path].setdefault(name(specifier.get('local')), []).append(specifier)
        # require 的后置重赋值/动态 eval 不能因调用位置在前就当作已证原生载入器。
        for node in self._nodes[path]:
            if node.get('type') == 'VariableDeclarator':
                for local in set(pattern_names(node.get('id'))) & {'require', 'module', 'exports'}:
                    if local not in self._bindings[path]:
                        self._bindings[path][local] = [node]
            if (node.get('type') in {'AssignmentExpression', 'UpdateExpression'} and
                'require' in pattern_names(node.get('left', node.get('argument')))):
                self._bindings[path].setdefault('require', []).append(node)
            if node.get('type') == 'CallExpression' and name(node.get('callee')) in {'eval', 'Function'}:
                self._bindings[path].setdefault('require', []).append(node)
                self._bad(path, 'dynamic_module_effect', node)
        cjs_exports, esm_exports = False, False
        direct = {id(node) for node in body}
        export_writes, cjs_assignment_nodes = [], set()
        for statement in body:
            kind = statement.get('type')
            if kind == 'ImportDeclaration':
                reference = statement.get('source', {}).get('value')
                if type(reference) is not str:
                    self._bad(path, 'dynamic_import', statement)
                    continue
                resolution = self.resolve(path, reference)
                if resolution['status'] == 'local_static':
                    self.edges[path].add(resolution['path'])
                if not statement.get('specifiers'):
                    self._issue(path, 'side_effect_import_unknown', statement)
                for specifier in statement.get('specifiers', []):
                    imported = ('default' if specifier['type'] == 'ImportDefaultSpecifier' else
                                '*' if specifier['type'] == 'ImportNamespaceSpecifier' else
                                name(specifier.get('imported')) or specifier.get('imported', {}).get('value'))
                    self._import_row(path, name(specifier.get('local')), imported, 'esm', reference, statement)
            elif kind == 'VariableDeclaration':
                for declaration in statement.get('declarations', []):
                    value, imported = declaration.get('init'), 'default'
                    if type(value) is dict and value.get('type') == 'MemberExpression' and not value.get('computed'):
                        imported, value = name(value.get('property')), value.get('object')
                    requirement = self._require(path, value)
                    if requirement is None:
                        continue
                    if requirement['status'] not in {'local_static', 'external_model'}:
                        self._issue(path, requirement['reason'], value)
                        continue
                    target = declaration.get('id', {})
                    if target.get('type') == 'Identifier':
                        self._import_row(path, target['name'], imported, 'cjs', requirement['specifier'], declaration)
                    elif target.get('type') == 'ObjectPattern' and imported == 'default':
                        for prop in target.get('properties', []):
                            if (prop.get('type') != 'Property' or prop.get('computed') or
                                prop.get('value', {}).get('type') != 'Identifier'):
                                self._issue(path, 'require_destructure_unknown', prop)
                                continue
                            field = name(prop.get('key')) or prop.get('key', {}).get('value')
                            if type(field) is str:
                                self._import_row(path, prop['value']['name'], field, 'cjs', requirement['specifier'], declaration)
            if kind == 'ExportAllDeclaration':
                esm_exports = True
                self._bad(path, 'export_star_unknown', statement)
            elif kind in {'ExportNamedDeclaration', 'ExportDefaultDeclaration'}:
                esm_exports = True
                declaration = statement.get('declaration')
                if kind == 'ExportDefaultDeclaration':
                    self._put(path, 'default', declaration, statement, local=name(declaration.get('id')) or name(declaration))
                elif type(declaration) is dict:
                    if declaration.get('type') in {'FunctionDeclaration', 'ClassDeclaration'}:
                        local = name(declaration.get('id'))
                        self._put(path, local, declaration, statement, local=local)
                    elif declaration.get('type') == 'VariableDeclaration':
                        for value in declaration.get('declarations', []):
                            local = name(value.get('id'))
                            if local and type(value.get('init')) is dict:
                                self._put(path, local, value['init'], statement, local=local)
                            else:
                                self._bad(path, 'export_declaration_unknown', statement)
                    else:
                        self._bad(path, 'export_declaration_unknown', statement)
                else:
                    for specifier in statement.get('specifiers', []):
                        exported = name(specifier.get('exported')) or specifier.get('exported', {}).get('value')
                        local = name(specifier.get('local')) or specifier.get('local', {}).get('value')
                        reference = statement.get('source', {}).get('value') if statement.get('source') else None
                        if reference is not None:
                            resolution = self.resolve(path, reference)
                            if resolution['status'] == 'local_static' and exported not in self._exports[path]:
                                self.edges[path].add(resolution['path'])
                                self._exports[path][exported] = {'status': 'static', 'kind': 'reexport',
                                    'target': resolution['path'], 'imported': local, 'node': specifier,
                                    'declaration': statement}
                            else:
                                self._bad(path, 'reexport_unknown', statement)
                        elif local:
                            self._put(path, exported, specifier['local'], statement, local=local)
            if kind == 'ExpressionStatement' and statement.get('expression', {}).get('type') == 'AssignmentExpression':
                expression = statement['expression']
                chain = member(expression.get('left'))
                if chain and (chain[0] == 'exports' or chain[:2] == ('module', 'exports')):
                    cjs_exports = True
                    cjs_assignment_nodes.add(id(expression))
                    export_writes.append((chain, expression, statement))
        if cjs_exports and any(local in self._bindings[path] for local in ('module', 'exports')):
            self._bad(path, 'cjs_export_shadowed', tree)
        full_writes = 0
        for chain, expression, statement in export_writes:
            value = expression.get('right', {})
            if expression.get('operator') != '=':
                self._bad(path, 'export_mutation', expression)
            elif chain == ('module', 'exports'):
                full_writes += 1
                self._put(path, 'default', value, statement, local=name(value))
                if value.get('type') == 'ObjectExpression':
                    for prop in value.get('properties', []):
                        field = name(prop.get('key')) or prop.get('key', {}).get('value')
                        if (prop.get('type') != 'Property' or prop.get('computed') or
                            prop.get('kind') != 'init' or type(field) is not str or field == '__proto__'):
                            self._bad(path, 'export_object_unknown', prop)
                            continue
                        self._put(path, field, prop['value'], statement, local=name(prop['value']))
            elif len(chain) == 2 and chain[0] == 'exports' or len(chain) == 3 and chain[:2] == ('module', 'exports'):
                self._put(path, chain[-1], value, statement, local=name(value))
            else:
                self._bad(path, 'export_mutation', expression)
        if full_writes and (full_writes > 1 or len(export_writes) > 1):
            self._bad(path, 'export_alias_order_unknown', tree)
        if cjs_exports and esm_exports:
            self._bad(path, 'mixed_module_format_unknown', tree)
        exported_locals = {value.get('local') for value in self._exports[path].values() if value.get('local')}
        for local in exported_locals:
            if len(self._bindings[path].get(local, ())) != 1:
                self._bad(path, 'export_binding_ambiguous', tree)
        # 嵌套/动态写入、导出对象逃逸和导出局部重赋值不能由原声明洗净。
        for node in self._nodes[path]:
            kind = node.get('type')
            if kind == 'CallExpression':
                requirement = self._require(path, node)
                if requirement:
                    if requirement['status'] == 'local_static':
                        self.edges[path].add(requirement['path'])
                    elif requirement['status'] != 'external_model':
                        self._issue(path, requirement.get('reason', 'require_unknown'), node)
                if any(export_reference(arg) for arg in node.get('arguments', [])):
                    self._bad(path, 'export_object_escape', node)
            if kind in {'AssignmentExpression', 'UpdateExpression', 'UnaryExpression'}:
                target = node.get('left', node.get('argument', {}))
                if kind == 'UnaryExpression' and node.get('operator') != 'delete':
                    continue
                chain = member(target)
                if (chain and (chain[0] in {'module', 'exports'}) and id(node) not in cjs_assignment_nodes):
                    self._bad(path, 'export_mutation', node)
                if not chain and export_reference(target):
                    self._bad(path, 'dynamic_export_mutation', node)
                if any(local in exported_locals for local in pattern_names(target)):
                    self._bad(path, 'export_binding_reassigned', node)
                if kind == 'AssignmentExpression' and export_reference(node.get('right')):
                    self._bad(path, 'export_alias_escape', node)
            if kind == 'VariableDeclarator':
                if export_reference(node.get('init')):
                    self._bad(path, 'export_alias_escape', node)
            if kind == 'ImportExpression':
                self._issue(path, 'dynamic_import_unknown', node)
            if kind in {'ReturnStatement', 'YieldExpression'} and export_reference(node.get('argument')):
                self._bad(path, 'export_object_return_escape', node)

    def imports(self, path):
        """返回新 descriptor 副本；循环/未解析目标不会作为静态绑定供 flow 消费。"""
        rows = []
        for original in self._imports.get(path, ()):
            row = dict(original)
            if path in self.cycles or row.get('target') in self.cycles:
                row.update(status='unknown', reason='module_cycle')
            rows.append(row)
        return rows

    def export(self, path, exported):
        if path in self.cycles:
            return {'status': 'unknown', 'reason': 'module_cycle'}
        if path in self.poison:
            return {'status': 'unknown', 'reason': self.poison[path]}
        value = self._exports.get(path, {}).get(exported)
        return dict(value) if value is not None else {'status': 'unknown', 'reason': 'export_not_proven'}

    def exports(self, path):
        return {exported: self.export(path, exported) for exported in self._exports.get(path, {})}
