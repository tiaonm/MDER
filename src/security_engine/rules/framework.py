# Django默认管理器只取受限语法事实：直接未装饰Model子类且无objects／Meta覆盖；不导入项目。
"""Bounded syntax evidence for default Django managers; never imports a project.

Only direct, undecorated Model subclasses with no declared objects/Meta override
are accepted. Imports and class identity come from approved parsed source bytes,
not a function's spelling. Custom inheritance/managers/monkeypatches stay gaps.
"""
import ast
from security_engine.semantics.lowering.common import Builder, require_source
from security_engine.semantics.lowering.python import PythonLowerer
from security_engine.semantics.limits import BudgetStop


def dotted(node, imported):
    if isinstance(node, ast.Name):
        return imported.get(node.id)
    if isinstance(node, ast.Attribute):
        owner = dotted(node.value, imported)
        return owner + '.' + node.attr if owner else None
    return None


# 核最终模块导入／类身份并排除属性写、动态setattr及全局变更，复杂继承和条件覆盖不当默认管理器。
def collect(tree, budget):
    imports, final, models, writes = {}, {}, {}, set()
    for statement in tree.body:
        budget.poll()
        if isinstance(statement, ast.Import):
            for row in statement.names:
                name = row.asname or row.name.split('.')[0]
                imports[name] = row.name if row.asname else row.name.split('.')[0]
                final[name] = ('import', row.name, None, 0)
        elif isinstance(statement, ast.ImportFrom):
            for row in statement.names:
                if row.name == '*':
                    return {}, {}  # Unbounded mutation of the module namespace.
                name = row.asname or row.name
                imports[name] = (statement.module or '') + '.' + row.name if not statement.level else None
                final[name] = ('import', statement.module, row.name, statement.level)
        elif isinstance(statement, ast.ClassDef):
            name = statement.name
            accepted = (len(statement.bases) == 1 and dotted(statement.bases[0], imports) == 'django.db.models.Model'
                        and not statement.decorator_list and not statement.keywords)
            for child in statement.body:
                budget.poll()
                if isinstance(child, ast.ClassDef) and child.name == 'Meta':
                    accepted = False  # Proxy/abstract/inherited manager changes are not inferred.
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and child.name == 'objects':
                    accepted = False
                if isinstance(child, (ast.Assign, ast.AnnAssign)):
                    targets = child.targets if isinstance(child, ast.Assign) else (child.target,)
                    if any(isinstance(t, ast.Name) and t.id == 'objects' for t in targets):
                        accepted = False
            final[name] = ('class',) if accepted else ('unknown',)
            imports.pop(name, None)
            if accepted:
                models[name] = statement
        elif isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
            final[statement.name] = ('unknown',); imports.pop(statement.name, None)
        else:
            # Conditional binds and assignments cannot prove one default class.
            for node in ast.walk(statement):
                budget.poll()
                if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                    final[node.id] = ('unknown',); imports.pop(node.id, None)
    for node in ast.walk(tree):
        budget.poll()
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
            root = node.value
            while isinstance(root, ast.Attribute):
                root = root.value
            if isinstance(root, ast.Name):
                writes.add(root.id)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ('setattr', 'delattr'):
            if node.args and isinstance(node.args[0], ast.Name):
                writes.add(node.args[0].id)
        if isinstance(node, (ast.Global, ast.Nonlocal)):
            writes.update(node.names)
    return ({name: node for name, node in models.items() if final.get(name) == ('class',) and name not in writes},
            {name: value[1:] for name, value in final.items() if value[0] == 'import' and name not in writes})


# 同次解析和私有降级共用原文件预算；解析或局部资源错误返回缺口，全局停止不吞掉。
def lower(source, permit, budget):
    """Same private lowerer + syntax facts inside the SAME original 5s meter."""
    require_source(source, permit, 'python')
    b = Builder(source, budget, 'python-3.12')
    budget.begin_parse(source)
    try:
        tree = ast.parse(source.data.decode('utf8'), filename=source.path,
                         feature_version=(3, 12), type_comments=True)
        models, imports = collect(tree, budget)
        unit = b.finish(PythonLowerer(b, ast).body(tree.body))
        budget.poll(force=True)
        return unit, {'models': models, 'imports': imports}
    except SyntaxError:
        b.issue('python_parse_failed', b.origin())
        return b.finish((), 'failed'), {'models': {}, 'imports': {}}
    except BudgetStop as error:
        if error.reason in ('cancelled', 'job_deadline'):
            raise
        budget.file_started = None
        b.issue(error.reason, b.origin())
        return b.finish((), 'partial'), {'models': {}, 'imports': {}}
    except (MemoryError, RecursionError):
        b.issue('parser_or_lowering_resource', b.origin())
        return b.finish((), 'partial'), {'models': {}, 'imports': {}}
    finally:
        budget.file_started = None
