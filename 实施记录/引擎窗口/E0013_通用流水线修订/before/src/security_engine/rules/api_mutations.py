"""外部API成员的保守失效集合；身份来自词法绑定而不是接收者拼写。"""
from .bindings import expressions, field


class ApiMutations:
    def __init__(self, bindings):
        self.blocked = set()
        # 构造时尚未挂到bindings；以未失效身份收集所有写入，之后统一拒绝复活。
        for fn in bindings.program.functions:
            if fn.language != 'python':
                continue
            for stmt in bindings.statements(fn.body):
                bindings.budget.poll()
                targets = list(stmt.targets)
                for value in expressions(stmt):
                    if value.kind in ('assign_expr', 'augment_expr') and value.args:
                        targets.append(value.args[0])
                    if value.kind == 'call' and len(value.args) >= 3 and value.args[0].kind == 'name' and value.args[0].name in ('setattr', 'delattr'):
                        owner = bindings.qualify(value.args[1], fn)
                        key = value.args[2]
                        if owner:
                            name = key.atom[1] if key.kind == 'literal' and key.atom and key.atom[0] == 'str' else '*'
                            self.blocked.add(owner + '.' + name)
                for target in targets:
                    if target.kind in ('field', 'optional_field') and target.args:
                        owner = bindings.qualify(target.args[0], fn)
                        if owner:
                            self.blocked.add(owner + '.' + (field(target) or '*'))
        self.blocked = {self.canonical(name) for name in self.blocked}

    @staticmethod
    def canonical(target):
        return 'builtin.' + target[len('builtins.'):] if target.startswith('builtins.') else target

    def modified(self, target):
        if not target:
            return False
        target = self.canonical(target)
        # 按目标自身前缀查询，避免每个API读都线性扫描全项目写入集合。
        parts = target.split('.')
        return any('.'.join(parts[:i]) in self.blocked or '.'.join(parts[:i]) + '.*' in self.blocked
                   for i in range(1, len(parts) + 1))
