"""D157 rc2：只补模块初始化中的所有者词法帧，复用冻结v3有限流核。

旧prepare在_paths完成前只提交预声明环境，初始化期间的已知函数因此看不到
前序require/import赋值。本增量保每条当前模块路径的真实帧；绝不把调用者的
函数局部/参数当成被调函数的自由变量，也不重新识别名字或恢复失效的API。
recipe/模型的rc2身份由绑定门面负责；这里不改冻结核心全局量、公共wire或旧模型。
"""
from dataclasses import dataclass
from hashlib import sha256
import json

from ..experience_js.values import Value, UNKNOWN, token
from ..experience_js_v3.flow import Project as FrozenProject, bindings, unknown, walk


@dataclass
class _ModuleFrame:
    """只有正在同步初始化的模块拥有此帧；块局部名不成为模块自由绑定。"""
    env: dict
    shadows: frozenset


class Project(FrozenProject):
    """最小rc2 delta；旧解析、堆、分支、来源、E调用/预算语义全部沿用。"""
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._module_frames = {}
        self._function_scope_frames = []
        self._function_local_names = {}
        self._lexical_call_owners = []
        self.bridge.ambient_state_key = self._ambient_state_key

    def _block_shadows(self, body):
        names = set()
        for statement in body:
            if statement.get('type') == 'VariableDeclaration' and statement.get('kind') in {'let', 'const'}:
                for entry in statement.get('declarations', ()):
                    names.update(bindings(entry.get('id')))
            elif statement.get('type') == 'FunctionDeclaration' and statement.get('id'):
                names.add(statement['id']['name'])
        return frozenset(names)

    def _paths(self, body, env):
        # 只在真实prepare模块正文/块内登记；函数和路由的局部环境不能冒充模块帧。
        if self.current_function is not None:
            if len(self._function_scope_frames) >= 64:
                raise ValueError('js_function_lexical_depth_budget')
            self._function_scope_frames.append((self.current_function, self._block_shadows(body)))
            try:
                return super()._paths(body, env)
            finally:
                self._function_scope_frames.pop()
        if self.current not in self.preparing:
            return super()._paths(body, env)
        path = self.current
        frames = self._module_frames.setdefault(path, [])
        if len(frames) >= 64:
            raise ValueError('js_module_lexical_depth_budget')
        frame = _ModuleFrame(env, self._block_shadows(body) if frames else frozenset())
        frames.append(frame)
        try:
            return super()._paths(body, env)
        finally:
            frames.pop()
            if not frames:
                del self._module_frames[path]

    def statement(self, node, env):
        frames = self._module_frames.get(self.current) if self.current_function is None else None
        if not frames:
            return super().statement(node, env)
        frame, previous = frames[-1], frames[-1].env
        # _paths复制/合流之后的local才是当前分支真值，不能使用其入口旧快照。
        frame.env = env
        try:
            return super().statement(node, env)
        finally:
            frame.env = previous

    def _owner_bindings(self, path):
        frames = self._module_frames.get(path, ())
        if not frames:
            return dict(self.envs.get(path, {}))
        env = dict(frames[0].env)
        hidden = set()
        for frame in frames[1:]:
            hidden.update(frame.shadows)
            # var/对已有模块绑定的赋值在当前块内可见；let/const及块函数遮蔽不泄漏。
            for name in env.keys() - hidden:
                if name in frame.env:
                    env[name] = frame.env[name]
        return env

    def _local_names(self, target):
        """函数提升名/参数与当前块遮蔽；不把调用者同名变量纳入被调所有者。"""
        if target not in self._function_local_names:
            node = self.functions[target]
            names = set().union(*(bindings(parameter) for parameter in node.get('params', ())))
            if node.get('id'):
                names.add(node['id']['name'])
            body = node.get('body', {})
            names.update(self._block_shadows(body.get('body', ())))
            for part in walk(body, descend_functions=False):
                if part.get('type') == 'VariableDeclaration' and part.get('kind') == 'var':
                    for entry in part.get('declarations', ()):
                        names.update(bindings(entry.get('id')))
            self._function_local_names[target] = frozenset(names)
        names = set(self._function_local_names[target])
        for owner, scope in self._function_scope_frames:
            if owner == target:
                names.update(scope)
        return names

    def assign(self, target, value, env):
        identity = self.current_function
        if (identity in self.functions and target.get('type') == 'Identifier' and
                target['name'] not in self._local_names(identity)):
            path, name = identity[0], target['name']
            owner = self._owner_bindings(path)
            if name in owner:
                # 尚未完整实现同步捕获单元写：先撤该slot，不把旧known留给随后helper。
                # 这不是对象自身逃逸；其他保存的真alias不因此被无依据撤销。
                lost = unknown(owner[name], value)
                self.envs.setdefault(path, {})[name] = lost
                hidden = set()
                for frame in self._module_frames.get(path, ()):
                    hidden.update(frame.shadows)
                    if name not in hidden and name in frame.env:
                        frame.env[name] = lost
                self.gap('js_owner_module_free_write_unknown', target)
        return super().assign(target, value, env)

    def _ambient_state_key(self):
        """E上下文包含所有者真实绑定/失效与堆，不改变源码位置、参数或角色。"""
        path = self._lexical_call_owners[-1] if self._lexical_call_owners else None
        env = self.envs.get(path, {}) if path is not None else {}
        if len(env) > 2048:
            raise ValueError('js_module_lexical_binding_budget')
        self.budget.poll()
        raw = json.dumps({'component': 'js-owner-module-lexical/0.3.0-rc2',
            'owner': path, 'bindings': [(name, token(env[name])) for name in sorted(env)],
            'invalid': sorted(token(Value('invalid_identity', identity)) for identity in self.invalid),
            'heap': self.heap.context_token()}, ensure_ascii=False, sort_keys=True,
            separators=(',', ':'), allow_nan=False).encode('utf-8')
        return 'js-owner-context:' + sha256(raw).hexdigest()

    def _retain_unknown_effects(self, path, initial, published, previous):
        """旧核显式撤销捕获写时，不因临时发布结束而恢复旧known绑定。"""
        changed = {name: value for name, value in published.items()
                   if value.kind == 'unknown' and value != initial.get(name, UNKNOWN)}
        if not changed:
            return
        if previous is not None:
            previous.update(changed)
        frames, hidden = self._module_frames.get(path, ()), set()
        for frame in frames:
            hidden.update(frame.shadows)
            for name, value in changed.items():
                if name not in hidden and name in frame.env:
                    frame.env[name] = value

    def invoke(self, callee, call, args):
        # 不支持闭包仍不支持；不能通过此修复把任意闭包伪造为模块级函数。
        target = callee.data
        if callee.kind != 'function' or target in self.functions and self.parents.get(target) is not None:
            self.gap('js_lexical_closure_context_unknown', call)
            return unknown(callee, *args)
        if target not in self.functions:
            return super().invoke(callee, call, args)
        path = target[0]
        previous = self.envs.get(path)
        initial = self._owner_bindings(path)
        # 只为旧invoke.body发布被调所有者模块的当前值；不overlay调用者env。
        published = dict(initial)
        self.envs[path] = published
        self._lexical_call_owners.append(path)
        try:
            return super().invoke(callee, call, args)
        finally:
            self._lexical_call_owners.pop()
            self._retain_unknown_effects(path, initial, published, previous)
            if previous is None:
                self.envs.pop(path, None)
            else:
                self.envs[path] = previous
