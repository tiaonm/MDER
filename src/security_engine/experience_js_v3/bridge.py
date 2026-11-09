"""Acorn真实JS节点到旧E参数/返回摘要边界；不伪装成Python AST，不执行JS。"""
from dataclasses import dataclass, replace

from ..semantics.ir import (Origin, Parameter, Function, SemanticUnit, Program, Expr,
    Statement, EvidenceStep, stable_id)
from ..semantics.domain import Atom, Value as EValue, State
from ..semantics.calls import CallRequest
from ..semantics.models import Registry
from ..semantics.solver import FunctionResult
from ..semantics.summaries import Engine, ContextInput, bind_arguments, bind_argument_steps
from ..semantics.limits import BudgetStop
from ..experience_js.values import Value, UNKNOWN, UNDEFINED, points, unknown, decorate, token

BRIDGE_ID = 'js-static-E-function-boundary/0.3.0-rc1'
FUNCTIONS = {'FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression'}


def walk(node, *, descend_functions=True):
    if type(node) is not dict:
        return
    yield node
    if not descend_functions and node.get('type') in FUNCTIONS:
        return
    for key, value in node.items():
        if key in {'loc', 'range'}:
            continue
        if type(value) is dict and 'type' in value:
            yield from walk(value, descend_functions=descend_functions)
        elif type(value) is list:
            for child in value:
                if type(child) is dict and 'type' in child:
                    yield from walk(child, descend_functions=descend_functions)


@dataclass(frozen=True)
class BodyResult:
    value: Value
    returns_normally: bool = True
    may_throw: bool = False
    partial: bool = False
    reasons: tuple = ()
    return_points: tuple = ()


@dataclass(frozen=True)
class Outcome:
    value: Value
    gaps: tuple = ()
    summary_ref: str | None = None
    returns_normally: bool = True
    evidence: tuple = ()


class JSBridge:
    """共享一次project预算/context/发布池；apply结果才可交给上层流分析器。"""
    def __init__(self, origins, functions, budget, *, ambient_state_key=None):
        self.origins, self.nodes, self.budget = origins, functions, budget
        self.ambient_state_key = ambient_state_key
        self.pool, self.frames, self.functions, self.returns, self.receipts = {}, [], {}, {}, []
        self.modules, units = {}, []
        by_path = {path: [] for path in origins.sources}
        for (path, key), node in functions.items():
            self.budget.poll()
            module = stable_id('js-module', path, origins.sources[path].sha256)
            self.modules[path] = module
            function = self._function(path, key, node, module)
            self.functions[(path, key)] = function
            by_path[path].append(function)
            self.budget.function(function.id)
        for path, source in origins.sources.items():
            module = self.modules.setdefault(path, stable_id('js-module', path, source.sha256))
            root = Function(module, path, '<module>', 'javascript', None,
                            Origin('file', path, source.sha256), (), (), kind='module')
            self.budget.function(root.id)
            units.append(SemanticUnit(source, module, (root, *by_path[path]), (), (), (),
                'partial', 'Acorn8.15/finite-static-callback-not-full-language-lowering'))
        self.engine = Engine(Program(tuple(units)), origins.permit, budget, Registry())

    def _point(self, path, node, role):
        return self.origins.point(path, node, role)

    def _function(self, path, key, node, module):
        origin = self.origins.origin(self._point(path, node, 'local_function_boundary'))
        fid = stable_id('js-function', path, key, origin.coordinates)
        parameters = []
        for index, raw in enumerate(node.get('params', ())):
            target, default, kind = raw, None, 'positional'
            if raw.get('type') == 'AssignmentPattern':
                target, right = raw['left'], raw['right']
                atom = None
                if right.get('type') == 'Literal' and type(right.get('value')) in {str, int, float, bool, type(None)}:
                    value = right.get('value')
                    atom = ('null' if value is None else 'bool' if type(value) is bool else
                            'str' if type(value) is str else 'float' if type(value) is float else 'int', value)
                default = Expr(stable_id('js-default', fid, index), 'literal' if atom else 'unknown',
                    self.origins.origin(self._point(path, right, 'local_default')), atom=atom)
            elif raw.get('type') == 'RestElement':
                target, kind = raw['argument'], 'rest'
            if target.get('type') != 'Identifier':
                kind = 'pattern'
            name = target.get('name', '$pattern' + str(index))
            parameters.append(Parameter(name, kind,
                self.origins.origin(self._point(path, raw, 'local_function_parameter')), default))
        body = node.get('body', {})
        if body.get('type') != 'BlockStatement':
            returned = [body]
        else:
            returned = [part for part in walk(body, descend_functions=False) if part.get('type') == 'ReturnStatement']
        statements = tuple(Statement(stable_id('js-return', fid, n['start_byte'], n['end_byte']), 'return',
            self.origins.origin(self._point(path, n, 'local_function_return')),
            (Expr(stable_id('js-callback-value', fid, n['start_byte']), 'unknown',
                self.origins.origin(self._point(path, n, 'local_function_return')), name='finite_js_static_callback'),))
            for n in returned)
        self.returns[fid] = {n['start_byte']: n for n in returned}
        kind = 'async' if node.get('async') else 'generator' if node.get('generator') else 'function'
        return Function(fid, path, (node.get('id') or {}).get('name', '<anonymous>'), 'javascript',
                        module, origin, tuple(parameters), statements, kind=kind)

    def _encode(self, value):
        if value.kind == 'undefined':
            # 真实JS undefined参与旧E的默认参数语义，不能包装成无关opaque token。
            return EValue.literal('undefined', None)
        identity = token(value)
        self.pool[identity] = value
        return EValue(sources=frozenset((identity,)), constants=frozenset((Atom('js-value', identity),)),
                      types=frozenset(('js-kind:' + value.kind,)))

    def _decode(self, value):
        if value.unknowns or value.constants is None or len(value.constants) != 1:
            return self._unknown(value)
        atom = next(iter(value.constants))
        if atom.kind == 'js-value':
            original = self.pool.get(atom.value)
            if original is None or token(original) != atom.value:
                raise ValueError('js_E_value_changed')
            return original
        if atom.kind == 'undefined':
            return UNDEFINED
        if atom.kind in {'null', 'str', 'int', 'float', 'bool'}:
            return Value('constant', atom.value)
        return self._unknown(value)

    def _unknown(self, value):
        ids = set(value.sources) | {a.value for a in value.constants or () if a.kind == 'js-value'}
        values = [self.pool[identity] for identity in sorted(ids) if identity in self.pool]
        return self._unknown_values(values)

    def _unknown_values(self, values):
        """早期绑定失败与E部分返回共用保守值合流，保已读别名的不可变may根。"""
        result, refs = unknown(*values), {}
        # E部分摘要不能丢掉未知字段的may能力根；不把这些元数据当JS参数或公共wire。
        for original in values:
            data = original.data
            if original.kind != 'unknown' or type(data) is not tuple:
                continue
            if len(data) in {3, 4} and data[0] == 'framework_bag_field':
                rows = ((data[1], data[2], data[3] if len(data) == 4 else None),)
            elif len(data) == 2 and data[0] == 'framework_bag_fields':
                rows = tuple((ref[0], ref[1], ref[2] if len(ref) == 3 else None) for ref in data[1])
            else:
                rows = ()
            for ref in rows:
                refs[token(Value('framework_field_reference', ref))] = ref
                if len(refs) > 256:
                    raise ValueError('js_field_reference_budget')
        ordered = tuple(refs[key] for key in sorted(refs))
        return replace(result, data=('framework_bag_fields', ordered)) if refs else result

    def call(self, caller, target, args, labels, argument_points, call_point, callback):
        fn = self.functions.get(target)
        def failed(reason):
            return Outcome(self._unknown_values(args), (reason,))
        if fn is None or fn.kind != 'function':
            return failed('js_function_kind_unknown')
        if fn.id in self.budget.sealed:
            return failed('js_function_budget_sealed')
        if fn.id in [identity for identity, _ in self.frames]:
            return failed('js_recursive_function_unknown')
        if 2 * len(self.frames) + 3 > self.budget.bounds.explanation_depth:
            return failed('js_E_explanation_depth')
        try:
            self.budget.poll(force=True)
            encoded = tuple(self._encode(value) for value in args)
            bound, mismatch = bind_arguments(fn, encoded, tuple(labels), self.budget.bounds)
            if mismatch or any(value.unknowns for value in bound):
                return failed('js_argument_binding_unknown')
            steps = tuple(stable_id('js-argument', call_point, index) for index in range(len(args)))
            allocated = bind_argument_steps(fn, tuple(labels), steps)
            for step, point, value in zip(steps, argument_points, encoded):
                self.engine.evidence[step] = EvidenceStep(step, fn.id, 'call_argument',
                    self.origins.origin(point), (), value.sources)
            # 堆摘要只参与私有调用上下文，不改变真实源码点、角色或JS参数。
            ambient = self.ambient_state_key() if self.ambient_state_key is not None else None
            if ambient is not None and (type(ambient) is not str or len(ambient) > 256):
                raise ValueError('js_ambient_state_key_shape')
            chain = tuple(site for _, site in self.frames) + (stable_id('js-call', call_point, ambient),)
            context = self.engine.context(fn.id, bound, State(True), chain, allocated)
            if not isinstance(context, ContextInput) or context.key == ('overflow',):
                return failed('js_E_context_unknown')
            local, evidence, param_points, param_ids = {}, [], {}, {}
            by_step = dict(zip(steps, argument_points))
            for parameter, value, parents in zip(fn.parameters, bound, allocated):
                point = dict(parameter.origin.coordinates)
                point = {'role': 'local_function_parameter', 'path': fn.path,
                    'source_sha256': parameter.origin.file_sha256,
                    **{key: point[key] for key in ('start_byte', 'end_byte', 'start_line', 'end_line')}}
                links = [{**by_step[parent], 'role': 'local_function_argument'} for parent in parents]
                local[parameter.name] = decorate(self._decode(value), (*links, point))
                param_points[parameter.name], param_ids[parameter.name] = point, stable_id(
                    'proof', fn.id, context.key, 'parameter:' + parameter.name)
                evidence.extend((*links, point))
            previous = self.engine.active
            self.engine.active = (fn.id, context.key)
            self.frames.append((fn.id, chain[-1]))
            try:
                body = callback(local)
            finally:
                self.frames.pop()
                self.engine.active = previous
            if type(body) is not BodyResult:
                raise ValueError('js_E_body_shape')
            value = self._encode(body.value)
            parents = tuple(sorted(param_ids[name] for name, point in param_points.items()
                                   if point in body.value.sources or point in body.value.trace))
            for point in body.return_points:
                node = self.returns[fn.id].get(point['start_byte'])
                if node is None or self._point(fn.path, node, point['role']) != point:
                    raise ValueError('js_E_return_origin')
                statement = next(s for s in fn.body if dict(s.origin.coordinates)['start_byte'] == point['start_byte'])
                proof = stable_id('proof', fn.id, context.key, statement.id)
                self.engine.evidence[proof] = EvidenceStep(proof, fn.id, 'return', statement.origin,
                                                           parents, value.sources)
                evidence.append(point)
            result = FunctionResult(fn.id, context.key, None, (), State(),
                context.entry if body.returns_normally else State(), context.entry if body.may_throw else State(),
                value, 'partial' if body.partial else 'complete', frozenset(body.reasons),
                self.budget.publications[fn.id])
            summary = self.engine.close_summary(context, result, stable_id('js-solve', fn.id, context.key))
            old = self.engine.summaries.get((fn.id, context.key))
            if old != summary:
                self.budget.publication(fn.id, old, summary)
            self.engine.results[(fn.id, context.key)] = result
            self.engine.summaries[(fn.id, context.key)] = summary
            request = CallRequest(caller or self.modules[call_point['path']], (), chain[-1],
                self.origins.origin(call_point), EValue(functions=frozenset((fn.id,))), encoded,
                tuple(labels), State(True), steps)
            applied = self.engine.apply(request, summary)
            partial = summary.processing_state != 'complete' or bool(applied.state.unknowns) or bool(applied.value.unknowns)
            returned = self._unknown(applied.value) if partial else self._decode(applied.value)
            self.budget.poll(force=True)
            reference = applied.summary_refs[0] if applied.summary_refs else None
            self.receipts.append({'bridge_id': BRIDGE_ID, 'function_id': fn.id, 'path': fn.path,
                'summary_ref': reference, 'processing_state': 'partial' if partial else 'complete',
                'api_used': ['bind_arguments', 'bind_argument_steps', 'Engine.context', 'Engine.close_summary', 'Engine.apply'],
                'native_acceptance': False, 'source_execution': False})
            return Outcome(returned, ('js_E_summary_partial',) if partial else (), reference,
                           applied.returns_normally, tuple(evidence))
        except BudgetStop as exc:
            return failed('js_E_budget_' + exc.reason)
