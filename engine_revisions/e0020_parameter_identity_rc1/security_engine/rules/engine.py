# 在既有抽象引擎上施加获准数据模型；API身份、抽象效果和静态候选分别保留，不执行目标代码。
"""Approved model effects on the existing abstract engine; no source execution."""
from dataclasses import replace
from security_engine.semantics.transfer import Evaluator, binary, combine, owned_cell
from security_engine.semantics.domain import Value
from security_engine.semantics.calls import CallOutcome
from security_engine.semantics.models import Model, Registry, ModelPermit
from security_engine.semantics.summaries_e2b_v1 import Engine as SemanticEngine, CONTROL_STOPS
from security_engine.semantics.solver import unavailable
from security_engine.semantics.cfg import build
from security_engine.semantics.limits import BudgetStop
from security_engine.diagnostics import emit as diagnostic
from .solver import solve
from .arguments import flow_arguments
from .path_effects import carried_value, divided_path, VARIADIC
from .string_effects import FORMAT_TARGETS, format_value


# 逐来源取所有载体共同满足的类型约束，未知或扩宽载体不继承其他分支的安全保证。
def nosql_guards(values):
    """Per-source meet, preserving typed scalar constraints through formatting.

    Unknown/widened carriers count for EVERY token; their empty guarantee
    removes a constraint. Opaque effects already clear guarantees in Value.lose.
    """
    if not any(v.guarantees for v in values):
        return frozenset()
    tokens=frozenset(t for value in values for t in value.sources)
    kept=set()
    for token in tokens:
        carriers=[v for v in values if token in v.sources or '*' in v.sources]
        for purpose in ('nosql_scalar:','nosql_numeric:'):
            if carriers and all(purpose+token in v.guarantees or purpose+'*'in v.guarantees for v in carriers):
                kept.add(purpose+token)
    return frozenset(kept)


class RuleEvaluator(Evaluator):
    def eval(self, expr, depth=0):
        # 钩子只观察真实求值返回，不重放表达式、不改变状态或抽象预算；默认关闭。
        before = self.normal
        value = self._evaluate(expr, depth)
        diagnostic('evaluation', origin=expr.origin, function_id=self.fn.id, context=self.context,
                   node_id=expr.id, operation=expr.kind, value=value,
                   normal_before=before, normal_after=self.normal,
                   reason='normal_stopped' if before and not self.normal else 'expression_evaluated', observed=True)
        return value

    # 处理规则来源、静态条件对象、模型调用及字符串组合；局部初始化依旧由真实抽象状态检查。
    def _evaluate(self, expr, depth=0):
        self.budget.poll(depth=depth)
        if not self.normal:
            # 规则专用节点也必须遵守已发生的确定异常，不能造来源/模型值复活正常路径。
            return super().eval(expr, depth)
        if self.fn.language == 'python':
            # 各私有协议独立核实际值/状态，失败保原未知效果，不清points或escape。
            from .slot_values import evaluate_slot
            from .parameter_ops import evaluate_parameter_ops
            from .library_values import evaluate_library
            for evaluator in (evaluate_slot, evaluate_parameter_ops, evaluate_library):
                value = evaluator(self, expr, depth)
                if value is not None:
                    return value
        if expr.kind in ('rule_parameter_container', 'rule_parameter_access'):
            # 只消费绑定器注入的已证查询参数节点；getter默认与逐层索引的正常/异常
            # 分支由受限纯核处理，不把普通dict/headers或未知对象统一转成字符串。
            from .parameter_values import evaluate_parameter
            parameter_value = evaluate_parameter(self, expr, depth)
            if parameter_value is not None:
                return parameter_value
        # 内建属性查找只修正未遮蔽getattr被当作必然unbound的门；
        # 属性/描述符仍未知并保留副作用与异常，不扩规则包或猜字段来源。
        from .python_builtins import evaluate_getattr
        builtin_value = evaluate_getattr(self, expr, depth)
        if builtin_value is not None:
            return builtin_value
        if self.normal and expr.kind == 'name' and expr.name in ('__file__', '__name__') and self.fn.language == 'python':
            # 仅Python文件模块、无词法定义且无已提供外部值时，采用显式条件的模块元数据。
            # 不是宿主路径常量/外部来源；交互式、嵌入式或模块初始化仍需复核。
            # 参数、赋值/import/global单元及此前确定异常均继续走原读值/未绑定语义。
            cell = self.resolver.cell(self.fn.id, expr.name, self.scope)
            unit = self.resolver.units.get(self.fn.path)
            if (cell == 'external#' + expr.name and cell not in dict(self.state.store)
                    and unit is not None and unit.source.language == 'python' and unit.source.path.endswith('.py')
                    and self.registry.external(self.scope, expr.name) is None):
                # __name__只提供模块元数据为字符串的条件，不补成__main__或导入名常量。
                # main守卫两路仍由原求值器分析；参数/本地/全局写或显式外部值不会被覆盖。
                reason = ('python_module_file_context_assumed' if expr.name == '__file__'
                          else 'python_module_name_context_assumed')
                self.state = replace(self.state, unknowns=self.state.unknowns | {reason})
                return self.record(expr, Value(types=frozenset(('str',)),
                    unknowns=frozenset((reason,))), ())
        if expr.kind == 'rule_object':
            value = Value(points=frozenset(('*',)), types=frozenset(('object', expr.name)),
                          unknowns=frozenset(('framework_object_assumed',)))
            return self.record(expr, value, (), (self.registry.revisions[0],))
        if expr.kind == 'rule_intrinsic':
            return self.record(expr,Value(types=frozenset(('str',)),unknowns=frozenset(('node_module_context_assumed',))),
                               (), (self.registry.revisions[0],))
        if expr.kind == 'rule_closed_capture' and expr.args and len(expr.labels) == 1:
            cell = expr.labels[0]
            if cell in dict(self.state.store):
                # 真正调用环境若提供该单元（包括TDZ/重赋值），绝不以声明initializer覆盖。
                from security_engine.semantics.transfer import Place
                value = self.read_place(Place('cell', cell=cell), expr)
                parents = tuple(dict(self.state.definitions).get(cell, ()))
                return self.record(expr, value, parents)
            value = self.eval(expr.args[0], depth + 1)
            reason = 'closed_module_capture_initialization_assumed'
            self.state = replace(self.state, unknowns=self.state.unknowns | {reason})
            return self.record(expr, value.lose(reason), (expr.args[0].id,))
        if expr.kind == 'rule_source':
            for arg in expr.args:
                self.eval(arg, depth + 1)
            if not self.normal:
                return self.record(expr, Value.unknown('source_arguments_raised'), [arg.id for arg in expr.args])
            value = Value(sources=frozenset((expr.name,)), types=frozenset(('str',)))
            return self.record(expr, value, [], (self.registry.revisions[0],))
        if expr.kind in ('rule_callee', 'rule_local_callee', 'rule_local_callee_set'):
            guard = expr.args[0]
            # Local initialization remains an actual abstract-state check. An
            # outer module binding is a stated model precondition, not invented
            # captured runtime state in an open-entry function context.
            root = guard
            while root.kind in ('field', 'optional_field') and root.args:
                root = root.args[0]
            if root.kind == 'name':
                cell = self.resolver.cell(self.fn.id, root.name, self.scope)
                owner = self.resolver.layouts.get(cell.rsplit('#', 1)[0])
                if owner is not None and owner.owner == self.fn.id:
                    self.eval(guard, depth + 1)
            targets = frozenset(expr.labels) if expr.kind == 'rule_local_callee_set' else frozenset((expr.name,))
            return self.record(expr, Value(functions=targets, types=frozenset(('function',))), [])
        if expr.kind == 'rule_possible_callee':
            # 假设不是已证明callee：求真实接收者的正常路径并保留异常/不完整目标。
            self.eval(expr.args[0], depth + 1)
            if not self.normal:
                return self.record(expr, Value.unknown('possible_receiver_guard_abrupt'), ())
            self.may_raise('possible_receiver_identity')
            return self.record(expr, Value(functions=frozenset((expr.name,)),
                               types=frozenset(('function',)),
                               unknowns=frozenset(('possible_receiver_identity',))), ())
        if expr.kind == 'construct' and expr.args and expr.args[0].kind == 'rule_callee':
            # Only a catalogue-bound constructor has explicit model semantics.
            return super().eval(replace(expr, kind='call'), depth)
        if expr.kind == 'format':
            values = [self.eval(arg, depth + 1) for arg in expr.args]
            value = combine(values, self.bounds)
            value = replace(value, constants=None, points=frozenset(), functions=frozenset(),
                            types=frozenset(('str',)), guarantees=nosql_guards(values))
            return self.record(expr, value, [arg.id for arg in expr.args])
        if expr.kind == 'binary' and expr.name in ('Div', '/') and self.fn.language == 'python':
            left, right = (self.eval(arg, depth + 1) for arg in expr.args)
            value = divided_path(left, right, self.bounds)
            if value is None:
                value = binary(expr.name,left,right,self.fn.language,self.bounds)
            return self.record(expr,value,[arg.id for arg in expr.args])
        if expr.kind == 'binary' and expr.name in ('Add', '+'):
            left, right = (self.eval(arg, depth + 1) for arg in expr.args)
            if left.types == right.types == frozenset(('str',)):
                value = replace(left.join(right, self.bounds), constants=None, types=frozenset(('str',)),
                                points=frozenset(), functions=frozenset(), guarantees=nosql_guards((left,right)))
            else:
                value = binary(expr.name, left, right, self.fn.language, self.bounds)
            return self.record(expr, value, [arg.id for arg in expr.args])
        return super().eval(expr, depth)


class RuleEngine(SemanticEngine):
    # 模型以目录摘要授权，规则／模型身份进入分析输入；不是项目自带可执行插件。
    def __init__(self, program, permit, budget, catalogue, bindings):
        self.catalogue, self.bindings, self.sinks, self.model_calls = catalogue, bindings, {}, {}
        self.descriptors = {'model:' + m['id']: m for m in catalogue.models if m['role'] != 'source'}
        models = tuple(Model(key, catalogue.model_sha, m['language'], 'declared static API semantics',
                             'project-authored-model-catalogue') for key, m in self.descriptors.items())
        registry = Registry(models, ModelPermit(frozenset((catalogue.model_sha,))))
        super().__init__(program, permit, budget, registry, identity_inputs=(catalogue.rule_sha, catalogue.model_sha))

    def unknown(self, request, reason='unknown_callee'):
        # 块/catch局部归属由Resolver判定，不用fn.id#前缀误删已求参数值；
        # 对象/闭包/模块的未知副作用与可能异常仍保留，不声称未知调用纯。
        state = request.state.havoc(reason, self.budget.bounds)
        for cell, value in tuple(state.store):
            if not cell.startswith('$') and not owned_cell(self.resolver, cell, request.caller):
                state = state.put(cell, value.join(Value.unknown(reason), self.budget.bounds))
        sources = combine(list(request.arguments), self.budget.bounds).sources
        return CallOutcome(Value.unknown(reason, sources), state, True, True, exceptional=state)

    # 不透明与回调效果保守扰动状态；只有声明的流／净化／构造模型可提供相应有限效果。
    def model(self, request, model):
        descriptor = self.descriptors[model.target]
        bound = self.bindings.calls.get(request.site) or self.bindings.possible_calls.get(request.site, {})
        target = bound.get('target')
        key = (request.caller, request.context, request.site)
        self.model_calls[key] = (descriptor, request)
        diagnostic('model', origin=request.origin, function_id=request.caller, context=request.context,
                   node_id=request.site, operation='model_call', target=target, model_id=descriptor['id'],
                   arguments=request.arguments, reason='model_invoked', observed=True)
        if descriptor['role'] in ('opaque','callback'):
            # Identity/binding is proved; effects are NOT declared pure. Preserve
            # unknown callbacks/I/O, possible exceptions and nonlocal mutation.
            reason = 'opaque_model_effect'
            state = request.state.havoc(reason, self.budget.bounds)
            if descriptor['id'] in ('e-i3.node-console-log', 'e-i3.node-abort-timeout'):
                state = replace(state, unknowns=state.unknowns | {'node_builtin_availability_assumed'})
            for cell, old in tuple(state.store):
                if not cell.startswith('$') and not owned_cell(self.resolver, cell, request.caller):
                    state = state.put(cell, old.join(Value.unknown(reason), self.budget.bounds))
            return CallOutcome(Value.unknown(reason), state, may_throw=True,
                               model_refs=(self.catalogue.model_sha,), evidence_parents=())
        if descriptor['role'] in ('sink', 'structural') or descriptor['condition'] in ('autoescape_disabled','autoescape_configure'):
            if len(self.sinks) >= 10000 and key not in self.sinks:
                raise BudgetStop('rule_sink_population')
            self.sinks[key] = (descriptor, request)
            diagnostic('model', origin=request.origin, function_id=request.caller, context=request.context,
                       node_id=request.site, operation='sink_enter', target=target, model_id=descriptor['id'],
                       arguments=request.arguments, sink_evaluated=True, reason='sink_entered', observed=True)
        if descriptor['id'] == 'e-i3.possible-sequelize-query':
            # 仅当前实际参数形成有条件风险支撑；未知callee的I/O、回调、异常及后续返回均不变纯。
            reason = 'possible_receiver_identity'
            state = request.state.havoc(reason, self.budget.bounds)
            for cell, old in tuple(state.store):
                if not cell.startswith('$') and not owned_cell(self.resolver, cell, request.caller):
                    state = state.put(cell, old.join(Value.unknown(reason), self.budget.bounds))
            return CallOutcome(Value.unknown(reason), state, may_throw=True,
                               model_refs=(self.catalogue.model_sha,), evidence_parents=())
        from .stdlib_values import apply_flow
        special = apply_flow(request, descriptor, target, self.budget, self.evidence)
        if special is not None:
            value, state, parents = special
            return CallOutcome(value, state, may_throw=True,
                               model_refs=(self.catalogue.model_sha,), evidence_parents=parents)
        if descriptor['role'] == 'flow' and target in FORMAT_TARGETS:
            value, parents = format_value(request, self.budget.bounds)
            return CallOutcome(value, request.state, may_throw=True,
                model_refs=(self.catalogue.model_sha,), evidence_parents=parents)
        # 注册路径载体复用原抽象值与实际证明父边；构造/规范化不抹来源，不创建宿主对象。
        if (descriptor['role'] == 'constructor' and descriptor['returns_from'] or
                descriptor['role'] == 'flow' and (target in VARIADIC or (target or '').startswith('pathlib.Path.'))):
            value, parents = carried_value(request, descriptor, target, self.budget.bounds)
            return CallOutcome(value, request.state, may_throw=True,
                model_refs=(self.catalogue.model_sha,), evidence_parents=parents)
        if descriptor['role'] in ('flow', 'sanitize'):
            indices = flow_arguments(request, descriptor)
            # 不支持的展开/重复实参保留来源和未知，绝不因槽位选错当作已净化。
            if indices is None:
                value = combine(request.arguments, self.budget.bounds).lose('model_argument_shape_unknown')
                return CallOutcome(value, request.state, may_throw=True,
                    model_refs=(self.catalogue.model_sha,), evidence_parents=tuple(request.argument_steps))
            values = [request.arguments[i] for i in indices]
            value = combine(values, self.budget.bounds)
            value = replace(value, constants=None, types=frozenset((descriptor['returns_type'],)),
                            points=frozenset(), functions=frozenset(), guarantees=frozenset())
            if descriptor['role']=='sanitize' and 'CWE-943'in descriptor['sanitizes']:
                guards=set(nosql_guards(values))
                for token in value.sources:
                    guards.add('nosql_scalar:'+token)
                    if descriptor['returns_type']in ('number','int','float'):
                        guards.add('nosql_numeric:'+token)
                value=replace(value,guarantees=frozenset(guards))
        elif descriptor['role'] == 'constructor':
            value = Value(types=frozenset(('object', descriptor['returns_class'])))
        else:
            value = Value.literal('undefined' if self.resolver.functions[request.caller].language == 'javascript' else 'null', None)
        parents = tuple(request.argument_steps[i] for i in indices
                        if i < len(request.argument_steps)) if descriptor['role'] in ('flow', 'sanitize') else ()
        return CallOutcome(value, request.state, may_throw=True, model_refs=(self.catalogue.model_sha,),
                           evidence_parents=parents)

    # 按调用上下文求解并发布变化摘要；局部预算封存后保持partial，全局取消或期限继续上抛。
    def process(self, ci, key):
        function = self.resolver.functions[ci.function_id]
        self.active = (ci.function_id, ci.key)
        if function.id in self.budget.sealed:
            result = unavailable(function, ci.key, self.budget.sealed[function.id], self.budget)
        else:
            try:
                cfg = self.cfgs.get(function.id)
                if cfg is None:
                    cfg = build(function, self.resolver, self.budget)
                    self.cfgs[function.id] = cfg
                result = solve(function, cfg, self.resolver, self.registry, self.budget, ci.entry,
                               ci.key, self.invoke, self.evidence, self.results.get(self.active),
                               evaluator_type=RuleEvaluator)
            except BudgetStop as error:
                if error.reason in CONTROL_STOPS:
                    raise
                self.budget.seal(function.id, error.reason)
                result = unavailable(function, ci.key, error.reason, self.budget)
        self.results[self.active] = result
        summary = self.close_summary(ci, result, key)
        old = self.summaries.get(self.active)
        if old != summary:
            if function.id not in self.budget.sealed:
                try:
                    self.budget.publication(function.id, old, summary)
                except BudgetStop as error:
                    if error.reason in CONTROL_STOPS:
                        raise
                    self.budget.seal(function.id, error.reason)
                    result = unavailable(function, ci.key, error.reason, self.budget)
                    self.results[self.active] = result
                    summary = self.close_summary(ci, result, key)
            self.summaries[self.active] = summary
            return True
        return False
