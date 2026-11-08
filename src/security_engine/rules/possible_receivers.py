"""获准的可能接收者关系；不把被未知效果失效的身份重新标为唯一API绑定。"""
from .bindings import field
from .commonjs_objects import ClosedObjectExports, UNKNOWN
from security_engine.diagnostics import emit as diagnostic


TARGET = 'hypothesis.sequelize.instance.query'
MODEL_ID = 'e-i3.possible-sequelize-query'


class PossibleReceivers:
    def __init__(self, bindings):
        self.b = bindings
        self.enabled = any(row['id'] == MODEL_ID and row['language'] == 'javascript'
            and row['match'] == 'exact' and row['targets'] == [TARGET]
            and row['role'] == 'sink' and row['rule'] == 'native.sql'
            for row in bindings.catalogue.models)

    def reject(self, callee, fn, reason):
        diagnostic('capability', origin=callee.origin, function_id=fn.id, node_id=callee.id,
                   operation='possible_receiver_rejected', target=TARGET, model_id=MODEL_ID, reason=reason)
        return None

    def precise(self, origin):
        return bool(origin is not None and origin.kind == 'span' and origin.path in self.b.units
                    and origin.file_sha256 == self.b.units[origin.path].source.sha256
                    and origin.coordinates)

    def relative_origin(self, expr, fn, depth=0, seen=frozenset()):
        """消费模块必须来自同一相对require的真实表达式，不把同名对象当模块。"""
        self.b.budget.poll(depth=depth)
        if depth > 16:
            return None
        if expr.kind == 'call' and len(expr.args) == 2:
            atom = expr.args[1].atom
            if (atom and atom[0] == 'str' and type(atom[1]) is str and atom[1].startswith(('./', '../'))
                    and self.b.cjs.module(expr, fn)):
                return expr.origin
        if expr.kind == 'name':
            cell = self.b.resolver.cell(fn.id, expr.name, self.b.scopes.get(expr.id, fn.id))
            rows = self.b.definitions.get(cell, ())
            if cell not in seen and len(rows) == 1 and rows[0][1] is not None:
                return self.relative_origin(rows[0][1], self.b.functions[rows[0][2]], depth + 1, seen | {cell})
        return None

    def resolve(self, callee, fn):
        """返回私有假设与原点链；公共calls/qualify仍unknown，旧descriptor缺失时完全关闭。"""
        if (not self.enabled or fn.language != 'javascript' or callee.kind != 'field'
                or field(callee) != 'query' or not callee.args):
            return None
        receiver = callee.args[0]
        if receiver.kind != 'field' or not receiver.args or field(receiver) is None:
            return None  # 只解释相对模块的明确静态字段，不泛化任意unknown.query。
        base, name = receiver.args[0], field(receiver)
        paths = self.b.cjs.module(base, fn)
        if len(paths) != 1:
            return self.reject(callee, fn, 'possible_receiver_relative_module_not_unique')
        path = paths[0]
        if path in self.b.cjs.poisoned:
            return self.reject(callee, fn, 'possible_receiver_export_mutated')
        unit = self.b.units[path]
        if unit.processing_state in ('failed', 'not_run') or any(d.reason in (
                'file_deadline', 'parse_lower_deadline', 'parser_or_lowering_resource',
                'javascript_parse_failed', 'javascript_parse_error') for d in unit.diagnostics):
            return self.reject(callee, fn, 'possible_receiver_source_not_fully_indexed')
        if (hasattr(self.b, 'js_links') and (self.b.js_links.modified(receiver, fn)
                                           or self.b.js_links.modified(callee, fn))):
            return self.reject(callee, fn, 'possible_receiver_consumer_member_modified')
        require_origin = self.relative_origin(base, fn)
        if not self.precise(require_origin) or not self.precise(callee.origin):
            return self.reject(callee, fn, 'possible_receiver_consumer_origin_missing')
        if self.b.cjs._closed_objects is None:
            self.b.cjs._closed_objects = ClosedObjectExports(self.b.cjs)
        states = self.b.cjs._closed_objects.states(path)
        if not states:
            return self.reject(callee, fn, 'possible_receiver_path_budget_or_cycle')
        origins, losses = [], set()
        for state in states:
            if state.invalid:
                return self.reject(callee, fn, 'possible_receiver_path_not_closed')
            exported = state.export_observations.get('default')
            owner = state.exports.get('default', UNKNOWN)
            if exported is not None:
                if owner.kind != 'object' or owner.identity in state.hard_blocks:
                    return self.reject(callee, fn, 'possible_receiver_export_object_replaced')
                observation = state.observed_fields.get(owner.identity, {}).get(name)
                if observation is None or observation.sequence >= exported.sequence:
                    return self.reject(callee, fn, 'possible_receiver_field_uninitialized_at_export')
                losses.update(state.block_reasons.get(owner.identity, ()))
            else:
                # 直接具名module.exports成员本身就是一次明确静态写；仍须唯一且先行。
                exported = state.export_observations.get(name)
                observation = exported
            if observation is None or exported is None:
                return self.reject(callee, fn, 'possible_receiver_static_export_field_missing')
            value = observation.value
            if (value.kind != 'instance' or value.capability != 'sequelize.instance'
                    or value.identity in state.hard_blocks or value.constructor_target not in ('sequelize', 'sequelize.Sequelize')
                    or value.constructor_model != 'e-i3.sequelize-instance'):
                return self.reject(callee, fn, 'possible_receiver_latest_rhs_not_approved_constructor')
            losses.update(state.block_reasons.get(value.identity, ()))
            chain = (value.origin, observation.rhs_origin, observation.origin, exported.origin, require_origin, callee.origin)
            if not all(self.precise(origin) for origin in chain):
                return self.reject(callee, fn, 'possible_receiver_provenance_origin_missing')
            for origin in chain:
                if origin not in origins:
                    origins.append(origin)
        if not losses:
            return None  # 已证明的闭合关系沿原绑定器；不是每个query另造一个may结果。
        reasons = tuple(sorted(losses | {'possible_receiver_identity'}))
        diagnostic('capability', origin=callee.origin, function_id=fn.id, node_id=callee.id,
                   operation='possible_receiver_relation', target=TARGET, model_id=MODEL_ID,
                   reason='possible_receiver_identity')
        return {'target': TARGET, 'model_id': MODEL_ID, 'reasons': reasons, 'provenance': tuple(origins)}
