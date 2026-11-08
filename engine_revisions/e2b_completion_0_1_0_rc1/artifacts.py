"""Actual private results -> closed B2 facts and acyclic raw-byte transport.

No filesystem, launch, approval issuance, cache, source execution or commit.
Unproved explanation transitions are explicit precision losses, never guessed.
"""

from collections import deque
from dataclasses import dataclass, replace
from hashlib import sha256
import math
import re
import struct

import engine_protocol.semantic_revision2 as ep
from engine_protocol.semantic.records import canonical, digest, checked
from engine_protocol.semantic.versions import RECORD_SCHEMAS
from engine_protocol.semantic.errors import fail, SemanticErrorCode as E
from security_engine.semantics.domain import Value, ANY, cap_union
from security_engine.semantics.ir import Origin, Expr, SemanticError, stable_id
from security_engine.semantics.identity_bridge import record_seed, typed_key, context_key, sorted_set
from security_engine.semantics.closeout import object_ref, coverage, function_counters
from security_engine.semantics.completion import excluded_blocks


def wire(schema, **fields):
    return {"schema": schema, "protocol_version": "1.1.0-rc1", **fields}


def reason(value):
    if type(value) is not str:
        raise SemanticError("private_reason_type")
    return value if re.fullmatch(r"[a-z][a-z0-9_]{0,95}", value) else "private_reason_unmapped"


def walk(function):
    """Original order, no sorting of executable statements/operands."""
    pending = list(reversed(function.body))
    while pending:
        statement = pending.pop()
        yield statement
        exprs = list(reversed((*statement.expressions, *statement.targets)))
        while exprs:
            expr = exprs.pop()
            yield expr
            exprs.extend(reversed(expr.args))
        pending.extend(reversed((*statement.body, *statement.alternate, *statement.cleanup,
                                 *(x for h in statement.handlers for x in h.body))))


def acyclic_parents(nodes):
    """Drop cyclic/missing support WITH an explicit gap, keep control graph apart."""
    keys = set(nodes)
    incoming = {k: set(v) & keys for k, v in nodes.items()}
    reverse = {k: set() for k in nodes}
    for child, parents in incoming.items():
        for parent in parents:
            reverse[parent].add(child)
    ready = deque(sorted(k for k, v in incoming.items() if not v))
    closed = set()
    while ready:
        key = ready.popleft()
        closed.add(key)
        for child in sorted(reverse[key]):
            incoming[child].discard(key)
            if not incoming[child] and child not in closed:
                ready.append(child)
    result, gaps = {}, set()
    for key, parents in nodes.items():
        result[key] = tuple(sorted(p for p in parents if p in closed and p != key))
        if key not in closed or set(parents) - set(result[key]):
            gaps.add(key)
    return result, frozenset(gaps)


@dataclass(frozen=True)
class Bundle:
    header: ep.SemanticRecord
    directory: ep.SemanticRecord
    coverage: ep.SemanticRecord
    population: ep.PopulationMaterial
    records: tuple[ep.SemanticRecord, ...]
    artifacts: tuple[tuple[ep.SemanticRecord, bytes], ...]
    object_bytes: tuple[tuple[str, bytes], ...]
    input_reader: object

    def read(self, reference, limit):
        key = ep.ref_key(reference)
        known = dict(self.object_bytes)
        if key in known:
            raw = known[key]
        else:
            raw = self.input_reader(reference, limit)
        if type(raw) is not bytes or len(raw) > limit:
            fail(E.BUDGET_LIMIT, "$reader", "bounded exact transport required")
        ep.verify_ref_bytes(reference, raw)
        return raw


class Projection:
    def __init__(self, admitted, population, program, budget):
        self.admitted, self.initial, self.program, self.budget = admitted, population, program, budget
        self.inputs = admitted.inputs
        self.m = self.inputs.material
        self.binding = dict(admitted.job["binding"])
        self.producer = dict(self.inputs.producer)
        self.entries = {e.path: e for e in admitted.source_entries}
        self.rows, self.seeds, self.mapping, self.paths, self.groups = {}, {}, {}, {}, {}
        self.ops, self.op_owner, self.op_values, self.op_parents = {}, {}, {}, {}
        self.token_refs, self.allocation_refs, self.losses = {}, {}, {}
        self.binding_targets = {}
        self.ordinal = 0
        j = admitted.job.as_dict()
        seed = wire(
                        "se.semantic_scope_seed/1", binding=self.binding, factset_id="pending",
                        source_manifest_ref=j["manifest_ref"],
                        **{k: j[k] for k in ("plan_ref", "expectation_source_refs", "implementation_ref",
                                            "budget_ref", "frontend_refs", "model_bundle_ref", "e1_factset_refs", "policy_ref")},
                        release_ref=j["capability_release_ref"])
        self.factset = "semantic." + ep.scope_seed_digest(seed)
        seed["factset_id"] = self.factset
        self.scope_seed = ep.validate(seed["schema"], seed)
        for index, fn in enumerate(program.functions):
            self.allocate("unit", fn.id, fn.path, ("unit", fn.language, fn.name, index), ordinal=index)
        for fn in program.functions:
            for pindex, param in enumerate(fn.parameters):
                key = fn.id + "/parameter/" + param.name
                self.allocate("operation", key, fn.path, ("parameter", param.name, pindex), owner=fn.id)
                self.ops[key] = Expr(key, "parameter", param.origin, name=param.name)
                self.op_owner[key] = fn.id
                self.token_refs["param:" + fn.id + ":" + param.name] = self.ref("operation", key)
            for index, op in enumerate(walk(fn)):
                if op.id not in self.ops:
                    self.allocate("operation", op.id, fn.path, ("operation", op.kind, index), owner=fn.id)
                    self.ops[op.id], self.op_owner[op.id] = op, fn.id
                if getattr(op, 'kind', None) == 'function':
                    for target in getattr(op, 'targets', ()):
                        if target.kind == 'name':
                            self.binding_targets[target.id] = (op.id, op.name)

    def allocate(self, kind, key, path, inputs, *, owner=None, context=(), ordinal=None):
        pair = kind, key
        if pair in self.mapping:
            return self.mapping[pair]
        if ordinal is None:
            ordinal = self.ordinal
            self.ordinal += 1
        source = self.entries[path].content_ref
        unit_key = self.mapping.get(("unit", owner)) if owner is not None else None
        seed = record_seed(binding=self.binding, factset_id=self.factset, kind=kind, source_ref=source,
                           unit_key=unit_key, context=context, ordinal=ordinal, inputs=inputs)
        rid = ep.canonical_record_id(seed)
        if rid in self.seeds:
            fail(E.ARTIFACT_INTEGRITY, "$projection", "duplicate canonical identity")
        self.mapping[pair], self.seeds[rid], self.paths[rid] = rid, seed, path
        return rid

    def ref(self, kind, key):
        return wire("se.semantic_record_ref/1", variant="local",
                    target={"factset_id": self.factset, "record_kind": kind,
                            "record_id": self.mapping[(kind, key)]})

    def origin(self, original, owner=None):
        entry = self.entries[original.path]
        if original.file_sha256 != entry.content_ref["object"]["sha256"]:
            fail(E.ORIGIN_INVALID, "$projection", "private source origin differs")
        if original.kind in ("span", "anchor"):
            kind = "source_span" if original.kind == "span" else "diagnostic_anchor"
            value = {"entry_ref": entry.inventory_entry_ref,
                     "span" if original.kind == "span" else "anchor": dict(original.coordinates)}
        elif original.kind == "derived" and owner is not None:
            kind = "derived"
            value = {"algorithm_ref": self.admitted.job.as_dict()["implementation_ref"],
                     "premise_refs": [self.ref("unit", owner)]}
        else:
            kind = "source_file"
            value = {"path": original.path, "content_ref": entry.content_ref}
        return wire("se.semantic_origin/1", kind=kind, value=value)

    def add(self, kind, key, origin, state="complete", losses=(), **fields):
        rid = self.mapping[(kind, key)]
        self.rows[rid] = wire(RECORD_SCHEMAS[kind], binding=self.binding, factset_id=self.factset,
                              id=rid, identity_seed=self.seeds[rid], origin=origin,
                              processing_state=state, precision_loss_refs=sorted_set(list(losses)), **fields)
        return self.ref(kind, key)

    def loss(self, key, path, code, affected=(), *, owner=None):
        identity = (key, code)
        if identity in self.losses:
            return self.losses[identity]
        rid = self.allocate("precision_loss", identity, path, ("loss", code, key), owner=owner)
        source = self.entries[path].content_ref
        origin = wire("se.semantic_origin/1", kind="source_file", value={"path": path, "content_ref": source})
        ref = self.add("precision_loss", identity, origin, "partial", reason=reason(code),
                       affected_refs=sorted_set(list(affected)), source_refs=[source],
                       counter_snapshot=[], limit_ref=self.admitted.job.as_dict()["budget_ref"])
        self.losses[identity] = ref
        return ref

    def value(self, value):
        unknown = {reason(x) for x in value.unknowns}
        def refs(items, table, code):
            if ANY in items or any(x not in table for x in items):
                unknown.add(code)
                return {"kind": "top", "reason": code}
            return {"kind": "finite", "items": sorted_set(list({digest(table[x]): table[x] for x in items}.values()))}
        sources = refs(value.sources, self.token_refs, "source_support_unavailable")
        frefs = {f.id: self.ref("unit", f.id) for f in self.program.functions}
        functions = refs(value.functions, frefs, "function_target_unknown")
        points = refs(value.points, self.allocation_refs, "allocation_target_unknown")
        constants = None
        if value.constants is None:
            # Private Top constants must stay explicitly unknown on the public
            # wire, even when other abstract domains have no precision loss.
            unknown.add("constant_value_unknown")
        if value.constants is not None:
            constants = []
            for atom in value.constants:
                if atom.kind == "null" and atom.value is None:
                    item = {"kind": "none"}
                elif atom.kind == "bool" and type(atom.value) is bool:
                    item = {"kind": "boolean", "value": atom.value}
                elif atom.kind == "int" and type(atom.value) is int:
                    item = {"kind": "number", "value": {"kind": "integer", "decimal": str(atom.value)}}
                elif atom.kind == "float" and type(atom.value) is float and math.isfinite(atom.value):
                    item = {"kind": "number", "value": {"kind": "float64", "bits": struct.pack(">d", atom.value).hex()}}
                elif atom.kind == "str" and type(atom.value) is str:
                    raw = atom.value.encode("utf-8")
                    item = {"kind": "string", "utf8_bytes": len(raw), "sha256": sha256(raw).hexdigest(),
                            "text": atom.value if self.m.policy["allow_constant_text"] else None}
                else:
                    constants = None
                    unknown.add("constant_projection_unavailable")
                    break
                constants.append(item)
            if constants is not None:
                constants = sorted_set(constants)
        if value.path_depth > self.budget.bounds.field_depth:
            unknown.add("field_path_widened")
        if value.guarantees:
            unknown.add("guarantee_projection_unproven")
        return wire("se.semantic_value/1", sources=sources, constants=constants, points_to=points,
                    function_refs=functions,
                    initialization="initialized" if value.init and value.init <= {"value", "undefined"}
                    else "uninitialized" if not value.init & {"value", "undefined"} else "maybe",
                    type_tags=sorted_set([reason(x) for x in value.types]), guarantees=[],
                    resumable="unknown" if ANY in value.resumable else "yes" if value.resumable else "no",
                    field_depth=min(value.path_depth, self.budget.bounds.field_depth),
                    unknown_reasons=sorted_set(list(unknown)))

    def project(self, result, engine):
        self.budget.poll(force=True)
        functions = {f.id: f for f in self.program.functions}
        contexts = {f: tuple(ci.key for (fid, _), ci in sorted(engine.contexts.items()) if fid == f)
                    for f in functions}
        proof_to_op = {}
        for fn in self.program.functions:
            for ctx in contexts[fn.id]:
                for param in fn.parameters:
                    proof_to_op[stable_id("proof", fn.id, ctx, "parameter:" + param.name)] = fn.id + "/parameter/" + param.name
                for key, op in tuple(self.ops.items()):
                    if self.op_owner[key] == fn.id:
                        proof_to_op[stable_id("proof", fn.id, ctx, op.id)] = key
                        if op.kind in ("object", "array", "set"):
                            self.allocation_refs[stable_id("allocation", fn.id, ctx, op.id)] = self.ref("operation", key)
        cfgs = {}
        for fr in result.functions:
            if fr.cfg is not None:
                cfgs[fr.function_id] = fr.cfg
                for block in fr.cfg.blocks:
                    op = block.operation
                    if op is not None and op.id not in self.ops:
                        self.allocate("operation", op.id, functions[fr.function_id].path,
                                      ("synthetic", op.kind, len(self.ops)), owner=fr.function_id)
                        self.ops[op.id], self.op_owner[op.id] = op, fr.function_id
        excluded = {fid: excluded_blocks(fid, result.functions, contexts[fid], self.budget)
                    for fid in functions}
        op_blocks = {}
        for fid, cfg in cfgs.items():
            for block in cfg.blocks:
                if block.operation is None:
                    continue
                pending = [block.operation, *block.operation.expressions, *block.operation.targets]
                while pending:
                    item = pending.pop()
                    op_blocks.setdefault(item.id, set()).add(block.id)
                    pending.extend(getattr(item, 'args', ()))
        for key, op in self.ops.items():
            for ctx in contexts[self.op_owner[key]]:
                proof_to_op[stable_id("proof", self.op_owner[key], ctx, op.id)] = key
        steps_by_op = {}
        for step in result.evidence:
            key = proof_to_op.get(step.id)
            if key is not None:
                steps_by_op.setdefault(key, []).append(step)
        parents = {}
        summary_gaps = set()
        for key, op in self.ops.items():
            parent_keys = set()
            for step in steps_by_op.get(key, ()):
                if step.summary_refs:
                    summary_gaps.add(key)
                for pid in step.parents:
                    parent_keys.add(proof_to_op.get(pid, "missing." + typed_key(pid)))
            parents[key] = tuple(parent_keys)
        support, broken = acyclic_parents(parents)
        initial_ref = object_ref(self.initial.document, self.producer)
        for fn in self.program.functions:
            states = [r.processing_state for r in result.functions if r.function_id == fn.id]
            state = "partial" if not states or "partial" in states else "complete"
            if fn.path in result.unknown_function_files:
                state = "partial"
            frontend = next(f for f in self.m.frontends if f["language"] == fn.language)
            self.add("unit", fn.id, self.origin(fn.origin), state,
                     source_ref=self.entries[fn.path].content_ref, language=fn.language,
                     unit_kind="module" if fn.kind == "module" else "function",
                     parent_unit_ref=self.ref("unit", fn.parent) if fn.parent in functions else None,
                     population_ref=initial_ref, frontend_ref=object_ref(frontend, self.producer))
        op_kind = {"parameter": "parameter", "literal": "constant", "name": "read", "field": "read",
                   "optional_field": "read", "assign": "assign", "declare": "assign", "assign_expr": "assign",
                   "augment": "write", "augment_expr": "write", "update": "write",
                   "call": "call", "optional_call": "call", "construct": "call", "return": "return",
                   "throw": "throw", "if": "branch", "while": "branch", "do": "branch", "for": "branch",
                   "logical": "branch", "conditional": "branch", "await": "suspend", "yield": "suspend"}
        for ordinal, (key, op) in enumerate(self.ops.items()):
            self.budget.poll()
            fid = self.op_owner[key]
            fn = functions[fid]
            observations = steps_by_op.get(key, ())
            losses = []
            if op.kind == "parameter":
                val = Value.parameter("param:" + fid + ":" + op.name)
                state = "complete" if contexts[fid] else "not_run"
            elif op.kind == "literal" and op.atom is not None:
                val = Value.literal(*op.atom)
                state = "complete" if observations else "not_run"
            else:
                deps, unknowns = frozenset(), frozenset()
                for step in observations:
                    deps = cap_union(deps, step.sources, self.budget.bounds.sources)
                    unknowns |= step.unknowns
                val = Value(sources=deps, unknowns=unknowns)
                state = "partial" if unknowns else "complete" if observations else "not_run"
            if key in broken or key in summary_gaps:
                code = "missing_summary_transition" if key in summary_gaps else "evidence_support_gap"
                losses.append(self.loss(key, fn.path, code, [self.ref("operation", key)], owner=fid))
                state = "partial"
            # A binding target is a write, not an unexecuted read. It requires
            # an actual declaration observation and a known lowered function.
            binding = self.binding_targets.get(key)
            binding_write = bool(binding and binding[1] in functions and
                                 self.op_owner[binding[0]] == fid and steps_by_op.get(binding[0]))
            if binding_write and not observations and key not in broken and key not in summary_gaps:
                val = Value(functions=frozenset((binding[1],)))
                state = 'complete'
            # Preserve every record/denominator. Only a real exhausted-worklist
            # certificate may classify an unobserved node as static bottom.
            static_bottom = bool(not observations and op_blocks.get(key) and
                                 op_blocks[key] <= excluded[fid])
            if static_bottom and key not in broken and key not in summary_gaps:
                state = 'complete'
            self.op_values[key] = val
            origin = self.origin(op.origin, fid)
            kind = op_kind.get(op.kind, "opaque")
            if binding_write:
                kind = 'write'
            if origin["kind"] in ("diagnostic_anchor", "source_file", "unlocated") and kind not in ("opaque", "suspend"):
                losses.append(self.loss(key, fn.path, "non_value_origin", [self.ref("operation", key)], owner=fid))
                kind, state = "opaque", "partial"
            operands = [self.ref("operation", x.id) for x in getattr(op, "args", getattr(op, "expressions", ()))
                        if ("operation", x.id) in self.mapping]
            self.add("operation", key, origin, state, losses, unit_ref=self.ref("unit", fid), ordinal=ordinal,
                     op=kind, operand_refs=operands, value=self.value(val),
                     premise_refs=sorted_set([self.ref("operation", x) for x in support[key]]))
        for fid, cfg in cfgs.items():
            fn = functions[fid]
            reached = {key for r in result.functions if r.function_id == fid for key, _ in r.inputs}
            for i, block in enumerate(cfg.blocks):
                self.allocate("cfg_block", block.id, fn.path, ("block", i, block.role), owner=fid)
                self.add("cfg_block", block.id, self.origin(block.operation.origin if block.operation else fn.origin, fid),
                         "complete" if block.id in reached or block.id in excluded[fid] else "not_run", unit_ref=self.ref("unit", fid),
                         ordinal=i, operation_refs=[self.ref("operation", block.operation.id)] if block.operation else [],
                         entry_kind="exceptional" if block.role in ("throw_exit", "exception_dispatch", "catch") else "normal")
            for i, edge in enumerate(cfg.edges):
                key = (fid, i)
                self.allocate("control_edge", key, fn.path, ("edge", i, edge.kind), owner=fid)
                ek = True if edge.kind == "true" else False if edge.kind == "false" else (
                    "exception" if edge.kind in ("exception", "throw", "unhandled", "handler") else "normal")
                self.add("control_edge", key, self.origin(fn.origin, fid),
                         "complete" if edge.source in reached or edge.source in excluded[fid] else "not_run",
                         from_block_ref=self.ref("cfg_block", edge.source), to_block_ref=self.ref("cfg_block", edge.target),
                         edge_kind=ek, condition_ref=None)
            if excluded[fid]:
                key = ('reachability', fid)
                self.allocate('diagnostic', key, fn.path, ('abstract_bottom', tuple(sorted(excluded[fid]))), owner=fid)
                self.add('diagnostic', key, self.origin(fn.origin), 'complete',
                         code='abstract_unreachable_classified', severity='info',
                         message='Completed fixed-point classification across all actual contexts; '
                                 + str(len(excluded[fid])) + ' bottom blocks retained. Static classification is not runtime execution.',
                         affected_refs=sorted_set([self.ref('cfg_block', x) for x in excluded[fid]]), stop_reason=None)
        # One group per final real call-SCC; member refs are units, not a cycle
        # of summary hashes. Started/completed counters come from the same ledger.
        for gi, group in enumerate(engine.graph.sccs()):
            if not group:
                continue
            path = functions[group[0]].path
            self.allocate("solve_group", gi, path, ("group", gi, tuple(sorted(group))))
            self.add("solve_group", gi, self.origin(functions[group[0]].origin), result.processing_state,
                     member_refs=sorted_set([self.ref("unit", f) for f in group]),
                     input_key=typed_key(tuple(sorted(group)), self.admitted.identity_inputs),
                     source_refs=sorted_set(list({digest(self.entries[functions[f].path].content_ref):
                                                 self.entries[functions[f].path].content_ref for f in group}.values())),
                     external_summary_refs=[], implementation_ref=self.admitted.job.as_dict()["implementation_ref"],
                     model_bundle_ref=self.admitted.job.as_dict()["model_bundle_ref"],
                     budget_ref=self.admitted.job.as_dict()["budget_ref"],
                     rounds_started=max(self.budget.started_rounds[f] for f in group),
                     rounds_completed=min(self.budget.completed_rounds[f] for f in group))
            for f in group:
                self.groups[f] = gi
        for si, summary in enumerate(result.summaries):
            fid, ctx = summary.function_id, summary.context
            fn, key = functions[fid], (fid, ctx)
            self.allocate("summary", key, fn.path, ("summary", si, summary.value, summary.solve_key),
                          owner=fid, context=ctx)
            effect_refs = []
            # Return/throw effects are actual summary observations. Heap/capture
            # writes lack public cell objects: retain an explicit unknown effect.
            effects = [("return", summary.value)] if summary.returns_normally else []
            if summary.may_throw:
                effects.append(("throw", Value.unknown("possible_exception")))
            if summary.normal_effects or summary.normal_heap or summary.throw_effects or summary.throw_heap:
                effects.append(("unknown", Value.unknown("heap_or_capture_projection_gap")))
            for ei, (kind, value) in enumerate(effects):
                ek = (key, ei)
                self.allocate("effect", ek, fn.path, ("effect", si, ei, kind, value), owner=fid, context=ctx)
                effect_refs.append(self.add("effect", ek, self.origin(fn.origin), summary.processing_state,
                                            effect_kind=kind, target_ref=self.ref("unit", fid), model_ref=None,
                                            value=self.value(value), precondition_refs=[], premise_refs=[]))
            self.add("summary", key, self.origin(fn.origin), summary.processing_state,
                     unit_ref=self.ref("unit", fid), context_key=context_key(ctx),
                     solve_group_ref=self.ref("solve_group", self.groups[fid]), value=self.value(summary.value),
                     effect_refs=sorted_set(effect_refs), must_overwrite_refs=[], may_throw=summary.may_throw,
                     returns_normally=summary.returns_normally, premise_refs=[],
                     counter_snapshot=function_counters(self.budget, fid))
        summary_notes = {s.solve_key + ":" + s.function_id: self.ref("summary", (s.function_id, s.context))
                         for s in result.summaries}
        for key, observations in steps_by_op.items():
            if self.ops[key].kind not in ("call", "optional_call", "construct"):
                continue
            fid, path = self.op_owner[key], functions[self.op_owner[key]].path
            notes = {n for s in observations for n in s.summary_refs}
            targets = {digest(summary_notes[n]): summary_notes[n] for n in notes if n in summary_notes}
            unknown = (not targets or any(s.unknowns for s in observations) or
                       any(n not in summary_notes for n in notes))
            if len(targets) + int(unknown) > self.budget.bounds.call_targets:
                unknown = True
                targets = dict(sorted(targets.items())[:self.budget.bounds.call_targets - 1])
            target_refs = sorted_set(list(targets.values()))
            if unknown:
                # A precision-loss target is an explicit UnknownCallee slot, NOT
                # a made-up function or an extra 129th target.
                target_refs.append(self.loss(("callee", key), path, "unknown_callee",
                                             [self.ref("operation", key)], owner=fid))
            for ti, target in enumerate(target_refs):
                dk = ("call", key, ti)
                self.allocate("dependency", dk, path, ("call_target", key, ti), owner=fid)
                self.add("dependency", dk, self.origin(self.ops[key].origin, fid), "partial",
                         from_ref=self.ref("operation", key), to_ref=target, relation="call_target",
                         certainty="unresolved" if unknown else "candidate", premise_refs=[],
                         model_refs=[], summary_transition=None)
        # Actual value-support edges, never exact claims inferred from names.
        for key, ps in support.items():
            fid = self.op_owner[key]
            for pi, parent in enumerate(ps):
                dk = (key, pi)
                self.allocate("dependency", dk, functions[fid].path, ("depends", key, pi), owner=fid)
                self.add("dependency", dk, self.origin(self.ops[key].origin, fid),
                         self.rows[self.mapping[("operation", key)]]["processing_state"],
                         from_ref=self.ref("operation", key), to_ref=self.ref("operation", parent),
                         relation="value_may_depend", certainty="candidate", premise_refs=[], model_refs=[],
                         summary_transition=None)
        for i, diagnostic in enumerate(result.diagnostics):
            path = diagnostic.origin.path
            self.allocate("diagnostic", i, path, ("diagnostic", i, diagnostic.reason))
            self.add("diagnostic", i, self.origin(diagnostic.origin), "partial",
                     code=reason(diagnostic.reason), severity="warning", message=diagnostic.detail or diagnostic.reason,
                     affected_refs=sorted_set([self.ref("unit", f) for f in diagnostic.affected if f in functions]),
                     stop_reason=None)
        self.witnesses(support, summary_gaps | set(broken), functions)
        return self.finish_population(result)

    def witnesses(self, support, gaps, functions):
        """Actual finite support paths; no inferred bool(summary_refs) expansion."""
        for destination, op in self.ops.items():
            if op.kind != "return":
                continue
            value = self.op_values[destination]
            fid = self.op_owner[destination]
            for token in sorted(value.sources - {ANY}):
                source = self.token_refs.get(token)
                if source is None:
                    continue
                key = (destination, token)
                self.allocate("witness_query", key, functions[fid].path, ("query", destination, token), owner=fid)
                query = self.add("witness_query", key, self.origin(op.origin, fid), "partial",
                                 source_token_ref=source, destination_ref=self.ref("operation", destination),
                                 max_paths=self.budget.bounds.witness_paths,
                                 max_steps=self.budget.bounds.witness_steps,
                                 max_summary_depth=self.budget.bounds.explanation_depth)
                queue, paths = deque([(destination, (destination,))]), []
                while queue and len(paths) < self.budget.bounds.witness_paths:
                    self.budget.poll()
                    current, chain = queue.popleft()
                    self.budget.queue(len(queue))
                    ref = self.ref("operation", current)
                    if ref == source or not support[current] or len(chain) >= self.budget.bounds.witness_steps:
                        paths.append(chain)
                        continue
                    for parent in support[current]:
                        if parent not in chain:
                            queue.append((parent, (*chain, parent)))
                all_supported = bool(paths) and not queue
                for i, path in enumerate(paths):
                    pk = (key, i)
                    self.allocate("witness_path", pk, functions[fid].path, ("path", key, i, tuple(reversed(path))), owner=fid)
                    missing = any(k in gaps for k in path)
                    complete = (self.ref("operation", path[-1]) == source and not missing and all(
                        ep.source_support_complete(self.rows[self.mapping[("operation", k)]], source) for k in path))
                    all_supported = all_supported and complete
                    losses = [] if complete else [self.loss(pk, functions[fid].path,
                                                            "unexpanded_static_support", [query], owner=fid)]
                    self.add("witness_path", pk, self.origin(op.origin, fid), "complete" if complete else "partial",
                             losses, query_ref=query, step_refs=[self.ref("operation", k) for k in reversed(path)],
                             transition_refs=[], summary_expansions=[], gap_refs=sorted_set(losses),
                             complete_source_support=complete, relation="static_possible_relation",
                             runtime_trace=False, security_confirmation=False)
                if all_supported:
                    self.rows[self.mapping[('witness_query', key)]]['processing_state'] = 'complete'
                else:
                    loss = self.loss(('query', key), functions[fid].path,
                                     'witness_search_incomplete', [query], owner=fid)
                    self.rows[self.mapping[('witness_query', key)]]['precision_loss_refs'] = [loss]

    def finish_population(self, result):
        rows = list(self.rows.values())
        refs = sorted_set([wire("se.semantic_record_ref/1", variant="local",
                                target={"factset_id": self.factset, "record_kind": r["identity_seed"]["record_kind"],
                                        "record_id": r["id"]}) for r in rows])
        previous = [self.initial.document]
        final = None
        for i in range(0, max(1, len(refs)), 5000):
            batch = refs[i:i + 5000]
            prior = previous[-1]
            final = ep.validate("se.semantic_population_revision/1",
                                wire("se.semantic_population_revision/1", binding=self.binding,
                                     id="population." + typed_key(self.factset, i),
                                     factset_id=self.factset, revision=prior["revision"] + 1,
                                     previous_revision_ref=object_ref(prior, self.producer),
                                     source_inventory_ref=self.m.manifest.as_dict()["source_inventory_ref"],
                                     entries_ref=self.m.manifest.as_dict()["source_inventory_ref"],
                                     parent_population_ref=object_ref(self.initial.document, self.producer),
                                     added_record_refs=batch,
                                     unresolved_source_refs=sorted_set([self.entries[p].content_ref for p in result.unknown_function_files])))
            previous.append(final)
        pref = object_ref(final, self.producer)
        for row in rows:
            if row["schema"] == RECORD_SCHEMAS["unit"]:
                row["population_ref"] = pref
        semantic_units = {u.source.path: u for u in self.program.units}
        units = [ep.PopulationUnit("files", e.path, e.path,
                                  semantic_units[e.path].processing_state if e.path in semantic_units else "not_run",
                                  e.path in result.unknown_function_files, None) for e in self.admitted.source_entries]
        selectors = {"unit": ("functions",), "cfg_block": ("cfg_blocks",), "summary": ("contexts",),
                     "witness_query": ("witness_queries",)}
        for row in rows:
            kind = row["identity_seed"]["record_kind"]
            dims = list(selectors.get(kind, ()))
            if kind == "operation":
                dims.append("operations")
                if row["op"] == "call":
                    dims.append("call_sites")
                if row["op"] in ("opaque", "suspend"):
                    dims.append("regions")
            if kind == "effect" and row["model_ref"] is not None:
                dims.append("model_sites")
            units.extend(ep.PopulationUnit(d, row["id"], self.paths[row["id"]], row["processing_state"],
                                           row["processing_state"] != "complete", row["id"]) for d in dims)
        material = replace(self.initial, document=final, previous_documents=tuple(previous[:-1]), units=tuple(units),
                           source_bytes=tuple((u.source.path, u.source.raw) for u in self.program.units))
        state = "partial" if result.processing_state != "complete" or any(u.processing_state != "complete" for u in units) else "complete"
        cov = coverage(material, factset_id=self.factset, producer=self.producer, state=state,
                       losses=sorted_set(list(self.losses.values())))
        facts = tuple(ep.validate(r["schema"], r) for r in rows)
        ep.validate_coverage(cov, population=material, records=facts)
        return material, cov, facts


def package(admitted, projection, population, cov, records):
    """Page every real fact; reserve actual output bytes before M-owned writes."""
    inputs, m = admitted.inputs, admitted.inputs.material
    binding, producer = dict(admitted.job["binding"]), dict(inputs.producer)
    artifacts, objects, members = [], {}, []
    caps = m.budget.as_dict()["transport_caps"]

    def stage(path, record, *, kind):
        raw = canonical(record.as_dict())
        ref = ep.make_artifact_ref(binding=binding, kind=kind, relative_path=path, data=raw,
                                   artifact_schema=record.schema_id, producer=producer)
        artifacts.append((ref, raw))
        objects[ep.ref_key(ep.wrap_ref(ref))] = raw
        objects[ep.ref_key(object_ref(record, producer))] = raw
        return ep.wrap_ref(ref)

    stage("meta/scope-seed.json", projection.scope_seed, kind="scope_seed")
    for i, doc in enumerate(population.previous_documents + (population.document,)):
        stage("meta/population-" + str(i) + ".json", doc, kind="population")
    stage("meta/coverage.json", cov, kind="coverage")
    by_kind = {}
    for record in records:
        by_kind.setdefault(record["identity_seed"]["record_kind"], []).append(record)
    for kind in sorted(by_kind):
        ordered = sorted(by_kind[kind], key=lambda r: r["id"].encode("utf-8"))
        pages, pending = [], []
        size = 0
        for record in ordered:
            n = len(canonical(record.as_dict())) + 1
            if n > caps["line_bytes_including_lf"]:
                fail(E.BUDGET_LIMIT, "$page", "line too large; no truncation")
            if pending and (len(pending) >= caps["page_records"] or size + n > caps["page_bytes"]):
                pages.append(tuple(pending))
                pending, size = [], 0
            pending.append(record)
            size += n
        if pending:
            pages.append(tuple(pending))
        for pi, page in enumerate(pages):
            raw = ep.encode_page(page, max_bytes=caps["page_bytes"])
            path = "facts/" + kind + "-" + str(pi).zfill(5) + ".jsonl"
            ref = ep.make_artifact_ref(binding=binding, kind=kind, relative_path=path, data=raw,
                                       artifact_schema=RECORD_SCHEMAS[kind], producer=producer)
            artifacts.append((ref, raw))
            objects[ep.ref_key(ep.wrap_ref(ref))] = raw
            members.append(wire("se.semantic_directory_member/1", relative_path=path, record_kind=kind,
                                artifact_schema=RECORD_SCHEMAS[kind], bytes=len(raw), sha256=sha256(raw).hexdigest(),
                                records=len(page), first_id=page[0]["id"], last_id=page[-1]["id"],
                                producer=producer, encoding="canonical_jsonl"))
    members.sort(key=lambda r: r["relative_path"].encode("utf-8"))
    directory = ep.validate("se.semantic_directory_index/1",
                            wire("se.semantic_directory_index/1", binding=binding, id="directory." + projection.factset,
                                 factset_id=projection.factset, member_count=len(members), members=members,
                                 evidence_bytes=sum(r["bytes"] for r in members)))
    directory_ref = stage("meta/directory.json", directory, kind="directory")
    j = admitted.job.as_dict()
    header = ep.validate("se.semantic_factset_header/1",
                         wire("se.semantic_factset_header/1", binding=binding, id=projection.factset,
                              factset_id=projection.factset, source_manifest_ref=j["manifest_ref"],
                              **{k: j[k] for k in ("plan_ref", "expectation_source_refs", "implementation_ref",
                                                  "budget_ref", "frontend_refs", "model_bundle_ref", "e1_factset_refs")},
                              scope_seed_ref=object_ref(projection.scope_seed, producer),
                              population_ref=object_ref(population.document, producer),
                              coverage_ref=object_ref(cov, producer), directory_ref=directory_ref,
                              processing_state=cov["processing_state"], static_only=True, stop_reason=None))
    stage("meta/header.json", header, kind="header")
    if len(artifacts) + 2 > caps["members"] or sum(len(raw) for _, raw in artifacts) + 2_097_152 > caps["evidence_bytes"]:
        fail(E.BUDGET_LIMIT, "$output", "whole output reservation including closeout")
    result = Bundle(header, directory, cov, population, records, tuple(artifacts),
                    tuple(sorted(objects.items())), inputs.reader)
    # Verify through actual public API before handing any candidate root to M.
    from security_engine.semantics.boundary import current_context
    ep.verify_semantic_bundle(header, directory=directory, reader=result.read, manifest=m.manifest,
                              populations=population, coverage=cov, context=current_context(inputs), grants=m.grants)
    return result
