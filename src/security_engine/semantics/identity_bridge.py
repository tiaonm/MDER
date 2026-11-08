# 私有求解键与公开记录身份使用封闭类型编码，避免repr或环境状态进入可追溯身份。
"""Typed private solving keys and D69 public IDs; no repr or ambient state."""

from dataclasses import fields
import math
import struct

import engine_protocol.semantic_revision1 as ep
from engine_protocol.semantic.records import canonical, digest
from security_engine.semantics.domain import Atom, Value, State, HeapObject
from security_engine.semantics.limits import Bounds
from security_engine.semantics.ir import SemanticError
from security_engine.semantics.summaries import ContextInput
from security_engine.semantics.bridge_versions import CORE_VERSION


# 区分布尔／整数／有限浮点／文本／字节及有序序列和无序集合，未支持类型拒绝编码。
def typed(value):
    """Closed, explicit identity algebra. Tuples ordered, frozensets unordered."""
    if value is None:
        return ["null"]
    if type(value) is bool:
        return ["bool", value]
    if type(value) is int:
        if value.bit_length() > 4096:
            raise SemanticError("identity_integer_bound")
        return ["int", str(value)]
    if type(value) is float:
        if not math.isfinite(value):
            raise SemanticError("identity_nonfinite")
        return ["float64", struct.pack(">d", value).hex()]
    if type(value) is str:
        return ["text", value]
    if type(value) is bytes:
        return ["bytes", value.hex()]
    if type(value) is tuple:
        return ["sequence", [typed(x) for x in value]]
    if type(value) is frozenset:
        return ["set", sorted((typed(x) for x in value), key=canonical)]
    if type(value) is Atom:
        return ["Atom", value.kind, typed(value.value)]
    if type(value) is Value:
        return ["Value", typed(value.sources), typed(value.constants), typed(value.points),
                typed(value.functions), typed(value.init), typed(value.types), typed(value.guarantees),
                typed(value.unknowns), typed(value.resumable), typed(value.path_depth)]
    if type(value) is HeapObject:
        return ["HeapObject", typed(value.fields), typed(value.unknown_field),
                value.singleton, value.escaped, value.plain]
    if type(value) is State:
        # Display-only definitions deliberately do not affect the semantic key.
        return ["State", value.reachable, typed(value.store), typed(value.heap),
                typed(value.unknowns), typed(value.writes), typed(value.must_writes)]
    if type(value) is Bounds:
        return ["Bounds", [[f.name, getattr(value, f.name)] for f in fields(Bounds)]]
    if type(value) is ContextInput:
        return ["ContextInput", value.function_id, typed(value.key),
                typed(value.arguments), typed(value.entry)]
    raise SemanticError("unsupported_identity_type")


def typed_key(*values):
    return digest(typed(tuple(values)))


# 键包含组件、成员、图epoch、模型、预算、上下文和外部身份输入，不仅凭函数名复用。
def solve_key(members, epoch, models, bounds, contexts, identity_inputs=()):
    return typed_key(CORE_VERSION, tuple(sorted(members)), epoch, tuple(sorted(models)),
                     bounds, tuple(sorted(contexts, key=lambda c: (c.function_id, c.key))),
                     identity_inputs)


# 公开最多两个槽位，但完整有序调用串和实参签名都参与摘要，overflow单独区分。
def context_key(private_context):
    if private_context == ("overflow",):
        return ["overflow"]
    if not private_context:
        return []
    # At most two public slots; preserve the complete ordered call string inside
    # the first digest and the argument signature inside the second.
    return (["calls." + typed_key(tuple(private_context[:-1]))] if len(private_context) > 1 else []) + [
        "input." + typed_key(private_context[-1])]


# 记录种子绑定任务／factset／源／单位／上下文及算法版本，私有输入以类型化摘要保留。
def record_seed(*, binding, factset_id, kind, source_ref, unit_key, context=(),
                ordinal=0, inputs=()):
    return {"binding": dict(binding), "factset_id": factset_id, "record_kind": kind,
            "source_ref": source_ref, "unit_key": unit_key, "context_key": context_key(context),
            "ordinal": ordinal, "algorithm_version": CORE_VERSION,
            "typed_input_key": typed_key(inputs)}


def record_id(**kwargs):
    return ep.canonical_record_id(record_seed(**kwargs))


def sorted_set(values):
    return sorted(values, key=canonical)
