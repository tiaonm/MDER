# 有限may集合与must保证域：来源／别名合并取并集，保证取交集；展示支撑不决定语义相等。
"""Finite may domains and must guarantees. Provenance is not semantic equality."""

from dataclasses import dataclass, field, replace
from .limits import Bounds

ANY = "*"


# 集合超限提升为ANY，保持未知而不是截断后当有限精确集合。
def cap_union(a: frozenset, b: frozenset, limit: int) -> frozenset:
    result = a | b
    return frozenset((ANY,)) if ANY in result or len(result) > limit else result


@dataclass(frozen=True)
class Atom:
    kind: str
    value: object


@dataclass(frozen=True)
class Value:
    sources: frozenset[str] = frozenset()
    constants: frozenset[Atom] | None = None
    points: frozenset[str] = frozenset()
    functions: frozenset[str] = frozenset()
    init: frozenset[str] = frozenset(("value",))
    types: frozenset[str] = frozenset()
    guarantees: frozenset[str] = frozenset()
    unknowns: frozenset[str] = frozenset()
    resumable: frozenset[str] = frozenset()
    path_depth: int = 0

    @classmethod
    def literal(cls, kind, value):
        return cls(constants=frozenset((Atom(kind, value),)), types=frozenset((kind,)))

    @classmethod
    def parameter(cls, name):
        return cls(sources=frozenset((name,)))

    @classmethod
    def unknown(cls, reason, sources=frozenset()):
        return cls(sources=cap_union(sources, frozenset((ANY,)), 64),
                   points=frozenset((ANY,)), functions=frozenset((ANY,)),
                   unknowns=frozenset((reason,)))

    @classmethod
    def missing(cls, kind):
        return cls(constants=frozenset(), init=frozenset((kind,)), types=frozenset((kind,)))

    # 常量与来源／别名／调用目标按预算扩宽，丢失精度附unknown；两路径保证必须共同成立才保留。
    def join(self, other, bounds=None):
        b = bounds or Bounds()
        constants = None if self.constants is None or other.constants is None else self.constants | other.constants
        losses = self.unknowns | other.unknowns
        if constants is not None and len(constants) > b.constants:
            constants, losses = None, losses | {"constant_widened"}
        sources = cap_union(self.sources, other.sources, b.sources)
        points = cap_union(self.points, other.points, b.points_to)
        functions = cap_union(self.functions, other.functions, b.call_targets)
        if ANY in sources and ANY not in self.sources | other.sources:
            losses |= {"sources_widened"}
        if ANY in points and ANY not in self.points | other.points:
            losses |= {"alias_widened"}
        return Value(sources, constants, points, functions, self.init | other.init,
                     self.types | other.types, self.guarantees & other.guarantees,
                     frozenset(losses), self.resumable | other.resumable,
                     max(self.path_depth, other.path_depth))

    def leq(self, other, bounds=None):
        return self.join(other, bounds) == other

    def lose(self, reason):
        return replace(self, guarantees=frozenset(), unknowns=self.unknowns | {reason})

    # 仅所有支持常量给出同一真假时返回确定值，未知或混合分支返回None。
    def truth(self, language, *, nullish=False):
        if self.constants is None or not self.constants:
            return None
        choices = set()
        for atom in self.constants:
            if nullish:
                choices.add(atom.kind in ("null", "undefined"))
            elif atom.kind in ("bool", "int", "float", "str", "null", "undefined"):
                choices.add(False if atom.kind in ("null", "undefined") else bool(atom.value))
            else:
                return None
        return next(iter(choices)) if len(choices) == 1 else None


@dataclass(frozen=True)
class HeapObject:
    fields: tuple[tuple[str, Value], ...] = ()
    unknown_field: Value | None = None
    singleton: bool = True
    escaped: bool = False
    plain: bool = True

    def read(self, key, bounds):
        own = dict(self.fields)
        values = list(own.values()) if key is None else [own.get(key, Value.missing("undefined"))]
        if self.unknown_field is not None:
            values.append(self.unknown_field)
        result = values[0] if values else Value.missing("undefined")
        for value in values[1:]:
            result = result.join(value, bounds)
        return result

    # 未知字段或字段超限并入通配并失去singleton；只有显式strong写才替换该字段。
    def write(self, key, value, bounds, *, strong=False):
        own = dict(self.fields)
        wildcard = self.unknown_field
        if key is None or (key not in own and len(own) >= bounds.fields):
            wildcard = value if wildcard is None else wildcard.join(value, bounds)
            own = {k: v.join(value, bounds) for k, v in own.items()}
            return replace(self, fields=tuple(sorted(own.items())), unknown_field=wildcard,
                           singleton=False)
        own[key] = value if strong else own.get(key, Value.missing("undefined")).join(value, bounds)
        return replace(self, fields=tuple(sorted(own.items())))

    def join(self, other, bounds):
        a, b = dict(self.fields), dict(other.fields)
        keys = sorted(set(a) | set(b))
        result = HeapObject(singleton=self.singleton and other.singleton,
                            escaped=self.escaped or other.escaped, plain=self.plain and other.plain)
        for key in keys:
            result = result.write(key, a.get(key, Value.missing("undefined")).join(
                b.get(key, Value.missing("undefined")), bounds), bounds, strong=True)
        for value in (self.unknown_field, other.unknown_field):
            if value is not None:
                result = result.write(None, value, bounds)
        return result


@dataclass(frozen=True)
class State:
    reachable: bool = False
    store: tuple[tuple[str, Value], ...] = ()
    heap: tuple[tuple[str, HeapObject], ...] = ()
    # Display support never consumes a state-publication token.
    definitions: tuple[tuple[str, frozenset[str]], ...] = field(default=(), compare=False)
    unknowns: frozenset[str] = frozenset()
    writes: frozenset[str] = frozenset()
    must_writes: frozenset[str] = frozenset()

    def get(self, key, default=None):
        return dict(self.store).get(key, default if default is not None else Value.missing("unbound"))

    # 实际赋值与参数初始化分开计写；定义引用为展示用途，弱写合并值而非覆盖。
    def put(self, key, value, definition="", *, weak=False, bounds=None):
        values, defs = dict(self.store), dict(self.definitions)
        values[key] = values[key].join(value, bounds) if weak and key in values else value
        if definition:
            defs[key] = (defs.get(key, frozenset()) | {definition}) if weak else frozenset((definition,))
        written = bool(definition) and not definition.startswith("parameter:")
        return replace(self, reachable=True, store=tuple(sorted(values.items())), definitions=tuple(sorted(defs.items())),
                       writes=self.writes | ({key} if written else set()),
                       must_writes=self.must_writes | ({key} if written and not weak else set()))

    def object(self, address, value):
        heap = dict(self.heap)
        heap[address] = value
        return replace(self, heap=tuple(sorted(heap.items())))

    # 不可达为底；may写取并、must写取交，单边堆对象合并后失去唯一性。
    def join(self, other, bounds=None):
        b = bounds or Bounds()
        if not self.reachable:
            return other
        if not other.reachable:
            return self
        left, right = dict(self.store), dict(other.store)
        values = tuple((key, left.get(key, Value.missing("unbound")).join(
            right.get(key, Value.missing("unbound")), b)) for key in sorted(set(left) | set(right)))
        lh, rh = dict(self.heap), dict(other.heap)
        heap = tuple((key, lh[key].join(rh[key], b) if key in lh and key in rh else
                      replace((lh if key in lh else rh)[key], singleton=False))
                     for key in sorted(set(lh) | set(rh)))
        ld, rd = dict(self.definitions), dict(other.definitions)
        defs = tuple((key, cap_union(ld.get(key, frozenset()), rd.get(key, frozenset()), 256))
                     for key in sorted(set(ld) | set(rd)))
        return State(True, values, heap, defs, self.unknowns | other.unknowns,
                     self.writes | other.writes, self.must_writes & other.must_writes)

    # 对选中／逃逸或全堆保守加入未知效果，不把不透明调用当无副作用。
    def havoc(self, reason, bounds=None, addresses=None):
        b = bounds or Bounds()
        selected = set(addresses) if addresses is not None else None
        heap = {}
        for key, obj in self.heap:
            if selected is None or ANY in selected or key in selected or obj.escaped:
                value = Value.unknown(reason)
                obj = replace(obj, fields=tuple((k, v.join(value, b)) for k, v in obj.fields),
                              unknown_field=value, singleton=False, escaped=True)
            heap[key] = obj
        return replace(self, heap=tuple(sorted(heap.items())), unknowns=self.unknowns | {reason})
