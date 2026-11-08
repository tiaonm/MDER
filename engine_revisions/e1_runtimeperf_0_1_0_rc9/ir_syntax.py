"""Private syntax/index facts contain offsets, never a serialized alternate wire."""

from dataclasses import dataclass, replace
from typing import TYPE_CHECKING
import hashlib

import engine_protocol as ep

from ..versions import IR_VERSION

if TYPE_CHECKING:
    from ..source import SourceUnit


def identity(kind: str, *parts) -> str:
    return kind + "." + hashlib.sha256(ep.canonical_bytes(list(parts))).hexdigest()


@dataclass(frozen=True)
class Item:
    id: str
    kind: str
    name: str | None
    scope: str | None
    start: int | None
    end: int | None
    role: str = ""


@dataclass(frozen=True)
class Scope:
    id: str
    parent: str | None
    kind: str
    globals: tuple[str, ...] = ()
    nonlocals: tuple[str, ...] = ()
    dynamic: bool = False


@dataclass(frozen=True)
class Binding:
    node: str
    name: str
    scope: str
    role: str
    target_scope: str | None = None
    uncertain: bool = False


@dataclass(frozen=True)
class Import:
    node: str
    scope: str
    module: str | None
    imported: str | None
    alias: str | None
    level: int = 0
    namespace: bool = False
    dynamic: bool = False
    source_kind: str = "python_import"
    bound_prefix: tuple[str, ...] = ()


@dataclass(frozen=True)
class Export:
    name: str
    local: str | None
    source: str | None = None
    imported: str | None = None
    uncertain: bool = False


@dataclass(frozen=True)
class Call:
    node: str
    scope: str
    callee: tuple[str, ...] | None


@dataclass(frozen=True)
class Issue:
    code: str
    phase: str
    message: str
    start: int | None = None
    end: int | None = None
    anchor: int | None = None
    severity: str = "warning"


@dataclass(frozen=True)
class SyntaxUnit:
    source: "SourceUnit"
    frontend_id: str
    frontend_version: str
    syntax: str
    items: tuple[Item, ...]
    scopes: tuple[Scope, ...]
    bindings: tuple[Binding, ...]
    imports: tuple[Import, ...]
    calls: tuple[Call, ...]
    issues: tuple[Issue, ...]
    parse_state: str = "complete"
    declaration: bool = False
    ir_version: str = IR_VERSION
    exports: tuple[Export, ...] = ()

    def rebind(self, source: "SourceUnit") -> "SyntaxUnit":
        if (self.source.path, self.source.sha256, self.source.language) != (source.path, source.sha256, source.language):
            raise ep.ProtocolError(ep.ErrorCode.ARTIFACT_INTEGRITY, "$cache", "cannot rebind changed source")
        # Offsets are byte-intrinsic; all public spans are rebuilt from NEW SourceUnit.
        return replace(self, source=source)


class Builder:
    def __init__(self, source, budget, frontend_id: str, frontend_version: str, syntax: str):
        self.source, self.budget = source, budget
        self.frontend_id, self.frontend_version, self.syntax = frontend_id, frontend_version, syntax
        self.items: list[Item] = []
        self.scopes: dict[str, Scope] = {}
        self.bindings: list[Binding] = []
        self.imports: list[Import] = []
        self.calls: list[Call] = []
        self.issues: list[Issue] = []
        self.exports: list[Export] = []
        self.file = self.item("SourceFile", None, None, None, None, "file")
        self.module = self.item("Module", identity("module", source.path), None, None, None, "module")
        self.root = self.scope(None, "module", None, None)

    def item(self, kind: str, name: str | None, scope: str | None,
             start: int | None, end: int | None, role: str = "") -> str:
        if name is not None and (not name or len(name) > 512):
            from ..limits import Interrupted
            raise Interrupted("name_length")
        if start is not None:
            # This stage retains private offsets only. Do not construct, encode,
            # freeze and discard a public wire span for every private IR item.
            # Projection later constructs the real span, with full B1 checks.
            self.source._interval(start, end)
        self.budget.node()
        key = identity("n", self.source.path, self.source.sha256, kind, role,
                       scope, name, start, end, len(self.items))
        self.items.append(Item(key, kind, name, scope, start, end, role))
        return key

    def scope(self, parent: str | None, kind: str, start: int | None,
              end: int | None, name: str | None = None) -> str:
        key = self.item("Scope", name, parent, start, end, kind)
        self.scopes[key] = Scope(key, parent, kind)
        return key

    def directive(self, scope: str, names: list[str], *, global_: bool) -> None:
        value = self.scopes[scope]
        field = "globals" if global_ else "nonlocals"
        self.scopes[scope] = replace(value, **{field: tuple(sorted(set(getattr(value, field)) | set(names)))})

    def taint(self, scope: str) -> None:
        while self.scopes[scope].kind not in ("function", "lambda", "module") and self.scopes[scope].parent is not None:
            scope = self.scopes[scope].parent
        self.scopes[scope] = replace(self.scopes[scope], dynamic=True)

    def bind(self, name: str, scope: str, role: str, start: int, end: int, *,
             target_scope: str | None = None, uncertain: bool = False, parameter: bool = False) -> str:
        node = self.item("Parameter" if parameter else "Symbol", name, scope, start, end, role)
        self.bindings.append(Binding(node, name, scope, role, target_scope, uncertain))
        return node

    def call(self, scope: str, start: int, end: int, callee: tuple[str, ...] | None) -> str:
        node = self.item("CallSite", None, scope, start, end, "call")
        self.calls.append(Call(node, scope, callee))
        return node

    def finish(self, *, state: str = "complete", declaration: bool = False) -> SyntaxUnit:
        return SyntaxUnit(
            self.source, self.frontend_id, self.frontend_version, self.syntax,
            tuple(self.items), tuple(self.scopes.values()), tuple(self.bindings),
            tuple(self.imports), tuple(self.calls), tuple(self.issues), state, declaration,
            exports=tuple(self.exports),
        )
