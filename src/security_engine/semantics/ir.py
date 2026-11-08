# 不可变私有语义IR与结果模型，不是公共wire DTO；精确来源、派生前提、许可与算法结果各自独立。
"""Immutable, in-memory semantic objects. None of these is a public wire DTO."""

from dataclasses import dataclass, field
from hashlib import sha256
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..source import SourceUnit

from .versions import IR_VERSION


class SemanticError(ValueError):
    """Private failure; it is deliberately not a new public error-code family."""

    def __init__(self, reason: str, detail: str = ""):
        self.reason, self.detail = reason, detail
        super().__init__(reason + (": " + detail if detail else ""))


# 长度前缀避免不同parts边界拼接混淆；这是私有标识，不替代类型化公共身份编码。
def stable_id(kind: str, *parts: object) -> str:
    h = sha256()
    for part in parts:
        raw = str(part).encode("utf-8")
        h.update(len(raw).to_bytes(8, "big"))
        h.update(raw)
    return kind + "." + h.hexdigest()


# span／anchor／file和derived前提分开表达，文件级来源不能伪装精确值跨度。
@dataclass(frozen=True)
class Origin:
    kind: str                         # span / anchor / derived / file
    path: str
    file_sha256: str
    coordinates: tuple[tuple[str, object], ...] = ()
    premises: tuple[str, ...] = ()

    def point(self, key: str, default=None):
        return dict(self.coordinates).get(key, default)


@dataclass(frozen=True)
class Diagnostic:
    reason: str
    origin: Origin
    affected: tuple[str, ...] = ()
    detail: str = ""


@dataclass(frozen=True)
class Expr:
    id: str
    kind: str
    origin: Origin
    args: tuple["Expr", ...] = ()
    name: str = ""
    atom: tuple[str, object] | None = None
    labels: tuple[str, ...] = ()


@dataclass(frozen=True)
class Handler:
    origin: Origin
    body: tuple["Statement", ...]
    name: str = ""
    test: Expr | None = None
    catch_all: bool = False


@dataclass(frozen=True)
class Statement:
    id: str
    kind: str
    origin: Origin
    expressions: tuple[Expr, ...] = ()
    targets: tuple[Expr, ...] = ()
    body: tuple["Statement", ...] = ()
    alternate: tuple["Statement", ...] = ()
    cleanup: tuple["Statement", ...] = ()
    handlers: tuple[Handler, ...] = ()
    name: str = ""
    labels: tuple[str, ...] = ()


@dataclass(frozen=True)
class Parameter:
    name: str
    kind: str                         # positional_only / positional / keyword_only / vararg / rest
    origin: Origin
    default: Expr | None = None


@dataclass(frozen=True)
class ImportSpec:
    local: str
    module: str | None
    imported: str | None
    namespace: bool
    level: int
    origin: Origin


@dataclass(frozen=True)
class ExportSpec:
    name: str
    local: str | None
    module: str | None = None


@dataclass(frozen=True)
class Function:
    id: str
    path: str
    name: str
    language: str
    parent: str | None
    origin: Origin
    parameters: tuple[Parameter, ...]
    body: tuple[Statement, ...]
    kind: str = "function"
    globals: tuple[str, ...] = ()
    nonlocals: tuple[str, ...] = ()
    unknowns: tuple[str, ...] = ()


@dataclass(frozen=True)
class SemanticUnit:
    source: "SourceUnit"
    module_id: str
    functions: tuple[Function, ...]
    imports: tuple[ImportSpec, ...]
    exports: tuple[ExportSpec, ...]
    diagnostics: tuple[Diagnostic, ...]
    processing_state: str
    syntax: str
    ir_version: str = IR_VERSION

    @property
    def binding(self):
        return self.source.prepared.binding


@dataclass(frozen=True)
class Program:
    units: tuple[SemanticUnit, ...]

    # 拒绝重复源、跨快照组合和重复函数ID，不能凭相同路径合并不同来源。
    def __post_init__(self):
        keys = [(tuple(sorted(u.binding.items())), u.source.path) for u in self.units]
        if len(set(keys)) != len(keys):
            raise SemanticError("duplicate_source")
        snapshots = {tuple(sorted(u.binding.items())) for u in self.units}
        if len(snapshots) > 1:
            raise SemanticError("scope_mismatch")
        ids = [f.id for u in self.units for f in u.functions]
        if len(ids) != len(set(ids)):
            raise SemanticError("duplicate_function")

    @property
    def functions(self) -> tuple[Function, ...]:
        return tuple(sorted((f for u in self.units for f in u.functions), key=lambda f: f.id))

    def function(self, identity: str) -> Function:
        for function in self.functions:
            if function.id == identity:
                return function
        raise SemanticError("function_unavailable", identity)


@dataclass(frozen=True)
class SourcePermit:
    """M-provided current memory permission, not operator authentication."""

    binding: tuple[tuple[str, str], ...]
    sources: frozenset[tuple[str, str, str]]
    revision: str

    # 对当前SourceUnit核快照及路径／摘要／语言和许可修订，不仅凭源内容相同给权限。
    def require(self, source: "SourceUnit") -> None:
        if (tuple(sorted(source.prepared.binding.items())) != self.binding or
                (source.path, source.sha256, source.language) not in self.sources):
            raise SemanticError("source_not_permitted")
        if not self.revision:
            raise SemanticError("permission_revision_missing")


@dataclass(frozen=True)
class EvidenceStep:
    id: str
    function_id: str
    operation: str
    origin: Origin
    parents: tuple[str, ...]
    sources: frozenset[str]
    model_refs: tuple[str, ...] = ()
    unknowns: frozenset[str] = frozenset()
    summary_refs: tuple[str, ...] = ()


# 私有函数／摘要／证据和已知总体分列，public_or_runtime_acceptance默认false，不冒称公共或运行验收。
@dataclass(frozen=True)
class PrivateResult:
    functions: tuple[object, ...]
    summaries: tuple[object, ...]
    diagnostics: tuple[Diagnostic, ...]
    evidence: tuple[EvidenceStep, ...]
    processing_state: str
    known_function_population: tuple[str, ...]
    unknown_function_files: tuple[str, ...]
    component: str = IR_VERSION
    public_or_runtime_acceptance: bool = False
