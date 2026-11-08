# 源身份核对后的私有IR构造器，只使用传入SourceUnit，不自行访问文件系统或另造协议。
"""Source-checked private builder; no filesystem access or alternate protocol."""

from hashlib import sha256
from ..ir import (
    Origin, Diagnostic, Expr, Statement, Parameter, Function, SemanticUnit,
    SourcePermit, SemanticError, stable_id,
)
from ..limits import BudgetStop


# 许可、语言、原字节SHA和标准解析视图都必须一致，不能仅凭解析文本相同接受替代原件。
def require_source(source, permit: SourcePermit, language: str):
    from ...source import SourceUnit
    from ...frontends.base import require_python_runtime
    if type(source) is not SourceUnit or type(permit) is not SourcePermit:
        raise SemanticError("typed_source_and_permit_required")
    permit.require(source)
    if source.language != language or sha256(source.raw).hexdigest() != source.sha256:
        raise SemanticError("source_identity_mismatch")
    import engine_protocol as ep
    expected = ep.make_source_view(source.raw, language=language, normalize_crlf=True)
    if source.view != expected:
        raise SemanticError("source_view_identity_mismatch")
    require_python_runtime()


class Builder:
    def __init__(self, source, budget, syntax):
        self.source, self.budget, self.syntax = source, budget, syntax
        self.module_id = stable_id("module", source.path, source.sha256)
        self.current = self.module_id
        self.functions = []
        self.imports = []
        self.exports = []
        self.diagnostics = []
        self.ordinal = 0

    # 非空原文用span，零宽用anchor，无精确位置用file或derived前提，不伪造跨度。
    def origin(self, start=None, end=None, *, premises=()):
        if start is None:
            return Origin("derived" if premises else "file", self.source.path,
                          self.source.sha256, premises=tuple(premises))
        if start == end:
            anchor = self.source.anchor(start)
            return Origin("anchor", self.source.path, self.source.sha256, tuple(sorted(anchor.items())))
        span = self.source.span(start, end)
        return Origin("span", self.source.path, self.source.sha256, tuple(sorted(span.items())))

    # 每个节点累计占图预算；表达式／语句还计当前函数操作数，再生成源绑定标识。
    def node_id(self, kind, origin):
        if kind in ("x", "s"):
            self.budget.operation(self.current)
        self.budget.graph(nodes=1)
        self.ordinal += 1
        return stable_id(kind, self.source.path, self.source.sha256, self.current,
                         origin.kind, origin.coordinates, self.ordinal)

    def expr(self, kind, origin, args=(), *, name="", atom=None, labels=()):
        return Expr(self.node_id("x", origin), kind, origin, tuple(args), name, atom, tuple(labels))

    def stmt(self, kind, origin, expressions=(), targets=(), body=(), alternate=(),
             cleanup=(), handlers=(), *, name="", labels=()):
        return Statement(self.node_id("s", origin), kind, origin, tuple(expressions), tuple(targets),
                         tuple(body), tuple(alternate), tuple(cleanup), tuple(handlers), name, tuple(labels))

    def issue(self, reason, origin, detail=""):
        self.budget.diagnostic()
        self.diagnostics.append(Diagnostic(reason, origin, (self.current,), detail))

    def function_id(self, name, origin):
        fid = self.node_id("fn", origin)
        self.budget.function(fid)
        return fid

    # 模块函数也计入总体；已有诊断时把默认complete降为partial，不掩盖未支持语法。
    def finish(self, body, state="complete"):
        if len(self.functions) + 1 > self.budget.bounds.functions:
            raise BudgetStop("function_population")
        self.budget.function(self.module_id)
        module = Function(self.module_id, self.source.path, "<module>", self.source.language,
                          None, self.origin(), (), tuple(body), "module")
        if self.diagnostics and state == "complete":
            state = "partial"
        return SemanticUnit(self.source, self.module_id, (module, *tuple(self.functions)),
                            tuple(self.imports), tuple(self.exports), tuple(self.diagnostics), state, self.syntax)


# 核源路径／摘要与实际跨度／锚点，derived和file只作为相应较弱来源，不当精确值token。
def private_origin_valid(origin: Origin, source):
    if (origin.path, origin.file_sha256) != (source.path, source.sha256):
        raise SemanticError("origin_identity_mismatch")
    if origin.kind == "span":
        import engine_protocol as ep
        ep.validate_prepared_span(dict(origin.coordinates), source.prepared)
    elif origin.kind == "anchor":
        import engine_protocol as ep
        point = dict(origin.coordinates)
        ep.validate("se.diagnostic_anchor/1", point)
        ep.assert_binding(point, source.prepared.binding, job=False)
        offset = point["offset"]
        if not 0 <= offset <= len(source.raw) or source.prepared.point(offset) != (point["line"], point["column_byte"]):
            raise SemanticError("anchor_mismatch")
    elif origin.kind not in ("derived", "file"):
        raise SemanticError("origin_kind_unknown")
    return True
