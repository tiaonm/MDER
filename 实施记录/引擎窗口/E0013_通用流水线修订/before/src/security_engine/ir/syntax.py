# 私有静态索引IR只保存身份、作用域和偏移；公共证据必须由当前SourceUnit重新生成。
"""Private syntax/index facts contain offsets, never a serialized alternate wire."""

from dataclasses import dataclass, replace
from typing import TYPE_CHECKING
import hashlib

import engine_protocol as ep

from ..versions import IR_VERSION

if TYPE_CHECKING:
    from ..source import SourceUnit


# 私有ID由规范JSON输入摘要决定，包含kind前缀，避免普通字符串拼接产生歧义。
def identity(kind: str, *parts) -> str:
    return kind + "." + hashlib.sha256(ep.canonical_bytes(list(parts))).hexdigest()


# 单个语法节点，可只有文件级身份而无精确范围；未知位置不能补造行号。
@dataclass(frozen=True)
class Item:
    id: str
    kind: str
    name: str | None
    scope: str | None
    start: int | None
    end: int | None
    role: str = ""


# 词法作用域保留父级、global／nonlocal和动态标记，不等于运行时栈。
@dataclass(frozen=True)
class Scope:
    id: str
    parent: str | None
    kind: str
    globals: tuple[str, ...] = ()
    nonlocals: tuple[str, ...] = ()
    dynamic: bool = False


# 声明名称与所属作用域及不确定性分开，避免同名变量自动等价。
@dataclass(frozen=True)
class Binding:
    node: str
    name: str
    scope: str
    role: str
    target_scope: str | None = None
    uncertain: bool = False


# 保留模块、别名、相对层级和动态性质；识别import语句不执行依赖。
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


# 导出可指本地或重导出来源，uncertain明确阻止猜成唯一绑定。
@dataclass(frozen=True)
class Export:
    name: str
    local: str | None
    source: str | None = None
    imported: str | None = None
    uncertain: bool = False


# 调用点与可识别的名字链分开；callee为None表示未解析，不是“无调用”。
@dataclass(frozen=True)
class Call:
    node: str
    scope: str
    callee: tuple[str, ...] | None


# 缺口／诊断可带范围或锚点，错误说明不复制整段目标文本。
@dataclass(frozen=True)
class Issue:
    code: str
    phase: str
    message: str
    start: int | None = None
    end: int | None = None
    anchor: int | None = None
    severity: str = "warning"


# 一次来源及前端生成的不可变语法单元，索引不是另一套wire协议。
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

    # 缓存只可复用于同路径／SHA／语言的原内容，公共位置由新SourceUnit重算，防跨快照搬旧绑定。
    def rebind(self, source: "SourceUnit") -> "SyntaxUnit":
        if (self.source.path, self.source.sha256, self.source.language) != (source.path, source.sha256, source.language):
            raise ep.ProtocolError(ep.ErrorCode.ARTIFACT_INTEGRITY, "$cache", "cannot rebind changed source")
        # Offsets are byte-intrinsic; all public spans are rebuilt from NEW SourceUnit.
        return replace(self, source=source)


# 集中建节点、作用域及调用记录，在创建时计预算，最终冻结为tuple。
class Builder:
    # 先创建文件／模块／根作用域，后续符号都在这次来源内建立身份。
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

    # 名字有长度上限，已有范围先核真实源位置；私有ID带来源SHA及稳定构建序号。
    def item(self, kind: str, name: str | None, scope: str | None,
             start: int | None, end: int | None, role: str = "") -> str:
        if name is not None and (not name or len(name) > 512):
            from ..limits import Interrupted
            raise Interrupted("name_length")
        if start is not None:
            self.source.span(start, end)
        self.budget.node()
        key = identity("n", self.source.path, self.source.sha256, kind, role,
                       scope, name, start, end, len(self.items))
        self.items.append(Item(key, kind, name, scope, start, end, role))
        return key

    # 作用域本身也是已计量节点，同时在scope表中保存父关系。
    def scope(self, parent: str | None, kind: str, start: int | None,
              end: int | None, name: str | None = None) -> str:
        key = self.item("Scope", name, parent, start, end, kind)
        self.scopes[key] = Scope(key, parent, kind)
        return key

    # 合并global或nonlocal名称为去重排序tuple，不原地修改冻结Scope。
    def directive(self, scope: str, names: list[str], *, global_: bool) -> None:
        value = self.scopes[scope]
        field = "globals" if global_ else "nonlocals"
        self.scopes[scope] = replace(value, **{field: tuple(sorted(set(getattr(value, field)) | set(names)))})

    # 此处taint表示词法作用域动态不确定性，不是用户输入污点结论。
    def taint(self, scope: str) -> None:
        while self.scopes[scope].kind not in ("function", "lambda", "module") and self.scopes[scope].parent is not None:
            scope = self.scopes[scope].parent
        self.scopes[scope] = replace(self.scopes[scope], dynamic=True)

    # 参数和普通符号节点区分记录，并显式保留target_scope及uncertain。
    def bind(self, name: str, scope: str, role: str, start: int, end: int, *,
             target_scope: str | None = None, uncertain: bool = False, parameter: bool = False) -> str:
        node = self.item("Parameter" if parameter else "Symbol", name, scope, start, end, role)
        self.bindings.append(Binding(node, name, scope, role, target_scope, uncertain))
        return node

    # 调用点先作节点计量，再关联callee名字链；并未证明实际执行可达。
    def call(self, scope: str, start: int, end: int, callee: tuple[str, ...] | None) -> str:
        node = self.item("CallSite", None, scope, start, end, "call")
        self.calls.append(Call(node, scope, callee))
        return node

    # 把内部可变收集器转为不可变SyntaxUnit，保留parse_state、声明属性及导出。
    def finish(self, *, state: str = "complete", declaration: bool = False) -> SyntaxUnit:
        return SyntaxUnit(
            self.source, self.frontend_id, self.frontend_version, self.syntax,
            tuple(self.items), tuple(self.scopes.values()), tuple(self.bindings),
            tuple(self.imports), tuple(self.calls), tuple(self.issues), state, declaration,
            exports=tuple(self.exports),
        )
