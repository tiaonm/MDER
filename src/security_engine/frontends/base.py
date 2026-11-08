# 解析前端只生成静态IR；精确宿主解释器门与所声明目标语法选项是两层约束。
"""Explicit frontend contract and exact interpreter gate. No target execution."""

from dataclasses import dataclass
import sys
from typing import Protocol

import engine_protocol as ep

from ..versions import PYTHON_VERSION, FRONTEND_VERSION, PYTHON_FRONTEND_ID, JAVASCRIPT_FRONTEND_ID
from ..ir.syntax import SyntaxUnit
from ..source import SourceUnit
from ..limits import Budget


# 只接指定CPython完整三段版本；版本不符时拒绝而不是换解析行为求通过。
def require_python_runtime() -> None:
    if sys.implementation.name != "cpython" or tuple(sys.version_info[:3]) != PYTHON_VERSION:
        raise ep.ProtocolError(ep.ErrorCode.VERSION_UNSUPPORTED, "$frontend.runtime", "D58 requires CPython 3.12.16")


# 语法次版本及是否包含声明文件是显式参数，不从目录名称猜目标语言。
@dataclass(frozen=True)
class Options:
    python_minor: int = 12
    include_declarations: bool = True

    # 仅支持Python3.8–3.12语法声明，布尔选项不能被普通整数代替。
    def __post_init__(self):
        if type(self.python_minor) is not int or not 8 <= self.python_minor <= 12 or type(self.include_declarations) is not bool:
            raise ep.ProtocolError(ep.ErrorCode.VERSION_UNSUPPORTED, "$frontend.options", "unsupported declared syntax")


# 静态parse接口接SourceUnit／预算／选项，不能获取任意文件系统或网络能力。
class Frontend(Protocol):
    # 协议签名只声明结果是SyntaxUnit，具体实现仍须守预算、位置及来源绑定。
    def parse(self, source: SourceUnit, budget: Budget, options: Options) -> SyntaxUnit: ...


# 按明确语言显式懒加载前端；未知语言拒绝，不回退猜测解析器。
def select(language: str) -> Frontend:
    if language == "python":
        from .python import PythonFrontend
        return PythonFrontend()
    if language == "javascript":
        from .javascript import JavaScriptFrontend
        return JavaScriptFrontend()
    raise ep.ProtocolError(ep.ErrorCode.VERSION_UNSUPPORTED, "$frontend", "language not supported")


# 返回语言对应具名前端ID和当前版本，不表示该前端已实际加载验收。
def descriptor_identity(language: str) -> tuple[str, str]:
    if language not in ("python", "javascript"):
        raise ep.ProtocolError(ep.ErrorCode.VERSION_UNSUPPORTED, "$frontend", "unknown language")
    return (PYTHON_FRONTEND_ID if language == "python" else JAVASCRIPT_FRONTEND_ID, FRONTEND_VERSION)
