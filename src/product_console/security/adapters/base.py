# 稳定重导出适配器契约类型；实现注册及执行职责不由此模块承担。
"""Stable extension imports; implementations must register with EngineRegistry."""
from ..contracts import EngineAdapter, EngineDescriptor, ExecutionBackend

__all__ = ["EngineAdapter", "EngineDescriptor", "ExecutionBackend"]
