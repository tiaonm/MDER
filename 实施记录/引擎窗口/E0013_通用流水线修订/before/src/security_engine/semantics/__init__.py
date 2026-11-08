# E2A私有语义库仅导出组件身份，不能由import本包触发目标或原生解析器。
"""E2A private library. Importing this package loads no parser or target code."""

from .versions import COMPONENT_ID, COMPONENT_VERSION, IR_VERSION, FLOW_VERSION

__all__ = ("COMPONENT_ID", "COMPONENT_VERSION", "IR_VERSION", "FLOW_VERSION")
