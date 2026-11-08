# E1包入口仅导出身份，不因import加载原生解析器、读取schema或触碰目标。
"""Pure E1 package identity. No target, native-parser, schema or filesystem reads."""

from .versions import ENGINE_ID, ENGINE_VERSION

__version__ = ENGINE_VERSION
__all__ = ("ENGINE_ID", "ENGINE_VERSION")
