"""私有、只读的跨文件源码范围与静态模块索引；不是新wire或Job授权入口。"""
from .static import SourceScope, StaticModules

__all__ = ['SourceScope', 'StaticModules']
