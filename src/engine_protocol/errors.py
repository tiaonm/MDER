# 公共错误仅含代码、结构路径和安全说明；不得把源码内容或秘密值拼进错误消息。
"""Errors contain codes and structural paths, never a copy of source/secret values."""

from enum import StrEnum
from typing import NoReturn


# 缺输入、未提交、无授权、预算及执行未知分别编码，不能一律转成“未发现”。
class ErrorCode(StrEnum):
    SCHEMA_INVALID = "SCHEMA_INVALID"
    VERSION_UNSUPPORTED = "VERSION_UNSUPPORTED"
    REFERENCE_UNAUTHORIZED = "REFERENCE_UNAUTHORIZED"
    SCOPE_MISMATCH = "SCOPE_MISMATCH"
    INPUT_UNAVAILABLE = "INPUT_UNAVAILABLE"
    INPUT_ENCODING_UNSUPPORTED = "INPUT_ENCODING_UNSUPPORTED"
    POSITION_INVALID = "POSITION_INVALID"
    ARTIFACT_INTEGRITY = "ARTIFACT_INTEGRITY"
    ARTIFACT_UNCOMMITTED = "ARTIFACT_UNCOMMITTED"
    TASK_NOT_ENABLED = "TASK_NOT_ENABLED"
    CAPABILITY_NOT_ADMITTED = "CAPABILITY_NOT_ADMITTED"
    PARSE_ERROR = "PARSE_ERROR"
    BUDGET_LIMIT = "BUDGET_LIMIT"
    CANCELLED = "CANCELLED"
    EXECUTION_UNKNOWN = "EXECUTION_UNKNOWN"


# 确定类型的协议异常；调用方可按code处理，无需解析错误字符串。
class ProtocolError(ValueError):
    # 构造时校验枚举，结构path只用于定位字段，不是授权可访问的文件路径。
    def __init__(self, code: ErrorCode, path: str, message: str):
        self.code = ErrorCode(code)
        self.path = path
        self.message = message
        super().__init__(f"{self.code.value} at {path}: {message}")


# 统一无返回的拒绝出口，避免校验失败后继续消费后续记录。
def fail(code: ErrorCode, path: str, message: str) -> NoReturn:
    raise ProtocolError(code, path, message)
