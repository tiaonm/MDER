# B2局部错误码与有界错误文本；旧B1错误只按已有同名词汇映射，不把控制异常改写成成功。
"""B2-local error vocabulary; never relabel an external control exception."""

from enum import StrEnum
from ..errors import ProtocolError as B1ProtocolError


class SemanticErrorCode(StrEnum):
    SCHEMA_INVALID = "B2_SCHEMA_INVALID"
    VERSION_UNSUPPORTED = "B2_VERSION_UNSUPPORTED"
    SCOPE_MISMATCH = "B2_SCOPE_MISMATCH"
    INPUT_UNAVAILABLE = "B2_INPUT_UNAVAILABLE"
    REFERENCE_UNAUTHORIZED = "B2_REFERENCE_UNAUTHORIZED"
    ARTIFACT_INTEGRITY = "B2_ARTIFACT_INTEGRITY"
    ARTIFACT_UNCOMMITTED = "B2_ARTIFACT_UNCOMMITTED"
    PLAN_NOT_APPROVED = "B2_PLAN_NOT_APPROVED"
    CAPABILITY_NOT_ADMITTED = "B2_CAPABILITY_NOT_ADMITTED"
    MODEL_NOT_ALLOWED = "B2_MODEL_NOT_ALLOWED"
    MODEL_WITHDRAWN = "B2_MODEL_WITHDRAWN"
    BUDGET_LIMIT = "B2_BUDGET_LIMIT"
    PROVENANCE_UNCLOSED = "B2_PROVENANCE_UNCLOSED"
    CANCELLED = "B2_CANCELLED"
    EXECUTION_UNKNOWN = "B2_EXECUTION_UNKNOWN"
    TASK_NOT_ENABLED = "B2_TASK_NOT_ENABLED"
    ORIGIN_INVALID = "B2_ORIGIN_INVALID"
    STATE_INVALID = "B2_STATE_INVALID"


class SemanticProtocolError(ValueError):
    # 固定错误词汇并限制位置／文本长度，避免异常输出无界传播。
    def __init__(self, code: SemanticErrorCode, path: str, message: str):
        self.code = SemanticErrorCode(code)
        self.path = path[:256]
        self.message = message[:256]
        super().__init__(f"{self.code}: {self.path}: {self.message}")


def fail(code: SemanticErrorCode, path: str, message: str) -> None:
    raise SemanticProtocolError(code, path, message)


# B1无对应名称时保守映射结构错误，不把旧版本材料提升为新协议已准入。
def from_b1(error: B1ProtocolError) -> SemanticProtocolError:
    name = error.code.name
    code = SemanticErrorCode.__members__.get(name, SemanticErrorCode.SCHEMA_INVALID)
    return SemanticProtocolError(code, "$legacy", "pinned B1 rejected supplied value")
