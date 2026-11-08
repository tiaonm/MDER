# 协议／规范编码身份和预算常量集中声明；这些值原样保留，注释后的工作树尚未重新冻结。
"""Immutable B1 implementation identity; importing this module performs no I/O."""

PACKAGE_VERSION = "0.1.0-rc1"
PROTOCOL_VERSION = "1.0.0-rc1"
BASELINE_ID = "B1-D56/1"
CANONICAL_ID = "se-canonical-json/1"
SCHEMA_INDEX_SHA256 = "9abb3c14de4101580f53eb106338a17251c769402e9f87c4c6725b7ebef9b157"

# 跨Python／JavaScript协议限定安全整数域；不把Python可表示的大整数直接发给下游。
MAX_SAFE_INTEGER = 9_007_199_254_740_991
MAX_DEPTH = 32
MAX_TEXT_BYTES = 16 * 1024
MAX_CONTROL_BYTES = 1024 * 1024
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
MAX_LINE_BYTES = 64 * 1024  # Includes the one terminating LF.
MAX_PAGE_BYTES = 1024 * 1024
MAX_PAGE_RECORDS = 2000
MAX_FILES = 5000
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_SOURCE_BYTES = 100 * 1024 * 1024
MAX_NODES = 500_000
MAX_EDGES = 1_000_000
MAX_MEMBERS = 16_384
MAX_EVIDENCE_BYTES = 2 * 1024 * 1024 * 1024

# 快照绑定与作业绑定分开；只匹配内容SHA不能替代工作区／项目／尝试身份。
SNAPSHOT_KEYS = ("workspace_id", "project_id", "snapshot_id")
JOB_KEYS = SNAPSHOT_KEYS + ("run_id", "job_id", "attempt_id", "manifest_sha256")
ENABLED_TASKS = ("index",)
# 列入未来任务不代表当前已开放；此B1版本只启用index。
DEFERRED_TASKS = (
    "analyze", "build_context", "consume_model_reply", "propose_learning",
    "draft_rule", "evaluate_records",
)
NODE_KINDS = (
    "SourceFile", "Module", "Scope", "Symbol", "Literal", "CallSite",
    "Parameter", "Return", "Unknown",
)
# 索引边仅允许封闭关系，不能用未知边名偷偷承载未定义安全语义。
EDGE_RELATIONS = ("defines", "imports", "calls")
RECORD_SCHEMAS = {
    "node": "se.node_record/1", "edge": "se.edge_record/1",
    "index": "se.index_record/1", "diagnostic": "se.diagnostic_record/1",
}
