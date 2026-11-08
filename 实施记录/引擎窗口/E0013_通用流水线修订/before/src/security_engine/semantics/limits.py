# 语义阶段累计预算；算法计数／期限和取消可在此核，宿主内存、原生OS终止与退出仍属管理端职责。
"""D62 cumulative accounting. Host memory, native deadlines and exit remain M's."""

from dataclasses import dataclass, fields
from collections import defaultdict
import time

from .ir import SemanticError


class BudgetStop(SemanticError):
    pass


@dataclass(frozen=True)
class Bounds:
    state_publications: int = 64
    recursive_started_rounds: int = 8
    explanation_depth: int = 5
    call_string: int = 2
    contexts: int = 8
    constants: int = 8
    points_to: int = 16
    sources: int = 64
    fields: int = 32
    field_depth: int = 3
    call_targets: int = 128
    blocks_per_function: int = 4096
    operations_per_function: int = 16384
    functions: int = 10000
    pending: int = 100000
    transfers: int = 1000000
    nodes: int = 500000
    edges: int = 1000000
    files: int = 5000
    file_bytes: int = 2097152
    inventory_bytes: int = 104857600
    parse_work_bytes: int = 104857600
    diagnostics: int = 10000
    witness_paths: int = 8
    witness_steps: int = 256
    traversal_depth: int = 256
    wall_ms: int = 1200000
    file_ms: int = 5000
    poll_ms: int = 100
    poll_items: int = 1000

    # 只允许正整数且不能超过固定默认上限，至少保留一个精确上下文和一个overflow上下文。
    def __post_init__(self):
        for item in fields(self):
            value = getattr(self, item.name)
            if type(value) is not int or not 1 <= value <= item.default:
                raise SemanticError("invalid_bound", item.name)
        if self.contexts < 2:
            raise SemanticError("invalid_bound", "one precise and one overflow context required")


class Budget:
    # 初始账只能作为同任务已做工作显式传入并核上限，旧任务或缓存摘要不能自动继承消费授权。
    def __init__(self, bounds: Bounds | None = None, *, clock=None, cancelled=None,
                 initial_nodes: int = 0, initial_edges: int = 0,
                 initial_inventory=(), initial_parse_bytes: int = 0):
        self.bounds = bounds or Bounds()
        self.clock = clock or time.monotonic
        self.cancelled = cancelled or (lambda: False)
        self.started = self.clock()
        self.last_poll = self.started
        self.items_since_poll = 0
        self.cancel_latched = False
        self.file_started = None
        # M may seed work already performed in this SAME job. Old jobs, fixture
        # authoring, and a cached private digest do not authorize such a ledger.
        rows = tuple(initial_inventory)
        if (any(type(p) is not str or type(h) is not str or type(n) is not int or
                not 0 <= n <= self.bounds.file_bytes for p, h, n in rows) or
                len({(p, h) for p, h, _ in rows}) != len(rows) or
                len(rows) > self.bounds.files or sum(n for _, _, n in rows) > self.bounds.inventory_bytes or
                type(initial_parse_bytes) is not int or not 0 <= initial_parse_bytes <= self.bounds.parse_work_bytes):
            raise SemanticError("invalid_initial_source_account")
        self.inventory = {(p, h): n for p, h, n in rows}
        self.parse_bytes = initial_parse_bytes
        self.nodes, self.edges = initial_nodes, initial_edges
        if not (type(initial_nodes) is int and 0 <= initial_nodes <= self.bounds.nodes and
                type(initial_edges) is int and 0 <= initial_edges <= self.bounds.edges):
            raise SemanticError("invalid_initial_graph_account")
        self.publications = defaultdict(int)
        self.started_rounds = defaultdict(int)
        self.completed_rounds = defaultdict(int)
        self.sealed = {}
        self.function_ids = set()
        self.operations = defaultdict(int)
        self.transfer_count = 0
        self.diagnostic_count = 0
        self.losses = set()

    # 按项目数／时间轮询取消并永久锁存，作业期限、文件解析期限和遍历深度分别触发停止。
    def poll(self, *, force=False, depth=0):
        self.items_since_poll += 1
        now = self.clock()
        if force or self.items_since_poll >= self.bounds.poll_items or (now - self.last_poll) * 1000 >= self.bounds.poll_ms:
            self.last_poll, self.items_since_poll = now, 0
            self.cancel_latched = self.cancel_latched or bool(self.cancelled())
        if self.cancel_latched:
            raise BudgetStop("cancelled")
        if (now - self.started) * 1000 > self.bounds.wall_ms:
            raise BudgetStop("job_deadline")
        if self.file_started is not None and (now - self.file_started) * 1000 > self.bounds.file_ms:
            raise BudgetStop("parse_lower_deadline")
        if depth > self.bounds.traversal_depth:
            raise BudgetStop("traversal_depth")

    # 原件清单按路径／摘要只计一次，但每次解析都累计工作字节，重解析不免费。
    def begin_parse(self, source):
        self.poll(force=True)
        if len(source.raw) > self.bounds.file_bytes:
            raise BudgetStop("file_bytes")
        key = (source.path, source.sha256)
        if key not in self.inventory:
            if len(self.inventory) >= self.bounds.files or sum(self.inventory.values()) + len(source.raw) > self.bounds.inventory_bytes:
                raise BudgetStop("source_inventory")
            self.inventory[key] = len(source.raw)
        if self.parse_bytes + len(source.raw) > self.bounds.parse_work_bytes:
            raise BudgetStop("parse_work_bytes")
        self.parse_bytes += len(source.raw)
        self.file_started = self.clock()

    def end_parse(self):
        self.poll(force=True)
        self.file_started = None

    # 节点／边为累计预留，不因释放原生树而退账或重新获得另一份预算。
    def graph(self, nodes=0, edges=0):
        self.poll()
        if nodes < 0 or edges < 0 or self.nodes + nodes > self.bounds.nodes or self.edges + edges > self.bounds.edges:
            raise BudgetStop("shared_graph")
        # Cumulative reservations are intentionally conservative: released native
        # trees never refund semantic work or create a second graph allowance.
        self.nodes += nodes
        self.edges += edges

    def function(self, fid):
        if fid not in self.function_ids:
            if len(self.function_ids) >= self.bounds.functions:
                raise BudgetStop("function_population")
            self.function_ids.add(fid)
        self.poll()

    def operation(self, fid):
        self.poll()
        if self.operations[fid] >= self.bounds.operations_per_function:
            self.seal(fid, "function_operations")
            raise BudgetStop("function_operations")
        # IR materialization and CFG operations share a conservative allowance.
        self.operations[fid] += 1

    # 只对变化的IN状态／上下文摘要计发布；已封存函数不能继续发布求收敛。
    def publication(self, fid, old, new):
        """Only joined block-IN and function-context summary publications call here."""
        self.poll()
        if old == new:
            return False
        if fid in self.sealed:
            raise BudgetStop(self.sealed[fid])
        if self.publications[fid] >= self.bounds.state_publications:
            self.seal(fid, "state_publication_limit")
            raise BudgetStop("state_publication_limit")
        self.publications[fid] += 1
        return True

    def seal(self, fid, reason):
        self.sealed.setdefault(fid, reason)
        self.losses.add((fid, reason))

    # 执行任何成员前为整组预留递归轮次，取消也不退回已启动的轮次。
    def start_round(self, members):
        ids = tuple(sorted(set(members)))
        self.poll(force=True)
        if any(self.started_rounds[f] >= self.bounds.recursive_started_rounds for f in ids):
            for fid in ids:
                self.seal(fid, "recursive_round_limit")
            raise BudgetStop("recursive_round_limit")
        # Reserve for all members before any member executes. A cancelled round
        # retains these reservations; graph epochs cannot reset them.
        for fid in ids:
            self.started_rounds[fid] += 1
        return ids

    def complete_round(self, reservation):
        for fid in reservation:
            self.completed_rounds[fid] += 1

    def transfer(self):
        self.poll()
        if self.transfer_count >= self.bounds.transfers:
            raise BudgetStop("transfer_limit")
        self.transfer_count += 1

    def queue(self, length):
        self.poll()
        if length > self.bounds.pending:
            raise BudgetStop("pending_work")

    def diagnostic(self):
        self.poll()
        if self.diagnostic_count >= self.bounds.diagnostics:
            raise BudgetStop("diagnostic_limit")
        self.diagnostic_count += 1
