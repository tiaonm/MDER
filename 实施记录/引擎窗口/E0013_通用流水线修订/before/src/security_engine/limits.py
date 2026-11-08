# 协作式轮询与计量不能强制打断原生调用；内存／CPU物理隔离及实际退出仍需M运行域保障。
"""Cooperative resource accounting. Physical isolation/exit belongs to M."""

from dataclasses import dataclass, fields
import time
from typing import Callable

import engine_protocol as ep


# 取消使用CANCELLED，其他预算中断使用BUDGET_LIMIT，并保留具体reason供有限收尾记录。
class Interrupted(ep.ProtocolError):
    # 错误只带结构路径及固定原因，不复制目标源码或秘密。
    def __init__(self, reason: str):
        self.reason = reason
        code = ep.ErrorCode.CANCELLED if reason == "cancel" else ep.ErrorCode.BUDGET_LIMIT
        super().__init__(code, "$engine.limit", reason)


# 字段默认值是此版本上界；模型、网络和自动重试的零预算明确禁止，不表示未盘点。
@dataclass(frozen=True)
class Limits:
    memory_bytes: int = 1_073_741_824
    cpu_millis: int = 2000
    wall_time_ms: int = 1_200_000
    parse_time_ms: int = 5000
    cancel_poll_ms: int = 100
    max_files: int = 5000
    max_file_bytes: int = 2_097_152
    max_source_bytes: int = 104_857_600
    max_nodes: int = 500_000
    max_edges: int = 1_000_000
    max_members: int = 4096
    max_evidence_bytes: int = 536_870_912
    max_stderr_bytes: int = 1_048_576
    max_control_bytes: int = 8_388_608
    max_depth: int = 256
    model_requests: int = 0
    network_requests: int = 0
    automatic_retries: int = 0

    # 只能缩小既定额度，不能用bool、负数或超默认上界值扩大运行条件。
    def __post_init__(self):
        for field in fields(self):
            value = getattr(self, field.name)
            cap = field.default
            if type(value) is not int or value < (0 if cap == 0 else 1) or value > cap:
                raise ep.ProtocolError(ep.ErrorCode.BUDGET_LIMIT, "$limits." + field.name, "outside D58 bound")

    # 先按公共budget schema核完整输入，再选择本执行器认识的限额字段。
    @classmethod
    def from_budget(cls, budget: dict) -> "Limits":
        value = ep.validate("se.budget_view/1", budget).as_dict()
        names = {field.name for field in fields(cls)}
        return cls(**{key: val for key, val in value.items() if key in names})


# 真实时钟／取消观察可由可信M注入；计数和锁存状态在一次Budget实例内累积。
class Budget:
    """Injected clock/control are trusted M callbacks, never wire-named plugins."""

    # 默认单调时钟计耗时，初始状态不代表资源已经隔离或目标已启动。
    def __init__(self, limits: Limits | None = None, *, clock: Callable[[], float] | None = None,
                 cancelled: Callable[[], bool] | None = None):
        self.limits = limits or Limits()
        self.clock = clock or time.monotonic
        self.cancelled = cancelled or (lambda: False)
        self.started = self.clock()
        self.file_started: float | None = None
        self.nodes = self.edges = self.files = self.source_bytes = 0
        self.evidence_bytes = self.members = self.control_bytes = 0
        self.work_items = 0
        self._last_poll = float("-inf")
        self._cancel_latched = False
        self._finalizing = False
        self._close_at: float | None = None
        self.final_reason = "normal"

    # 结束逐文件计时，异常收尾给2秒协作窗口；该窗口不是实际进程退出证明。
    def enter_finalization(self, reason: str) -> None:
        self.file_started = None
        self._finalizing = True
        self.final_reason = reason
        if reason != "normal":
            self._close_at = self.clock() + 2.0

    # 取消一旦观察就锁存；正常工作段核总时限／单文件时限／深度，收尾段仅允许有限追加。
    # 收尾期间新增取消或到期更新final_reason，但error优先保留，不把原错误洗成正常完成。
    def poll(self, *, force: bool = False, depth: int = 0) -> None:
        now = self.clock()
        self.work_items += 1
        if self._cancel_latched and not self._finalizing:
            raise Interrupted("cancel")
        if force or (now - self._last_poll) * 1000 >= self.limits.cancel_poll_ms:
            self._last_poll = now
            observed_cancel = bool(self.cancelled())
            self._cancel_latched = self._cancel_latched or observed_cancel
            if self._cancel_latched and not self._finalizing:
                raise Interrupted("cancel")
        if self._finalizing:
            if self._cancel_latched and self.final_reason != "error":
                self.final_reason = "cancel"
            elif (now - self.started) * 1000 > self.limits.wall_time_ms and self.final_reason == "normal":
                self.final_reason = "deadline"
            if self.final_reason != "normal" and self._close_at is None:
                self._close_at = now + 2.0
            if self._close_at is not None and now > self._close_at:
                raise Interrupted("finalization_deadline")
            return
        if (now - self.started) * 1000 > self.limits.wall_time_ms:
            raise Interrupted("deadline")
        if self.file_started is not None and (now - self.file_started) * 1000 > self.limits.parse_time_ms:
            raise Interrupted("file_deadline")
        if depth > self.limits.max_depth:
            raise Interrupted("walk_depth")

    # 开始解析前强制轮询，再设置本文件单调起点。
    def begin_file(self) -> None:
        self.poll(force=True)
        self.file_started = self.clock()

    # 清除单文件起点并再次强制观察取消，不影响整批总时限。
    def end_file(self) -> None:
        self.file_started = None
        self.poll(force=True)

    # 读取文件数与总源码字节一起累加；超界在加账前拒绝，不静默截断文件。
    def source(self, size: int) -> None:
        if type(size) is not int or size < 0 or size > self.limits.max_file_bytes:
            raise Interrupted("file_bytes")
        if self.files + 1 > self.limits.max_files or self.source_bytes + size > self.limits.max_source_bytes:
            raise Interrupted("source_population")
        self.files += 1
        self.source_bytes += size
        self.poll()

    # 每个IR节点都消耗共享节点额度并参与协作轮询。
    def node(self) -> None:
        if self.nodes >= self.limits.max_nodes:
            raise Interrupted("nodes")
        self.nodes += 1
        self.poll()

    # 每条边都计共享额度，不能通过大量边绕过节点限额。
    def edge(self) -> None:
        if self.edges >= self.limits.max_edges:
            raise Interrupted("edges")
        self.edges += 1
        self.poll()

    # 暂存工件同时计成员数和证据字节；调用方负责给真实写出大小。
    def stage(self, size: int) -> None:
        if self.members + 1 > self.limits.max_members or self.evidence_bytes + size > self.limits.max_evidence_bytes:
            raise Interrupted("evidence")
        self.members += 1
        self.evidence_bytes += size

    # 控制流输出独立累加字节，不与原件／证据预算互相抵销。
    def control(self, size: int) -> None:
        if self.control_bytes + size > self.limits.max_control_bytes:
            raise Interrupted("control_bytes")
        self.control_bytes += size
