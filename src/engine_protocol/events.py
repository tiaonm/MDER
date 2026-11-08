# Worker事件的JSONL分帧与attempt内状态机；接受终止事件仍不等于进程已退出或证据已提交。
"""Exact worker UTF-8 JSONL framing and an attempt-local event state machine."""

from typing import Any, Mapping, TypedDict, Literal

from .artifacts import ArtifactContext, validate_artifact_ref
from .bindings import JobBinding, ValidatedRecord, assert_binding, binding_dict
from .canonical import canonical_bytes, object_digest
from .coverage import CoveragePlan
from .references import ObjectRef, ArtifactRef, utc_time
from .errors import ErrorCode as E, ProtocolError, fail
from .schema_registry import decode, validate
from .versions import MAX_CONTROL_BYTES, MAX_LINE_BYTES


class StartedPayload(TypedDict):
    engine_id: str
    engine_version: str
    task_kind: Literal["index"]


class ProgressPayload(TypedDict):
    phase: str
    unit_id: str
    completed_units: int
    total_units: int


class ArtifactPayload(TypedDict):
    artifact_ref: ArtifactRef


class CheckpointPayload(TypedDict):
    checkpoint_ref: ArtifactRef


class FinishedPayload(TypedDict):
    result_ref: ObjectRef
    processing_state: Literal["complete", "partial"]
    termination_reason: Literal["normal", "cancel", "deadline"]


class FailurePayload(TypedDict):
    result_ref: ObjectRef
    processing_state: Literal["failed"]
    termination_reason: Literal["cancel", "deadline", "error"]
    error_code: str


class WorkerEvent(JobBinding):
    schema: str
    protocol_version: str
    stream_id: str
    seq: int
    event: Literal["started", "progress", "artifact", "checkpoint", "finished", "failure"]
    payload: StartedPayload | ProgressPayload | ArtifactPayload | CheckpointPayload | FinishedPayload | FailurePayload
    artifact_refs: list[ArtifactRef]


# 索引任务不接受安全observation事件；规范JSON后追加单个LF，单行预算包含该换行。
def encode_event(event: dict[str, Any]) -> bytes:
    if event.get("event") == "observation":
        fail(E.TASK_NOT_ENABLED, "$.event", "index does not emit security observations")
    validate("se.worker_event/1", event)
    result = canonical_bytes(event) + b"\n"
    if len(result) > MAX_LINE_BYTES:
        fail(E.BUDGET_LIMIT, "$event", "line byte limit includes LF")
    return result


# 维护跨读取块的未终止字节，异常后封闭；EOF有残行即截断错误，不补齐JSON。
class JSONLFramer:
    def __init__(self):
        self._buffer = b""
        self._closed = False

    def feed(self, chunk: bytes) -> tuple[bytes, ...]:
        try:
            return self._feed(chunk)
        except ProtocolError:
            self._closed = True
            raise

    # 调用者读取块本身须有界，缓存残行和已完成行分别核上限，不能靠分块绕过行预算。
    def _feed(self, chunk: bytes) -> tuple[bytes, ...]:
        if self._closed or type(chunk) is not bytes:
            fail(E.SCHEMA_INVALID, "$stream", "closed framer or non-bytes chunk")
        if len(chunk) > MAX_CONTROL_BYTES:
            fail(E.BUDGET_LIMIT, "$stream", "read chunk must be bounded by caller")
        data = self._buffer + chunk
        parts = data.split(b"\n")
        self._buffer = parts.pop()
        if len(self._buffer) >= MAX_LINE_BYTES:
            fail(E.BUDGET_LIMIT, "$stream", "unterminated line exceeds limit")
        lines = tuple(part + b"\n" for part in parts)
        if any(len(line) > MAX_LINE_BYTES for line in lines):
            fail(E.BUDGET_LIMIT, "$stream", "line exceeds limit")
        return lines

    def finish_eof(self) -> None:
        self._closed = True
        if self._buffer:
            fail(E.SCHEMA_INVALID, "$stream", "truncated final JSONL record")


# 流ID来自管理侧启动参数；这里只校验事件与产物引用，原stdout/stderr和真实退出由外层保存。
class EventStream:
    """M supplies stream_id as an immutable launch parameter, not worker output.

    All raw stdout/stderr must be captured by M outside this pure validator.
    finish_eof is mandatory; accepted finished != process exit/commit/release.
    """

    def __init__(self, binding: Mapping[str, str], stream_id: str, *, plan: CoveragePlan, artifacts: ArtifactContext):
        self._binding = binding_dict(binding)
        self.stream_id = stream_id
        assert_binding(plan.binding, self._binding)
        assert_binding(artifacts.binding, self._binding)
        self.plan = plan
        self.artifacts = artifacts
        self._seq = 0
        self._terminal: ValidatedRecord | None = None
        self._closed = False
        self._invalid = False
        self._progress = 0
        self._paths: dict[str, str] = {}
        self._cancel: dict[str, Any] | None = None
        self._framer = JSONLFramer()

    @property
    def observed_events(self) -> int:
        return self._seq

    @property
    def terminal(self) -> dict[str, Any] | None:
        return self._terminal.as_dict() if self._terminal is not None else None

    # 取消需匹配本次绑定且身份不可替换；记录请求并不对任何进程发送信号。
    def note_cancel(self, request: dict[str, Any]) -> None:
        validate("se.cancel_request/1", request)
        utc_time(request["issued_at"])
        assert_binding(request, self._binding)
        if self._cancel is not None and self._cancel != request:
            fail(E.ARTIFACT_INTEGRITY, "$cancel", "cancel identity replaced")
        self._cancel = validate("se.cancel_request/1", request).as_dict()

    def accept_line(self, line: bytes) -> ValidatedRecord:
        try:
            return self._accept_line(line)
        except ProtocolError:
            self._invalid = True
            raise

    # 只接受连续序号、首条且唯一started、单个终态及固定生产者；同路径产物不能重定义。
    def _accept_line(self, line: bytes) -> ValidatedRecord:
        if self._invalid or self._closed or self._terminal is not None:
            fail(E.SCHEMA_INVALID, "$stream", "event after EOF or terminal")
        if type(line) is not bytes or not line.endswith(b"\n") or line.endswith(b"\r\n"):
            fail(E.SCHEMA_INVALID, "$stream", "one canonical LF line required")
        if len(line) > MAX_LINE_BYTES:
            fail(E.BUDGET_LIMIT, "$stream", "line limit includes LF")
        record = decode("se.worker_event/1", line[:-1], max_bytes=MAX_LINE_BYTES - 1)
        event = record.as_dict()
        assert_binding(event, self._binding)
        if event["stream_id"] != self.stream_id or event["seq"] != self._seq + 1:
            fail(E.ARTIFACT_INTEGRITY, "$stream", "stream identity or contiguous sequence differs")
        kind, payload = event["event"], event["payload"]
        if (self._seq == 0) != (kind == "started"):
            fail(E.SCHEMA_INVALID, "$stream", "started must be first and unique")
        for reference in event["artifact_refs"]:
            validate_artifact_ref(reference, self.artifacts)
            path, digest = reference["relative_path"], object_digest(reference)
            if path in self._paths and self._paths[path] != digest:
                fail(E.ARTIFACT_INTEGRITY, "$stream", "artifact path redefined")
        if kind == "started":
            if event["artifact_refs"] or (payload["engine_id"], payload["engine_version"]) != (self.artifacts.producer_id, self.artifacts.producer_version):
                fail(E.ARTIFACT_INTEGRITY, "$started", "launch producer or refs differ")
        elif kind == "progress":
            if payload["unit_id"] not in self.plan.units or payload["total_units"] != len(self.plan.units) or not self._progress <= payload["completed_units"] <= payload["total_units"] or event["artifact_refs"]:
                fail(E.ARTIFACT_INTEGRITY, "$progress", "progress scope/count differs")
        elif kind in ("artifact", "checkpoint"):
            reference = payload["artifact_ref" if kind == "artifact" else "checkpoint_ref"]
            if event["artifact_refs"] != [reference]:
                fail(E.ARTIFACT_INTEGRITY, "$event", "payload/artifact refs differ")
            if kind == "checkpoint" and (reference["kind"] != "checkpoint" or reference["artifact_schema"] != "se.checkpoint/1"):
                fail(E.SCHEMA_INVALID, "$checkpoint", "wrong checkpoint schema")
        else:
            if len(event["artifact_refs"]) != 1:
                fail(E.ARTIFACT_INTEGRITY, "$terminal", "terminal needs one envelope artifact")
            artifact, result = event["artifact_refs"][0], payload["result_ref"]
            assert_binding(result, self._binding, job=False)
            if result["object_id"] != self._binding["job_id"] or artifact["kind"] != "result_envelope" or artifact["artifact_schema"] != "se.result_envelope/1" or any(artifact[key] != result[key] for key in ("bytes", "sha256")):
                fail(E.ARTIFACT_INTEGRITY, "$terminal", "result reference differs")
            if payload["processing_state"] == "complete" and (payload["termination_reason"] != "normal" or self._cancel is not None):
                fail(E.CANCELLED if self._cancel is not None else E.SCHEMA_INVALID, "$terminal", "complete conflicts with cancellation/reason")
            if payload["termination_reason"] == "cancel" and self._cancel is None:
                fail(E.REFERENCE_UNAUTHORIZED, "$terminal", "cancel lacks M receipt")
        self._seq = event["seq"]
        for reference in event["artifact_refs"]:
            self._paths[reference["relative_path"]] = object_digest(reference)
        if kind == "progress":
            self._progress = payload["completed_units"]
        if kind in ("finished", "failure"):
            self._terminal = record
        return record

    def feed(self, chunk: bytes) -> tuple[ValidatedRecord, ...]:
        try:
            if self._invalid:
                fail(E.SCHEMA_INVALID, "$stream", "stream invalidated")
            return tuple(self.accept_line(line) for line in self._framer.feed(chunk))
        except ProtocolError:
            self._invalid = True
            raise

    # 必须显式结束流并见终态，缺终态保留execution_unknown；终态的存在仍不是运行责任释放凭证。
    def finish_eof(self) -> None:
        self._closed = True
        try:
            if self._invalid:
                fail(E.SCHEMA_INVALID, "$stream", "stream invalidated")
            self._framer.finish_eof()
            if self._terminal is None:
                fail(E.EXECUTION_UNKNOWN, "$stream", "EOF without complete terminal; M retains responsibility")
        except ProtocolError:
            self._invalid = True
            raise

    # EOF后以封存envelope实际摘要／字节数和状态核终态引用，不能用日志自报成功替代结果原件。
    def verify_terminal_result(self, envelope: dict[str, Any]) -> None:
        if self._invalid or not self._closed or self._terminal is None:
            fail(E.ARTIFACT_INTEGRITY, "$terminal", "stream not finalized")
        validate("se.result_envelope/1", envelope)
        assert_binding(envelope, self._binding)
        payload = self._terminal["payload"]
        if payload["result_ref"]["sha256"] != object_digest(envelope) or payload["result_ref"]["bytes"] != len(canonical_bytes(envelope)) or any(payload[key] != envelope[key] for key in ("processing_state", "termination_reason")):
            fail(E.ARTIFACT_INTEGRITY, "$terminal", "terminal does not describe collected envelope")
