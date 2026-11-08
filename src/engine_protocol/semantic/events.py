# attempt内严格JSONL事件流，终态、EOF、实际进程退出和最终提交是不同事实。
"""Attempt-local strict JSONL event stream; EOF is not process exit or commit."""

from .records import Attempt, RecordLike, canonical, checked, binding_equal
from .schema_registry import decode, validate_support
from .errors import SemanticErrorCode as E, SemanticProtocolError, fail
from .versions import MAX_LINE_BYTES, MAX_STREAM_BYTES


# 规范事件编码后追加单LF，行预算包含终止字节。
def encode_event(event: RecordLike) -> bytes:
    row = checked(event, "se.semantic_worker_event/1").as_dict()
    data = canonical(row) + b"\n"
    if len(data) > MAX_LINE_BYTES:
        fail(E.BUDGET_LIMIT, "$event", "event line bound includes LF")
    return data


class SemanticEventStream:
    def __init__(self, *, binding: Attempt, stream_id: str):
        validate_support("Attempt", dict(binding))
        validate_support("ID", stream_id)
        self.binding = dict(binding)
        self.stream_id = stream_id
        self.last_seq = 0
        self.terminal = None
        self.actual_exit_code = None
        self.failed = False
        self.closed = False
        self._pending = b""
        self._bytes = 0

    # 首事件必须accepted且序号连续，终态后任何新数据拒绝；总流和残行分别有界。
    def feed(self, chunk: bytes):
        if self.failed or self.closed:
            fail(E.STATE_INVALID, "$stream", "stream already failed/closed")
        try:
            if type(chunk) is not bytes:
                fail(E.SCHEMA_INVALID, "$stream", "byte chunks required")
            if self.terminal is not None and chunk:
                fail(E.STATE_INVALID, "$stream", "data after terminal event")
            self._bytes += len(chunk)
            if self._bytes > MAX_STREAM_BYTES:
                fail(E.BUDGET_LIMIT, "$stream", "aggregate control stream bound")
            self._pending += chunk
            output = []
            while b"\n" in self._pending:
                line, self._pending = self._pending.split(b"\n", 1)
                if not line or len(line) + 1 > MAX_LINE_BYTES or b"\r" in line:
                    fail(E.SCHEMA_INVALID, "$stream", "empty/oversize/non-LF line")
                if self.terminal is not None:
                    fail(E.STATE_INVALID, "$stream", "multiple terminal/postterminal event")
                record = decode("se.semantic_worker_event/1", line)
                row = record.as_dict()
                binding_equal(row["binding"], self.binding)
                if row["stream_id"] != self.stream_id or row["seq"] != self.last_seq + 1:
                    fail(E.STATE_INVALID, "$stream", "stream identity/sequence differs")
                if self.last_seq == 0 and row["kind"] != "accepted":
                    fail(E.STATE_INVALID, "$stream", "first event must be accepted")
                if self.last_seq and row["kind"] == "accepted":
                    fail(E.STATE_INVALID, "$stream", "duplicate accepted event")
                if row["kind"] == "finished":
                    body = row["body"]
                    if body["processing_state"] == "complete" and body["stop_reason"] is not None:
                        fail(E.STATE_INVALID, "$stream", "stop cannot be success")
                    self.terminal = record
                self.last_seq = row["seq"]
                output.append(record)
            if len(self._pending) >= MAX_LINE_BYTES:
                fail(E.BUDGET_LIMIT, "$stream", "unterminated event line exceeds bound")
            return tuple(output)
        except SemanticProtocolError:
            self.failed = True
            raise

    # 必须见无截断EOF、终态及外部实际exit code；非零退出不能配complete事件，仍不据此提交或释放资源。
    def finish(self, *, actual_exit_code: int | None):
        if self.failed or self.closed:
            fail(E.STATE_INVALID, "$stream", "stream already failed/closed")
        self.closed = True
        self.actual_exit_code = actual_exit_code
        if self._pending:
            fail(E.SCHEMA_INVALID, "$stream", "truncated line retained at EOF")
        if actual_exit_code is None or type(actual_exit_code) is not int or self.terminal is None:
            fail(E.EXECUTION_UNKNOWN, "$stream", "missing terminal or real process exit")
        if actual_exit_code != 0 and self.terminal["body"]["processing_state"] == "complete":
            fail(E.STATE_INVALID, "$stream", "successful event but failing real exit")
        return ()
