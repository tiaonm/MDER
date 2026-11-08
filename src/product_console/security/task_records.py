# 安全任务共用的只增事实账本；按事件和已绑定收尾回执判责任，不在读取时启动、停止或恢复工作。
"""Append-only, hash-chained runtime facts; readers never launch/recover work."""
from copy import deepcopy
import json
import os
from pathlib import Path
import re
import uuid

from ..local_projects import ordinary
from ..store import timestamp
from .contracts import digest, encoded, fail

ID = re.compile(r"^st-[0-9a-f]{32}$")
TERMINAL = {"completed", "failed", "cancelled", "timed_out"}


# 任务根固定在项目runtime内，沿ordinary拒绝不普通的已有路径。
def base(root):
    return ordinary(Path(root) / "runtime/security/v1/tasks")


# 先核完整st任务标识再拼目录，不接受任意相对路径或短ID。
def folder(root, task_id):
    if type(task_id) is not str or not ID.fullmatch(task_id):
        fail("TASK_ID", "任务标识无效。")
    return ordinary(base(root) / task_id)


# 逐项核连续文件名、sequence、前件原始字节摘要、schema及任务ID，受1000项／单项128KiB限制。
# 返回最新状态、下一序号和最后摘要；这里只核这些链绑定，不宣称完整业务字段验证或重新观察OS资源。
def load(directory):
    ordinary(directory)
    previous, state, count = None, None, 0
    for path in sorted((directory / "events").glob("*.json")):
        if count >= 1000:
            fail("TASK_EVENT_COUNT", "事件链超过1000项预算，保留责任。", 409)
        ordinary(path)
        raw = path.read_bytes()
        if len(raw) > 128 * 1024:
            fail("TASK_EVENT_LIMIT", "状态原件超过预算。", 409)
        row = json.loads(raw)
        if (path.name != f"{count:06d}.json" or row["sequence"] != count or row["previous_sha256"] != previous
                or row["schema"] != "security-task-event/v1" or row["task"]["id"] != directory.name):
            fail("TASK_EVENT_CHANGED", "任务事件链不一致，保留责任且不改写。", 409)
        # 前件摘要取实际落盘字节，已有后件引用的事件若被重新排版，就会破坏后件的链绑定。
        previous, state, count = digest(raw), row["task"], count + 1
    if state is None:
        fail("TASK_EVENT_MISSING", "任务原件缺失，未推定已经结束。", 409)
    return state, count, previous


# 深拷贝旧状态后追加变化；先独占写part并fsync，再用硬链接建立不会覆盖的正式序号文件。
# 本函数不持全局任务锁，调用方负责串行化；并发同序号冲突不能通过覆盖旧事件解决。
def append(directory, state, **changes):
    events = ordinary(directory / "events")
    events.mkdir(parents=True, exist_ok=True)
    count, previous = 0, None
    if any(events.glob("*.json")):
        _, count, previous = load(directory)
    value = {**deepcopy(state), **changes, "updated_at": timestamp()}
    temporary = ordinary(events / (uuid.uuid4().hex + ".part"))
    try:
        with temporary.open("xb") as stream:
            stream.write(encoded({"schema": "security-task-event/v1", "sequence": count,
                         "previous_sha256": previous, "recorded_at": timestamp(), "task": value}))
            stream.flush()
            os.fsync(stream.fileno())
        # 目标序号已存在时link失败，不能将既有事件静默替换成新状态。
        os.link(temporary, ordinary(events / f"{count:06d}.json"))
    finally:
        temporary.unlink(missing_ok=True)
    return value


# 先核HTTP材料与采集责任，再检查各安全任务目录；任务遍历／链解析异常按保留责任处理。
# 无数据库也能从原件检查占用，但依赖入口抛出的异常不在此冒充无责任。
def has_retained_responsibility(root):
    """Lifecycle/legacy gate also works when HTTP or the database is absent."""
    from .http_store import has_retained_responsibility as http_responsibility
    from .capture_store import has_retained_responsibility as capture_responsibility
    if http_responsibility(root) or capture_responsibility(root):
        return True
    here = base(root)
    if not here.exists():
        return False
    try:
        for directory in here.iterdir():
            if not directory.is_dir() or not ID.fullmatch(directory.name):
                return True
            state, _, _ = load(directory)
            if not released(directory, state):
                return True
    except Exception:
        return True
    return False


# 终态标签还须绑定可读的收尾回执；核大小／摘要及对应身份、退出和清理字段，不主动查询进程或Docker。
# 不同状态schema沿各自契约判断；被捕获的原件读取、解析或字段错误返回False，不补造退出事实。
def released(directory, state):
    if (state.get("status") not in TERMINAL or state.get("cleanup_state") != "released_evidence_retained"
            or state.get("exit_confirmed") is not True):
        return False
    name = state.get("release_receipt", "process-receipt.json")
    if name not in {"process-receipt.json", "reconciliation.json", "container-receipt.json"}:
        return False
    item = state.get("artifacts", {}).get(name)
    if not item:
        return False
    try:
        path = ordinary(directory / name)
        if path.stat().st_size > 128 * 1024:
            return False
        raw = path.read_bytes()
        if len(raw) != item["bytes"] or digest(raw) != item["sha256"]:
            return False
        receipt = json.loads(raw)
        if type(receipt) is not dict:
            return False
        # 容器任务另核引擎、请求摘要、容器身份及helper退出；正常收尾和追加核清回执保留不同schema。
        if state.get("schema") in {"security-task-state/v2", "security-task-state/v3"}:
            native = state.get("schema") == "security-task-state/v3"
            if state.get("engine") != ("native-sast" if native else "semgrep-ce"):
                return False
            normal = "security-native-container-receipt/v1" if native else "security-container-receipt/v1"
            reconciliation = "security-native-container-reconciliation/v1" if native else "security-container-reconciliation/v1"
            reconciling = receipt.get("schema") == reconciliation
            identity = state.get("container")
            return (receipt.get("schema") in {normal, reconciliation}
                    and receipt.get("task_id") == state["id"]
                    and receipt.get("request_sha256") == state["request_sha256"]
                    and receipt.get("container") == identity
                    and receipt.get("helpers_exit_confirmed") is True
                    and receipt.get("exit_confirmed") is True
                    and receipt.get("cleanup_state") == "released_evidence_retained"
                    and receipt.get("create_intent") is state["launch_intent"]
                    # 有创建意图才要求身份与移除确认；正常回执还须退出观察，核清回执按其独立契约不要求该同名字段。
                    and (not state["launch_intent"] or
                         type(identity) is dict and receipt.get("container_removed") is True
                         and (reconciling or receipt.get("container_exit_observed") is True)))
        # 早期进程任务核同任务、Job名和进程身份引用的退出回执；不借容器字段或新schema替补旧事实。
        return (state.get("schema") == "security-task-state/v1" and receipt.get("task_id") == state["id"] and receipt.get("exit_confirmed") is True
                and receipt.get("cleanup_state") == "released_evidence_retained"
                and receipt.get("job_name") == state.get("job_name")
                and receipt.get("process") == state.get("process"))
    except (OSError, ValueError, KeyError, TypeError):
        return False
