# HTTP来源、批准与状态事件的独立文件账本；文件追加和退出回执用于责任判断，不执行目标请求或数据库迁移。
"""Independent append-only HTTP sources/approvals/tasks; no database migration."""
from pathlib import Path
import os
import re
import threading
import uuid
from ..local_projects import ordinary, save_new, read_json
from ..store import timestamp
from . import contracts as c

LOCK = threading.RLock()
ID = re.compile(r"^(hs|ha|ht)-[0-9a-f]{32}$")
TERMINAL = {"completed", "failed", "cancelled", "timed_out"}


# 工作区名散列后进入固定HTTP材料命名空间，不直接把任意工作区文本当路径。
def base(root, workspace=None):
    result = ordinary(Path(root) / "runtime/security/http/v1")
    return result if workspace is None else ordinary(result / c.digest(str(workspace).encode("utf-8")))


# 稳定操作键连同工作区、记录种类派生ID；重放内容一致性仍须上层核请求摘要。
def stable_id(workspace, kind, key):
    if type(key) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{7,159}", key):
        c.fail("HTTP_KEY", "操作需要稳定的8至160字符Idempotency-Key。")
    return kind + "-" + c.digest(c.encoded([str(workspace), kind, key]))[:32]


class HTTPStore:
    def __init__(self, root, workspace):
        self.root, self.workspace = Path(root), str(workspace)
        self.base = base(root, workspace)

    # 只接受与目录种类匹配的固定ID格式，再检查实际路径；不接受下载者指定任意相对文件。
    def directory(self, kind, identifier):
        if type(identifier) is not str or not ID.fullmatch(identifier) or identifier[:2] != {"sources": "hs", "approvals": "ha", "tasks": "ht"}[kind]:
            c.fail("HTTP_ID", "HTTP记录身份不合法。")
        return ordinary(self.base / kind / identifier)

    # 有界读取并核ID／工作区，缺失报错；各类原件摘要和计划语义由相应读取路径继续核对。
    def record(self, kind, identifier, filename="record.json"):
        path = self.directory(kind, identifier) / filename
        if not path.is_file():
            c.fail("HTTP_NOT_FOUND", "当前工作区没有此HTTP记录。", 404)
        if path.stat().st_size > 1024 * 1024:
            c.fail("HTTP_RECORD_SIZE", "HTTP记录超过预算，未猜测读取。", 409)
        value = read_json(path)
        if value.get("id") != identifier or value.get("workspace") != self.workspace:
            c.fail("HTTP_BINDING", "HTTP记录归属不一致。", 409)
        return value

    # 目录有未解释成员或数量超限就拒绝枚举，不静默跳过后把列表称完整。
    def ids(self, kind):
        directory = ordinary(self.base / kind)
        if not directory.exists():
            return []
        values = []
        for path in directory.iterdir():
            ordinary(path)
            if not path.is_dir() or not ID.fullmatch(path.name):
                c.fail("HTTP_REPOSITORY", "HTTP仓储有未解释成员，保留事实。", 409)
            values.append(path.name)
        if len(values) > 500:
            c.fail("HTTP_REPOSITORY_LIMIT", "HTTP记录超过本版读取预算。", 409)
        return sorted(values)

    # 分别核HAR字节／大小、来源绑定及计划自身摘要；适用计划是否仍兼容由上层另行检查。
    def source(self, identifier):
        value = self.record("sources", identifier)
        directory = self.directory("sources", identifier)
        material = ordinary(directory / "input.har")
        if material.stat().st_size > 20*1024*1024 or (directory/"plan.json").stat().st_size > 1024*1024:
            c.fail("HTTP_SOURCE_SIZE", "材料或计划超限，未读取替代内容。", 409)
        raw = material.read_bytes()
        plan = read_json(directory / "plan.json")
        if (len(raw) != value["bytes"] or c.digest(raw) != value["har_sha256"]
                or plan.get("source_id") != identifier or plan.get("har_sha256") != value["har_sha256"]):
            c.fail("HTTP_SOURCE_CHANGED", "HTTP原件或计划绑定已改变，未补读其他材料。", 409)
        claimed = plan.get("sha256")
        if c.digest(c.encoded({k: v for k, v in plan.items() if k != "sha256"})) != claimed:
            c.fail("HTTP_PLAN_CHANGED", "HTTP计划摘要不一致。", 409)
        return value, plan, raw

    # 回读完整状态链，再核请求摘要及工作区绑定，不仅凭最新状态文件名认定任务身份。
    def task(self, identifier):
        directory = self.directory("tasks", identifier)
        request = self.record("tasks", identifier, "request.json")
        state = load_state(directory)
        if state["request_sha256"] != c.digest(c.encoded(request)) or state["workspace"] != self.workspace:
            c.fail("HTTP_TASK_CHANGED", "HTTP任务身份或事件不一致，保留责任。", 409)
        return request, state


# 先验证旧链，新增事件引用前一事件实际落盘字节摘要；同卷临时文件经排他链接发布，不覆盖旧事件。
def append_state(directory, state):
    directory = ordinary(directory)
    events = ordinary(directory / "events")
    events.mkdir(parents=True, exist_ok=True)
    files = sorted(events.glob("*.json"))
    if len(files) >= 500:
        c.fail("HTTP_EVENT_LIMIT", "HTTP事件预算用尽，保留原责任。", 409)
    previous = None
    if files:
        load_state(directory)
        # 只有已有后件引用时，重排前件原字节会破坏后件绑定；不把自引用以外的链检查称独立防篡改证明。
        previous = c.digest(files[-1].read_bytes())
    record = {"schema": "security-http-event/v1", "sequence": len(files),
              "previous_sha256": previous, "recorded_at": timestamp(), "state": state}
    temporary = ordinary(events / (uuid.uuid4().hex + ".part"))
    try:
        save_new(temporary, c.encoded(record))
        # Publish complete bytes exclusively; a reader cannot see a half JSON event.
        os.link(temporary, ordinary(events / f"{len(files):06d}.json"))
    finally:
        temporary.unlink(missing_ok=True)


# 事件必须连续编号且前件摘要、任务ID和状态schema相符；这核链与形状，不代替容器退出事实。
def load_state(directory):
    files = sorted(ordinary(directory / "events").glob("*.json"))
    if not files or len(files) > 500:
        c.fail("HTTP_EVENT_MISSING", "HTTP事件缺失或超限，保留执行责任。", 409)
    previous = None
    for index, path in enumerate(files):
        ordinary(path)
        if path.stat().st_size > 128 * 1024:
            c.fail("HTTP_EVENT_SIZE", "HTTP事件超限。", 409)
        raw = path.read_bytes()
        value = read_json(path)
        if (path.name != f"{index:06d}.json" or value.get("schema") != "security-http-event/v1"
                or value.get("sequence") != index or value.get("previous_sha256") != previous
                or value.get("state", {}).get("id") != directory.name
                or value.get("state", {}).get("schema") != "security-http-task-state/v1"):
            c.fail("HTTP_EVENT_CHANGED", "HTTP事件链不一致，不能释放责任。", 409)
        state = value["state"]
        previous = c.digest(raw)
    return state


# 仅终态且exit_confirmed才继续核具名回执的登记字节、请求／容器绑定及退出分支。
# 从未创建、当前原ID缺席、观察未启动后移除、观察退出后移除分开接受；不因此补历史应用事务关闭。
def released(directory, state):
    if state.get("status") not in TERMINAL or state.get("exit_confirmed") is not True:
        return False
    name = state.get("release_receipt")
    if type(name) is not str or (name not in {"cleanup.json", "reconciliation.json"}
            and not re.fullmatch(r"reconciliation-[0-9a-f]{32}\.json", name)):
        return False
    try:
        raw = ordinary(directory / name).read_bytes()
        item = state["artifacts"][name]
        if len(raw) != item["bytes"] or c.digest(raw) != item["sha256"]:
            return False
        receipt = read_json(directory / name)
        return (receipt["task_id"] == state["id"] and receipt["request_sha256"] == state["request_sha256"]
                and receipt["container"] == state.get("container") and receipt["exit_confirmed"] is True
                and receipt["helpers_exit_confirmed"] is True
                and receipt["create_intent"] is state.get("create_intent")
                and (not receipt["create_intent"] or
                     receipt.get("creation_absence_confirmed") is True and receipt["container"] is None or
                     receipt.get("resource_absence_confirmed") is True or
                     receipt.get("created_without_start_observed") is True and receipt.get("container_removed") is True or
                     receipt.get("container_exit_observed") is True and receipt.get("container_removed") is True))
    except (OSError, ValueError, KeyError, TypeError):
        return False


# 检查所有工作区的任务链及释放回执；未解释成员或读取异常保守返回仍有责任，不以无法读取当没有活动。
def has_retained_responsibility(root):
    here = base(root)
    if not here.exists():
        return False
    try:
        for workspace in here.iterdir():
            ordinary(workspace)
            if not workspace.is_dir():
                return True
            tasks = ordinary(workspace / "tasks")
            if not tasks.exists():
                continue
            for directory in tasks.iterdir():
                ordinary(directory)
                if not directory.is_dir() or not ID.fullmatch(directory.name) or not directory.name.startswith("ht-"):
                    return True
                state = load_state(directory)
                if not released(directory, state):
                    return True
    except Exception:
        return True
    return False

