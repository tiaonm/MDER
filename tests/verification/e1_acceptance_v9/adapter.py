# 本地验收适配的确定性核对函数，不启动进程；选择声明必须与真实context／builder观察相互绑定。
"""D66 deterministic local selection and evidence projection; no process creation."""

import re

from .receipts import ContractError, require


CONTEXT_FORMAT = '{"Name":{{json .Name}},"Host":{{json .Endpoints.docker.Host}}}'
POLICY_FIELDS = frozenset(("context_name", "engine_endpoint", "builder_name", "driver",
                           "node_name", "node_endpoint", "node_status", "text_format"))
LOCAL_PIPE = "npipe:////./pipe/dockerDesktopLinuxEngine"
RESOURCE_MINIMUM = {
    "windows_available_ram": 4_294_967_296,
    "linux_mem_available": 2_147_483_648,
    "evidence_free_bytes": 2_147_483_648,
    "docker_data_free": 2_147_483_648,
    "shared_host_free_bytes": 4_294_967_296,
}


# 字段封闭且只允许固定Docker Desktop本地管道、driver及节点布局，不退回默认远程context。
def selection_policy(value):
    require(type(value) is dict and set(value) == POLICY_FIELDS,
            "SELECTION", "exact frozen local selection fields required")
    require(all(type(x) is str for x in value.values()), "SELECTION", "string selection fields required")
    for field in ("context_name", "builder_name", "node_name"):
        require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", value[field]) is not None,
                "SELECTION", "invalid explicit selection token")
    require(value["engine_endpoint"] == LOCAL_PIPE and value["driver"] == "docker"
            and value["node_status"] == "running"
            and value["node_endpoint"] == value["context_name"]
            and value["text_format"] == "buildx-inspect-text/1",
            "SELECTION", "only the frozen local Docker node profile is supported")
    return dict(value)


# 实际context名称与端点均须精确相同，不能仅凭别名看起来本地就放行。
def context_projection(observed, selection):
    p = selection_policy(selection)
    require(type(observed) is dict and set(observed) == {"Name", "Host"}
            and observed["Name"] == p["context_name"] and observed["Host"] == p["engine_endpoint"],
            "CONTEXT", "actual selected context/name/endpoint differs; no fallback")
    return dict(observed)


# 解析固定buildx文本契约而非假定有inspect JSON；原字节保留，视图只归一CRLF。
# 只接受一个明确节点及linux/amd64；未知根字段、诊断横幅或新布局须先修订契约，不能宽松忽略。
def builder_projection(raw, selection):
    """Parse the recorded CLI text contract, not an assumed inspect JSON flag.

    Context alias locality is established separately by context_projection().
    The original bytes remain with the command record; only this view normalizes CRLF.
    """
    p = selection_policy(selection)
    require(type(raw) is bytes and 0 < len(raw) <= 65_536 and raw.endswith(b"\n"),
            "BUILDER_TEXT", "bounded complete inspect bytes required")
    require(not raw.startswith(b"\xef\xbb\xbf") and b"\x00" not in raw,
            "BUILDER_TEXT", "unexpected inspect BOM/control bytes")
    try:
        text = raw.decode("utf-8").replace("\r\n", "\n")
    except UnicodeError as error:
        raise ContractError("BUILDER_TEXT", "inspect is not UTF-8") from error
    require(all(ord(c) >= 32 or c in "\n\t" for c in text), "BUILDER_TEXT", "inspect controls forbidden")
    lines = text.splitlines()
    boundaries = [i for i, line in enumerate(lines) if line == "Nodes:"]
    require(len(boundaries) == 1, "BUILDER_TEXT", "one node section required")
    root = {}
    for line in lines[:boundaries[0]]:
        if not line.strip():
            continue
        match = re.fullmatch(r"(Name|Driver|Last Activity):[ \t]*(.*?)[ \t]*", line)
        require(match is not None, "BUILDER_TEXT", "unexpected root field or diagnostic banner")
        name, value = match.groups()
        require(name not in root and value, "BUILDER_TEXT", "duplicate/empty root field")
        root[name] = value
    require(root.get("Name") == p["builder_name"] and root.get("Driver") == p["driver"],
            "BUILDER_BINDING", "actual named builder or driver differs")
    nodes, current = [], None
    for line in lines[boundaries[0] + 1:]:
        if not line.strip():
            continue
        # Indented labels/device descriptions are not additional node identity fields.
        if line.startswith((" ", "\t")):
            continue
        match = re.fullmatch(r"(Name|Endpoint|Status|Platforms):[ \t]*(.*?)[ \t]*", line)
        if match:
            name, value = match.groups()
            if name == "Name":
                current = {}
                nodes.append(current)
            require(current is not None and name not in current and value,
                    "BUILDER_TEXT", "duplicate/empty identity or node start missing")
            current[name] = value
            continue
        require(current is not None and (line.startswith(("BuildKit:", "BuildKit version:",
                "Labels:", "Devices:", "Driver Options:", "Flags:"))
                or re.fullmatch(r"GC Policy rule#[0-9]+:", line) is not None),
                "BUILDER_TEXT", "unknown inspect layout; revise format explicitly")
    require(len(nodes) == 1, "BUILDER_BINDING", "one explicitly selected node required")
    node = nodes[0]
    require(set(node) == {"Name", "Endpoint", "Status", "Platforms"}
            and node["Name"] == p["node_name"] and node["Endpoint"] == p["node_endpoint"]
            and node["Status"] == p["node_status"],
            "BUILDER_BINDING", "node identity/endpoint/running state differs")
    platforms = [x.strip().rstrip("*") for x in node["Platforms"].split(",")]
    require("linux/amd64" in platforms, "BUILDER_BINDING", "selected node lacks required platform")
    return {"format": p["text_format"], "builder_name": root["Name"], "driver": root["Driver"],
            "node": dict(node), "requires_matching_context_observation": True}


# 固定具名builder查询参数，不使用当前默认builder。
def inspect_args(selection):
    p = selection_policy(selection)
    return ["buildx", "inspect", p["builder_name"]]


# builder选择只能注入一次，拒绝tail自行覆盖已核选择。
def build_args(selection, tail):
    p = selection_policy(selection)
    require(type(tail) in (tuple, list) and tail
            and all(type(v) is str for v in tail)
            and not any(v == "--builder" or v.startswith("--builder=") for v in tail),
            "DOCKER_ARGUMENTS", "build selection must be inserted exactly once")
    return ["buildx", "build", "--builder=" + p["builder_name"], *tail]


# 只构造已登记操作的参数向量；禁止操作体覆盖context／host／config，构造本身不执行Docker。
def native_argv(executable, selection, operation):
    p = selection_policy(selection)
    op = list(operation)
    require(op and all(type(x) is str for x in op), "DOCKER_ARGUMENTS", "explicit argument vector required")
    require(not any(x in ("--context", "--host", "--config", "-H")
            or x.startswith(("--context=", "--host=", "--config=", "-H")) for x in op),
            "DOCKER_ARGUMENTS", "operation cannot override bound client/context")
    pair = tuple(op[:2])
    simple = op[0] in ("version", "info")
    allowed = {("context", "inspect"), ("buildx", "version"), ("buildx", "inspect"),
               ("buildx", "build"), ("image", "inspect"), ("image", "pull"), ("image", "save")}
    allowed.update(("container", action) for action in ("create", "inspect", "start", "wait", "rm", "stop", "kill"))
    require(simple or pair in allowed, "DOCKER_ARGUMENTS", "operation is outside the frozen tool contract")
    if pair == ("context", "inspect"):
        require(op == ["context", "inspect", p["context_name"], "--format", CONTEXT_FORMAT],
                "DOCKER_ARGUMENTS", "context inspect must name the exact bound context")
    elif pair == ("buildx", "inspect"):
        require(op == inspect_args(p), "DOCKER_ARGUMENTS", "inspect must name the bound builder")
    elif pair == ("buildx", "build"):
        selectors = [x for x in op if x == "--builder" or x.startswith("--builder=")]
        require(selectors == ["--builder=" + p["builder_name"]],
                "DOCKER_ARGUMENTS", "build must select the same inspected builder")
    return [str(executable), "--context=" + p["context_name"], *op]


# 父侧回读已存argv时重新用同契约重建相等比较，不能从命令描述字符串猜真实选择。
def command_operation(argv, selection):
    """Decode only this version's explicitly scoped Docker commands for parent replay."""
    require(type(argv) is list and argv and all(type(x) is str for x in argv),
            "DOCKER_ARGUMENTS", "saved command vector required")
    if argv[0].replace("\\", "/").rsplit("/", 1)[-1].lower() not in ("docker", "docker.exe"):
        return None
    require(len(argv) >= 3 and native_argv(argv[0], selection, argv[2:]) == argv,
            "DOCKER_ARGUMENTS", "saved Docker command missing or changing bound context")
    return argv[2:]


# 必须恰有一条MemAvailable并且单位kB，转换为字节；不拿MemTotal替代可用内存。
def linux_available(raw):
    require(type(raw) is bytes and len(raw) <= 1_048_576, "RESOURCE", "bounded memory bytes required")
    lines = [line for line in raw.splitlines() if line.startswith(b"MemAvailable:")]
    require(len(lines) == 1, "RESOURCE", "one actual MemAvailable field required")
    match = re.fullmatch(rb"MemAvailable:[ \t]+([0-9]+)[ \t]+kB[ \t]*", lines[0])
    require(match is not None, "RESOURCE", "invalid memory unit/value")
    return int(match.group(1)) * 1024


# 只接受单文件系统POSIX df行，并按1024字节块转换可用量；未知格式不补0。
def df_available(raw):
    require(type(raw) is bytes and len(raw) <= 1_048_576, "RESOURCE", "bounded df bytes required")
    try:
        lines = [line for line in raw.decode("utf-8").splitlines() if line.strip()]
    except UnicodeError as error:
        raise ContractError("RESOURCE", "df is not UTF-8") from error
    require(len(lines) == 2, "RESOURCE", "one actual POSIX df filesystem row required")
    fields = lines[1].split()
    require(len(fields) >= 6 and all(x.isascii() and x.isdigit() for x in fields[1:4])
            and fields[4].endswith("%") and fields[4][:-1].isdigit(), "RESOURCE", "invalid df columns")
    return int(fields[3]) * 1024


# 先把真实资源观察与短缺写入回执，再因不足拒绝，失败不能丢掉不利证据。
def record_resource(kind, actual, writer):
    require(kind in RESOURCE_MINIMUM and type(actual) is int and actual >= 0,
            "RESOURCE", "actual nonnegative integer resource observation required")
    minimum = RESOURCE_MINIMUM[kind]
    row = {"kind": kind, "actual_bytes": actual, "required_bytes": minimum,
           "sufficient": actual >= minimum, "scope": "current observation only"}
    writer(row)  # Persist the real shortfall before raising, not after all resources pass.
    require(row["sufficient"], "RESOURCE", kind + " below frozen threshold")
    return row


# 命令未观察退出、资源未完整收尾、创建后无资源账或物化构建／拉取超时都保留unknown。
# 无资源列表不自动等于无残留，需结合实际已记录操作判断。
def cleanup_unknown(records, resources, selection, phase):
    if any(not x.get("exit_seen") for x in records):
        return True
    if any(not all(x.get(k) is True for k in
               ("exit_seen", "container_exited", "removed", "absent_after_remove")) for x in resources):
        return True
    operations = []
    try:
        for row in records:
            operations.append((row, command_operation(row["argv"], selection)))
    except (ContractError, KeyError, TypeError):
        return True
    if not resources and any(op is not None and op[:2] == ["container", "create"] for _, op in operations):
        return True
    return phase == "Materialize" and any(row.get("timed_out") and op is not None
            and op[:2] in (["buildx", "build"], ["image", "pull"]) for row, op in operations)
