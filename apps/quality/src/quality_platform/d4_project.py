# D4三文件项目声明的封闭编译与具名源文件核对；不从声明取得执行权，也不自动准备环境。
"""Closed three-file D4 project declarations, with no target execution.

Successful parsing establishes neither a prepared environment nor authorization.
The trusted environment registry resolves ``environment_ref``; YAML cannot select
an interpreter, shell, mount, network endpoint, control credential or plugin code.
Source verification only reads registered original files and computes SHA256.
"""
from __future__ import annotations

from copy import deepcopy
from decimal import Decimal, InvalidOperation
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
from urllib.parse import unquote
from uuid import UUID

import yaml
from yaml.events import AliasEvent, MappingStartEvent, ScalarEvent, SequenceStartEvent

from .d4_flow import FlowValidationError, validate_flow


PROFILE = "d4-linux-private-v1"
FILES = ("startup.yaml", "business_rules.yaml", "identity_data.yaml")
MAX_BYTES = 65536
MAX_DEPTH = 16
MAX_NODES = 4096
_REF = re.compile(r"[A-Za-z][A-Za-z0-9_.:-]{0,127}\Z")
_ID = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}\Z")
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_REVISION = re.compile(r"[0-9a-f]{40}\Z")
_PARAM = re.compile(r"\{[A-Za-z_][A-Za-z0-9_]*\}\Z")
_JSON_TAGS = frozenset("tag:yaml.org,2002:" + name for name in
                       ("map", "seq", "str", "null", "bool", "int", "float"))
_MEDIA = frozenset({"application/json", "application/yaml"})
_BAD_COMMANDS = frozenset({"shell", "dbshell", "exec", "eval", "install", "pip", "pip3"})


class ProjectValidationError(ValueError):
    """Input is outside the frozen declarative project profile."""


def _fail(code):
    # Codes deliberately exclude credential values and attacker-controlled text.
    raise ProjectValidationError(code)


def _fields(value, required, optional=()):
    if type(value) is not dict or not set(required) <= set(value) or set(value) - set(required) - set(optional):
        _fail("PROJECT_FIELDS_INVALID")


def _text(value, maximum=1024, *, empty=False):
    if (type(value) is not str or len(value) > maximum or not value and not empty
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        _fail("PROJECT_TEXT_INVALID")
    return value


def _ref(value):
    if type(value) is not str or not _REF.fullmatch(value):
        _fail("PROJECT_OPAQUE_REFERENCE_REQUIRED")


def _hash(value):
    if type(value) is not str or not _HASH.fullmatch(value):
        _fail("PROJECT_SHA256_INVALID")


def _seconds(value):
    if (type(value) not in {int, float} or not 0 < value <= 3600
            or type(value) is float and not math.isfinite(value)):
        _fail("PROJECT_TIMEOUT_INVALID")


# 解析结构须是有界JSON图，活动节点环与非有限数均拒绝。
def _json(value):
    count, active = 0, set()

    def visit(item, depth):
        nonlocal count
        count += 1
        if depth > MAX_DEPTH or count > MAX_NODES:
            _fail("PROJECT_STRUCTURE_LIMIT")
        if item is None or type(item) in {str, bool, int}:
            return
        if type(item) is float:
            if not math.isfinite(item):
                _fail("PROJECT_NONFINITE_DENIED")
            return
        if type(item) not in {list, dict}:
            _fail("PROJECT_NON_JSON_VALUE")
        marker = id(item)
        if marker in active:
            _fail("PROJECT_CYCLE_DENIED")
        active.add(marker)
        if type(item) is dict:
            for key, child in item.items():
                if type(key) is not str:
                    _fail("PROJECT_STRING_KEYS_REQUIRED")
                visit(key, depth + 1)
                visit(child, depth + 1)
        else:
            for child in item:
                visit(child, depth + 1)
        active.remove(marker)

    visit(value, 0)
    try:
        raw = json.dumps(value, ensure_ascii=False, allow_nan=False,
                         separators=(",", ":")).encode("utf-8", errors="strict")
    except (UnicodeError, TypeError, ValueError, OverflowError):
        _fail("PROJECT_NON_JSON_VALUE")
    if len(raw) > MAX_BYTES:
        _fail("PROJECT_SIZE_LIMIT")


class _StrictLoader(yaml.SafeLoader):
    pass


def _mapping(loader, node):
    result = {}
    yield result
    for key_node, value_node in node.value:
        if key_node.tag == "tag:yaml.org,2002:merge":
            _fail("PROJECT_YAML_MERGE_DENIED")
        key = loader.construct_object(key_node, deep=True)
        if type(key) is not str:
            _fail("PROJECT_STRING_KEYS_REQUIRED")
        if key in result:
            _fail("PROJECT_YAML_DUPLICATE_KEY")
        result[key] = loader.construct_object(value_node, deep=False)


_StrictLoader.add_constructor("tag:yaml.org,2002:map", _mapping)


def _float(loader, node):
    token = node.value.replace("_", "")
    try:
        value = float(token)
        if not math.isfinite(value):
            _fail("PROJECT_NONFINITE_DENIED")
        if Decimal(str(value)) != Decimal(token):
            _fail("PROJECT_NUMBER_PRECISION_UNSUPPORTED")
        return value
    except ProjectValidationError:
        raise
    except (ValueError, InvalidOperation):
        _fail("PROJECT_NUMBER_PRECISION_UNSUPPORTED")


_StrictLoader.add_constructor("tag:yaml.org,2002:float", _float)


# 先按事件拒绝别名／anchor／陌生tag，再用严格loader读有限JSON形状，不构造任意Python对象。
def _load_yaml(raw):
    if len(raw) > MAX_BYTES:
        _fail("PROJECT_SIZE_LIMIT")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeError:
        _fail("PROJECT_UTF8_REQUIRED")
    try:
        depth, count = 0, 0
        for event in yaml.parse(text, Loader=_StrictLoader):
            if isinstance(event, AliasEvent):
                _fail("PROJECT_YAML_ALIAS_DENIED")
            if isinstance(event, (ScalarEvent, MappingStartEvent, SequenceStartEvent)):
                count += 1
                if count > MAX_NODES:
                    _fail("PROJECT_STRUCTURE_LIMIT")
                if event.anchor is not None:
                    _fail("PROJECT_YAML_ANCHOR_DENIED")
                if event.tag is not None and event.tag not in _JSON_TAGS:
                    _fail("PROJECT_YAML_TAG_DENIED")
            if isinstance(event, (MappingStartEvent, SequenceStartEvent)):
                depth += 1
                if depth > MAX_DEPTH + 1:
                    _fail("PROJECT_STRUCTURE_LIMIT")
            elif isinstance(event, (yaml.events.MappingEndEvent, yaml.events.SequenceEndEvent)):
                depth -= 1
        value = yaml.load(text, Loader=_StrictLoader)
    except ProjectValidationError:
        raise
    except (yaml.YAMLError, ValueError, TypeError, OverflowError, RecursionError):
        _fail("PROJECT_YAML_PARSE_ERROR")
    _json(value)
    return value


def _relative(value, *, dot=False):
    _text(value, 1024)
    if dot and value == ".":
        return value
    if (value.startswith("/") or "\\" in value or ":" in value or "%" in value
            or any(part in {"", ".", ".."} for part in value.split("/"))
            or any(char in value for char in "*?[]{}")):
        _fail("PROJECT_RELATIVE_PATH_REQUIRED")
    return value


def _http_path(path, *, template=False):
    _text(path, 2048)
    if (not path.startswith("/") or "//" in path or "\\" in path or "?" in path or "#" in path
            or re.search(r"%(?![0-9a-fA-F]{2})", path)):
        _fail("PROJECT_HTTP_PATH_INVALID")
    try:
        decoded = unquote(path, encoding="utf-8", errors="strict")
    except UnicodeError:
        _fail("PROJECT_HTTP_PATH_INVALID")
    if (any(ord(char) < 32 or ord(char) == 127 for char in decoded)
            or any(char in decoded for char in "\\%?#") or "//" in decoded
            or any(part in {".", ".."} for part in decoded.split("/"))
            or re.search(r"%(?:2f|5c)", path, re.I)):
        _fail("PROJECT_HTTP_PATH_INVALID")
    for part in decoded.split("/"):
        if "{" in part or "}" in part:
            if not template or not _PARAM.fullmatch(part):
                _fail("PROJECT_HTTP_PATH_INVALID")
    return decoded


def _source(source):
    _fields(source, {"ref", "sha256", "locator"})
    _text(source["ref"], 2048)
    _text(source["locator"], 512)
    _hash(source["sha256"])


# 只登记原Python脚本、摘要及有界argv数据；环境注册层仍须核准确切命令，不能把此检查当执行授权。
def _command(command):
    _fields(command, {"script", "sha256", "argv"})
    _relative(command["script"])
    if not command["script"].endswith(".py"):
        _fail("PROJECT_ORIGINAL_PYTHON_SCRIPT_REQUIRED")
    _hash(command["sha256"])
    argv = command["argv"]
    if type(argv) is not list or len(argv) > 32:
        _fail("PROJECT_COMMAND_ARGV_INVALID")
    for token in argv:
        _text(token, 2048)
        # These are argv data, never a shell command. The prepared registry must
        # additionally register the exact permitted original management argv.
        if (token.lower() in _BAD_COMMANDS or token in {"-c", "-m"}
                or any(char in token for char in ";|&`<>\r\n") or "$(" in token):
            _fail("PROJECT_COMMAND_COMPOSITION_DENIED")


def _pytest_node(node):
    _text(node, 1024)
    parts = node.split("::")
    _relative(parts[0])
    if not parts[0].endswith(".py"):
        _fail("PROJECT_PYTEST_NODE_INVALID")
    if len(parts) > 3 or any(not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", part) for part in parts[1:]):
        _fail("PROJECT_PYTEST_NODE_INVALID")


# 固定profile、快照、超时和就绪探针形状；运行总窗约束子期限，不把语法有效当服务就绪。
def _startup(startup):
    _fields(startup, {"schema", "profile", "target_ref", "instance_ref", "snapshot",
                      "environment_ref", "cwd", "initialize", "serve", "pytest", "readiness", "timeouts"})
    if startup["schema"] != "d4-startup/v1" or startup["profile"] != PROFILE:
        _fail("PROJECT_STARTUP_PROFILE_UNSUPPORTED")
    for key in ("target_ref", "environment_ref"):
        _ref(startup[key])
    try:
        instance = startup["instance_ref"]
        if type(instance) is not str or str(UUID(instance)) != instance:
            _fail("PROJECT_INSTANCE_UUID_INVALID")
    except (ValueError, AttributeError, TypeError):
        _fail("PROJECT_INSTANCE_UUID_INVALID")
    snapshot = startup["snapshot"]
    _fields(snapshot, {"source_ref", "revision", "tree_sha256"})
    _text(snapshot["source_ref"], 2048)
    if type(snapshot["revision"]) is not str or not _REVISION.fullmatch(snapshot["revision"]):
        _fail("PROJECT_REVISION_INVALID")
    _hash(snapshot["tree_sha256"])
    _relative(startup["cwd"], dot=True)
    initialize = startup["initialize"]
    if type(initialize) is not list or len(initialize) > 8:
        _fail("PROJECT_INITIALIZATION_LIMIT")
    for command in initialize:
        _command(command)
    _command(startup["serve"])
    tests = startup["pytest"]
    _fields(tests, {"paths", "plugins", "timeout_seconds"})
    if type(tests["paths"]) is not list or not 1 <= len(tests["paths"]) <= 16:
        _fail("PROJECT_PYTEST_PATH_LIMIT")
    if len(set(map(str, tests["paths"]))) != len(tests["paths"]):
        _fail("PROJECT_PYTEST_NODE_DUPLICATE")
    for node in tests["paths"]:
        _pytest_node(node)
    if type(tests["plugins"]) is not list or tests["plugins"] not in ([], ["django"]):
        _fail("PROJECT_PYTEST_PLUGIN_UNREGISTERED")
    _seconds(tests["timeout_seconds"])
    timeouts = startup["timeouts"]
    _fields(timeouts, {"run_seconds", "request_seconds", "stop_seconds"})
    for value in timeouts.values():
        _seconds(value)
    if max(tests["timeout_seconds"], timeouts["request_seconds"], timeouts["stop_seconds"]) > timeouts["run_seconds"]:
        _fail("PROJECT_TIMEOUT_EXCEEDS_RUN")
    ready = startup["readiness"]
    _fields(ready, {"path", "status", "identity_ref", "attempts", "timeout_seconds", "interval_seconds"})
    _http_path(ready["path"])
    if type(ready["status"]) is not int or not 100 <= ready["status"] <= 599:
        _fail("PROJECT_STATUS_INVALID")
    _ref(ready["identity_ref"])
    if type(ready["attempts"]) is not int or not 1 <= ready["attempts"] <= 5:
        _fail("PROJECT_READINESS_ATTEMPTS_INVALID")
    _seconds(ready["timeout_seconds"])
    _seconds(ready["interval_seconds"])
    if (ready["attempts"] * ready["timeout_seconds"]
            + (ready["attempts"] - 1) * ready["interval_seconds"] > timeouts["run_seconds"]):
        _fail("PROJECT_READINESS_EXCEEDS_RUN")


# 当前仅登记GET响应契约，核模板路径与实例路径相配；请求／认证等不由此获得覆盖。
def _contract(contract, identities):
    _fields(contract, {"schema_path", "document_media_type", "operation"}, {"schema_query"})
    _http_path(contract["schema_path"])
    if type(contract["document_media_type"]) is not str or contract["document_media_type"] not in _MEDIA:
        _fail("PROJECT_CONTRACT_MEDIA_UNSUPPORTED")
    operation = contract["operation"]
    _fields(operation, {"method", "path_template", "path", "identity_ref", "expected_status", "source"})
    if operation["method"] != "GET":
        _fail("PROJECT_CONTRACT_METHOD_UNSUPPORTED")
    template = _http_path(operation["path_template"], template=True).split("/")
    actual = _http_path(operation["path"]).split("/")
    if len(template) != len(actual) or any(
            not observed if _PARAM.fullmatch(expected) else expected != observed
            for expected, observed in zip(template, actual)):
        _fail("PROJECT_CONTRACT_PATH_MISMATCH")
    if type(operation["identity_ref"]) is not str or operation["identity_ref"] not in identities:
        _fail("PROJECT_IDENTITY_REFERENCE_MISSING")
    if type(operation["expected_status"]) is not int or not 100 <= operation["expected_status"] <= 599:
        _fail("PROJECT_STATUS_INVALID")
    _source(operation["source"])
    if "schema_query" in contract:
        query = contract["schema_query"]
        if type(query) is not dict or len(query) > 16:
            _fail("PROJECT_SCHEMA_QUERY_INVALID")
        for key, value in query.items():
            _text(key, 128)
            if value is not None and type(value) not in {str, int, float, bool}:
                _fail("PROJECT_SCHEMA_QUERY_INVALID")
            if type(value) is str:
                _text(value, 1024, empty=True)


# 三份声明整体编译成脱离输入的JSON快照；身份只含凭据引用，摘要声明不等于实际源字节已核。
def validate_project(startup, business, identity):
    """Validate declarations and return a detached, JSON-only compilation.

    This function has no file, process, socket, environment or credential access.
    Hash declarations identify expected sources, not verified source contents.
    """
    for item in (startup, business, identity):
        _json(item)
    _startup(startup)
    _fields(business, {"schema", "flow", "contract"}, {"http_headers"})
    if business["schema"] != "d4-business-rules/v1":
        _fail("PROJECT_BUSINESS_SCHEMA_UNSUPPORTED")
    headers = business.get("http_headers", {"Accept": "application/json"})
    if type(headers) is not dict or set(headers) != {"Accept"}:
        _fail("PROJECT_HTTP_HEADER_DENIED")
    _text(headers["Accept"], 128)
    _fields(identity, {"schema", "identities", "data"}, {"fixtures"})
    if identity["schema"] != "d4-identity-data/v1":
        _fail("PROJECT_IDENTITY_SCHEMA_UNSUPPORTED")
    try:
        compiled = validate_flow(business["flow"], identity["identities"], identity["data"])
    except FlowValidationError as error:
        raise ProjectValidationError("PROJECT_FLOW_INVALID:" + str(error)) from error
    identities = identity["identities"]
    if startup["readiness"]["identity_ref"] not in identities:
        _fail("PROJECT_IDENTITY_REFERENCE_MISSING")
    _contract(business["contract"], identities)
    fixtures = identity.get("fixtures", [])
    if type(fixtures) is not list or len(fixtures) > 32:
        _fail("PROJECT_FIXTURE_LIMIT")
    seen = set()
    for fixture in fixtures:
        _fields(fixture, {"path", "sha256", "source"})
        _relative(fixture["path"])
        _hash(fixture["sha256"])
        _source(fixture["source"])
        if fixture["path"] in seen:
            _fail("PROJECT_FIXTURE_DUPLICATE")
        seen.add(fixture["path"])
    return deepcopy({"schema": "d4-project-config/v1", "startup": startup,
                     "contract": business["contract"], "identities": identities,
                     "data": identity["data"], "fixtures": fixtures,
                     "compiled_flow": compiled, "http_headers": headers})


# 逐层lstat拒绝软链接与Windows重解析点，不以resolve后落点掩盖路径别名。
def _no_links(path):
    """Reject symlinks and Windows reparse points in every existing component."""
    path = Path(os.path.abspath(os.fspath(path)))
    for component in reversed((path,) + tuple(path.parents)):
        try:
            info = component.lstat()
        except OSError as error:
            raise ProjectValidationError("PROJECT_PATH_UNAVAILABLE") from error
        if (stat.S_ISLNK(info.st_mode)
                or getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)):
            _fail("PROJECT_LINK_OR_REPARSE_DENIED")
    return path


def _signature(info):
    return info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns


# 用打开前／句柄／读取后签名对照普通文件，并可只流式取摘要；变化或不可读即拒绝。
def _read_regular(path, *, limit=None, digest_only=False):
    path = _no_links(path)
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        _fail("PROJECT_REGULAR_FILE_REQUIRED")
    if limit is not None and before.st_size > limit:
        _fail("PROJECT_SIZE_LIMIT")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
        with os.fdopen(descriptor, "rb") as stream:
            opened = os.fstat(stream.fileno())
            if not stat.S_ISREG(opened.st_mode) or _signature(before) != _signature(opened):
                _fail("PROJECT_SOURCE_CHANGED")
            digest, chunks, size = hashlib.sha256(), [], 0
            while chunk := stream.read(65536):
                size += len(chunk)
                if limit is not None and size > limit:
                    _fail("PROJECT_SIZE_LIMIT")
                digest.update(chunk)
                if not digest_only:
                    chunks.append(chunk)
            after = os.fstat(stream.fileno())
        _no_links(path)
        if _signature(before) != _signature(after) or _signature(after) != _signature(path.lstat()):
            _fail("PROJECT_SOURCE_CHANGED")
        return b"".join(chunks), digest.hexdigest(), size
    except ProjectValidationError:
        raise
    except OSError as error:
        raise ProjectValidationError("PROJECT_FILE_READ_FAILED") from error


def _inside(child, parent):
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


# 平台外目录必须恰好三份YAML，读取前后再核成员；第四文件不能被静默忽略。
def load_project_config(config_dir, *, platform_root):
    """Load exactly three ordinary YAML files outside the frozen platform."""
    config = _no_links(config_dir)
    platform = _no_links(platform_root)
    if not config.is_dir() or not platform.is_dir():
        _fail("PROJECT_DIRECTORY_REQUIRED")
    if _inside(config, platform):
        _fail("PROJECT_CONFIG_INSIDE_PLATFORM_DENIED")
    try:
        entries = list(config.iterdir())
    except OSError as error:
        raise ProjectValidationError("PROJECT_DIRECTORY_UNAVAILABLE") from error
    if {entry.name for entry in entries} != set(FILES) or len(entries) != len(FILES):
        _fail("PROJECT_EXACTLY_THREE_FILES_REQUIRED")
    parsed, digests = {}, {}
    for name in FILES:
        raw, digest, _size = _read_regular(config / name, limit=MAX_BYTES)
        parsed[name], digests[name] = _load_yaml(raw), digest
    # Check again after reading so an added fourth file cannot pass unnoticed.
    _no_links(config)
    if {entry.name for entry in config.iterdir()} != set(FILES):
        _fail("PROJECT_CONFIG_CHANGED")
    result = validate_project(*(parsed[name] for name in FILES))
    result["input_sha256"] = digests
    return result


# 只核登记的初始化／服务脚本及fixture，完整源码树和环境仍由注册层另核，不据此声称项目可运行。
def verify_source_files(source_root, project):
    """Read/hash registered original scripts and fixtures, without execution.

    The complete source-tree snapshot is checked by the trusted registration
    layer separately; this result does not attest a full checkout or environment.
    """
    if type(project) is not dict or project.get("schema") != "d4-project-config/v1":
        _fail("PROJECT_COMPILATION_REQUIRED")
    root = _no_links(source_root)
    if not root.is_dir():
        _fail("PROJECT_DIRECTORY_REQUIRED")
    platform = Path(__file__).resolve().parents[2]
    if _inside(root, platform):
        _fail("PROJECT_PLATFORM_SCRIPT_DENIED")
    startup = project.get("startup")
    _startup(startup)
    fixtures = project.get("fixtures", [])
    if type(fixtures) is not list or len(fixtures) > 32:
        _fail("PROJECT_FIXTURE_LIMIT")
    cwd = root if startup["cwd"] == "." else root.joinpath(*startup["cwd"].split("/"))
    cwd = _no_links(cwd)
    if not cwd.is_dir() or not _inside(cwd, root):
        _fail("PROJECT_SOURCE_BOUNDARY_DENIED")
    registered = {}

    def register(relative, expected, kind):
        _relative(relative)
        _hash(expected)
        if relative in registered and registered[relative]["sha256"] != expected:
            _fail("PROJECT_SOURCE_DIGEST_CONFLICT")
        registered.setdefault(relative, {"sha256": expected, "kinds": []})["kinds"].append(kind)

    for index, command in enumerate(startup["initialize"] + [startup["serve"]]):
        path = cwd.joinpath(*command["script"].split("/"))
        register(path.relative_to(root).as_posix(), command["sha256"],
                 "serve" if index == len(startup["initialize"]) else "initialize")
    for fixture in fixtures:
        _fields(fixture, {"path", "sha256", "source"})
        _source(fixture["source"])
        register(fixture["path"], fixture["sha256"], "fixture")
    verified = []
    for relative, expected in sorted(registered.items()):
        path = root.joinpath(*relative.split("/"))
        if _inside(path, platform):
            _fail("PROJECT_PLATFORM_SCRIPT_DENIED")
        _raw, digest, size = _read_regular(path, digest_only=True)
        if digest != expected["sha256"]:
            _fail("PROJECT_SOURCE_DIGEST_MISMATCH")
        verified.append({"path": relative, "sha256": digest, "bytes": size,
                         "kinds": sorted(set(expected["kinds"]))})
    return {"schema": "d4-source-files-verification/v1", "verified": True,
            "executed": False, "files": verified}
