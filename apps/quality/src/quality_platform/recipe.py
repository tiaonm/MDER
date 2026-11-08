# D1本地启动的封闭声明式配方；解析成功只表示字段及固定profile符合，不签发产品执行权限。
"""Strict declarative recipe for the approved, operator-controlled D1 profile.

Parsing a recipe grants no product execution authority. This module is only the
local D1 launch boundary; it never runs shell text, installs software or plugins.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import math
import os
from pathlib import Path
import re
import stat
import sys
from uuid import UUID


# 配方拒绝以稳定错误码表达，不回显可能含路径／秘密的完整输入。
class RecipeError(ValueError):
    # code留给CLI安全投影，底层错误文本不作为接口契约。
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


# 加载后不可变的已解析配方；记录实际配置及脚本SHA，不保留任意shell字符串。
@dataclass(frozen=True)
class Recipe:
    config_path: Path
    config_sha256: str
    profile: str
    target_ref: str
    interpreter: Path
    argv: tuple[str, ...]
    working_directory: Path
    host: str
    port: int
    health_path: str
    health_expected_status: int
    health_timeout_seconds: float
    health_interval_seconds: float
    health_response_limit_bytes: int
    stop_timeout_seconds: float
    script_path: Path
    script_sha256: str


# 字段集合必须恰好相等，缺字段和多余字段都拒绝，避免配置注入未定义行为。
def _mapping(value, keys, code="RECIPE_FIELDS_INVALID"):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise RecipeError(code)
    return value


# 路径／标识文本非空且有界，控制字符不能混进命令或文件名。
def _text(value):
    if (not isinstance(value, str) or not value or len(value) > 4096
            or any(ord(char) < 32 for char in value)):
        raise RecipeError("RECIPE_TEXT_INVALID")
    return value


# 仅接有限正数时长，排除bool、NaN、Infinity和超出profile上界的值。
def _seconds(value, *, maximum):
    if type(value) not in (int, float):
        raise RecipeError("RECIPE_DURATION_INVALID")
    try:
        result = float(value)
    except (OverflowError, ValueError):
        raise RecipeError("RECIPE_DURATION_INVALID") from None
    if not math.isfinite(result) or not 0 < result <= maximum:
        raise RecipeError("RECIPE_DURATION_INVALID")
    return result


# 先按词法路径逐级lstat，再resolve，避免解析时已跨过junction／符号链接而无法识别。
def _no_links(path: Path):
    """Inspect every lexical component before resolving junctions/symlinks."""
    absolute = path if path.is_absolute() else Path.cwd() / path
    current = Path(absolute.anchor)
    for part in absolute.parts[1:]:
        current = current / part
        try:
            info = current.lstat()
        except (OSError, ValueError):
            raise RecipeError("RECIPE_PATH_UNAVAILABLE") from None
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise RecipeError("RECIPE_LINK_OR_REPARSE_POINT")


# 以配置目录为相对基准核真实文件／目录，可要求输入在平台外，避免运行时写坏冻结发布。
def _path(value, base: Path, *, directory=False, platform_root=None):
    raw = Path(_text(value))
    path = raw if raw.is_absolute() else base / raw
    try:
        _no_links(path)
        resolved = path.resolve(strict=True)
        good = resolved.is_dir() if directory else resolved.is_file()
    except RecipeError:
        raise
    except (OSError, ValueError):
        raise RecipeError("RECIPE_PATH_UNAVAILABLE") from None
    if not good:
        raise RecipeError("RECIPE_DIRECTORY_REQUIRED" if directory else "RECIPE_FILE_REQUIRED")
    if platform_root is not None and resolved.is_relative_to(platform_root):
        raise RecipeError("RECIPE_INPUT_MUST_BE_OUTSIDE_PLATFORM")
    return resolved


# YAML只按有界安全数据读取，限制大小、深度、节点和标签，禁止anchor／alias扩展。
def _decode(raw: bytes):
    if not raw or len(raw) > 65536:
        raise RecipeError("RECIPE_SIZE_INVALID")
    try:
        import yaml
        from yaml.events import AliasEvent
        from yaml.nodes import MappingNode
    except ImportError:
        raise RecipeError("RECIPE_YAML_DEPENDENCY_REQUIRED") from None

    # 只接受map／seq及基本标量，不通过YAML tag构造任意Python对象。
    class RestrictedLoader(yaml.SafeLoader):
        depth = 0
        nodes = 0

        # 在节点组合前检查别名及复杂度，不能等对象全造完才计预算。
        def compose_node(self, parent, index):
            event = self.peek_event()
            if isinstance(event, AliasEvent) or getattr(event, "anchor", None) is not None:
                raise RecipeError("RECIPE_YAML_ALIAS_FORBIDDEN")
            self.depth += 1
            self.nodes += 1
            if self.depth > 12 or self.nodes > 256:
                raise RecipeError("RECIPE_YAML_COMPLEXITY_EXCEEDED")
            try:
                node = super().compose_node(parent, index)
                if node.tag not in {"tag:yaml.org,2002:" + name for name in
                                    ("map", "seq", "str", "int", "float", "bool", "null")}:
                    raise RecipeError("RECIPE_YAML_TAG_FORBIDDEN")
                return node
            finally:
                self.depth -= 1

        # 键必须为字符串且唯一，拒绝重复字段后值覆盖前值的歧义。
        def construct_mapping(self, node, deep=False):
            if not isinstance(node, MappingNode):
                raise RecipeError("RECIPE_FIELDS_INVALID")
            result = {}
            for key_node, value_node in node.value:
                key = self.construct_object(key_node, deep=True)
                if not isinstance(key, str):
                    raise RecipeError("RECIPE_STRING_KEYS_REQUIRED")
                if key in result:
                    raise RecipeError("RECIPE_DUPLICATE_KEY")
                result[key] = self.construct_object(value_node, deep=True)
            return result

    try:
        text = raw.decode("utf-8-sig", errors="strict")
        return yaml.load(text, Loader=RestrictedLoader)
    except RecipeError:
        raise
    except (UnicodeError, yaml.YAMLError, ValueError, TypeError, OverflowError, RecursionError):
        raise RecipeError("RECIPE_YAML_INVALID") from None


# 固定startup/v1与本机D1 profile，同一解释器、-B及具名Python脚本构成唯一命令形状。
# 只支持回环/health、进程内初始化及自有进程终止；配置和脚本字节SHA都绑定，不自动安装或扩权限。
def load_recipe(path: Path, *, platform_root: Path) -> Recipe:
    try:
        platform = Path(platform_root).resolve(strict=True)
    except (OSError, ValueError):
        raise RecipeError("PLATFORM_ROOT_UNAVAILABLE") from None
    config = _path(str(path), Path.cwd(), platform_root=platform)
    try:
        if config.stat().st_size > 65536:
            raise RecipeError("RECIPE_SIZE_INVALID")
        raw = config.read_bytes()
    except RecipeError:
        raise
    except OSError:
        raise RecipeError("RECIPE_FILE_UNREADABLE") from None
    value = _mapping(_decode(raw), ("schema", "profile", "target_ref", "ownership", "command",
        "environment_refs", "listen", "health", "initialize", "stop"))
    if (value["schema"] != "startup/v1" or value["profile"] != "d1-local-windows-v1"
            or value["ownership"] != "platform_started"):
        raise RecipeError("RECIPE_PROFILE_UNSUPPORTED")
    target_ref = _text(value["target_ref"])
    try:
        if str(UUID(target_ref)) != target_ref:
            raise ValueError
    except (ValueError, AttributeError):
        raise RecipeError("RECIPE_TARGET_REF_INVALID") from None
    if value["environment_refs"] != [] or type(value["environment_refs"]) is not list:
        raise RecipeError("RECIPE_ENVIRONMENT_REFERENCES_UNSUPPORTED")
    command = _mapping(value["command"], ("interpreter", "args", "working_directory", "script_sha256"))
    interpreter = _path(command["interpreter"], config.parent)
    try:
        same_interpreter = os.path.samefile(interpreter, Path(sys.executable).resolve(strict=True))
    except (OSError, ValueError):
        raise RecipeError("RECIPE_INTERPRETER_UNAVAILABLE") from None
    if not same_interpreter:
        raise RecipeError("RECIPE_INTERPRETER_NOT_CURRENT_PYTHON")
    working_directory = _path(command["working_directory"], config.parent, directory=True, platform_root=platform)
    args = command["args"]
    if type(args) is not list or len(args) != 2 or args[0] != "-B":
        raise RecipeError("RECIPE_COMMAND_SHAPE_UNSUPPORTED")
    script = _path(args[1], working_directory, platform_root=platform)
    if not script.is_relative_to(working_directory) or script.suffix != ".py":
        raise RecipeError("RECIPE_SCRIPT_OUTSIDE_WORKING_DIRECTORY")
    expected_digest = command["script_sha256"]
    if not isinstance(expected_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_digest):
        raise RecipeError("RECIPE_SCRIPT_DIGEST_INVALID")
    try:
        actual_digest = hashlib.sha256(script.read_bytes()).hexdigest()
    except OSError:
        raise RecipeError("RECIPE_SCRIPT_UNREADABLE") from None
    if actual_digest != expected_digest:
        raise RecipeError("RECIPE_SCRIPT_DIGEST_MISMATCH")
    listen = _mapping(value["listen"], ("host", "port"))
    if listen["host"] != "127.0.0.1" or type(listen["port"]) is not int or not 1024 <= listen["port"] <= 65535:
        raise RecipeError("RECIPE_LOOPBACK_PORT_REQUIRED")
    health = _mapping(value["health"], ("path", "expected_status", "timeout_seconds",
                                      "interval_seconds", "response_limit_bytes"))
    if health["path"] != "/health" or type(health["expected_status"]) is not int or health["expected_status"] != 200:
        raise RecipeError("RECIPE_HEALTH_PROFILE_UNSUPPORTED")
    response_limit = health["response_limit_bytes"]
    if type(response_limit) is not int or not 128 <= response_limit <= 65536:
        raise RecipeError("RECIPE_HEALTH_RESPONSE_LIMIT_INVALID")
    initialize = _mapping(value["initialize"], ("mode",))
    stop = _mapping(value["stop"], ("mode", "timeout_seconds"))
    if initialize["mode"] != "in_process" or stop["mode"] != "terminate_owned_process":
        raise RecipeError("RECIPE_LIFECYCLE_PROFILE_UNSUPPORTED")
    timeout = _seconds(health["timeout_seconds"], maximum=30)
    interval = _seconds(health["interval_seconds"], maximum=1)
    # 健康轮询间隔不能比总等待还长，否则配置看似有轮询却无法在窗口内有效观察。
    if interval > timeout:
        raise RecipeError("RECIPE_HEALTH_INTERVAL_EXCEEDS_TIMEOUT")
    return Recipe(config, hashlib.sha256(raw).hexdigest(), value["profile"], target_ref,
        interpreter, (str(interpreter), "-B", str(script)), working_directory, listen["host"], listen["port"],
        health["path"], health["expected_status"], timeout, interval, response_limit,
        _seconds(stop["timeout_seconds"], maximum=30), script, actual_digest)
