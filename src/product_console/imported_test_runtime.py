# 导入快照的本机Docker运行适配；只执行平台worker，源码走stdin，管理观察、测试观察和收尾事实分开。
"""Bounded local runtime for one approved imported quality-test snapshot.

Only the platform-owned worker is executable input to the container entry
point. Project bytes are delivered through stdin into this run's tmpfs. Docker
management originals stay internal, and cleanup facts never follow an ACK alone.
"""
from __future__ import annotations

import base64
import binascii
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import threading
import time
import uuid
import xml.etree.ElementTree as ET

from . import local_projects as lp
from . import supplemental_suite as supplement
from .project_tests import IMAGE, load_runner


DOCKER = Path(r"D:\Docker\Desktop\resources\bin\docker.exe")
DOCKER_HOST = "npipe:////./pipe/dockerDesktopLinuxEngine"
SOURCE_SHA = "1b36759f61c3a73f20f179d17db8e26ea8ad43af9d1a7987e9b4664512ebcf21"
WORKER = "tools/d18_imported_tests/worker.py"
CID = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
JOB = re.compile(r"d18-[0-9a-f]{32}\Z", re.ASCII)
MAX_STDOUT = 8 * 1024 * 1024
MAX_STDERR = 1024 * 1024
MAX_LOG = 512 * 1024
MAX_XML = 2 * 1024 * 1024
MANAGEMENT_TIMEOUT = 10
STOP_WINDOW = 10
WORKER_FIELDS = {"schema", "source_sha256", "source_before", "source_after", "cwd",
    "application_origin", "python_version", "uid", "gid", "dependencies", "dependency_ready",
    "collection", "test", "junit_b64", "stop_reason", "children_exit_confirmed",
    "started_at", "finished_at", "error"}
PHASE_FIELDS = {"exit_code", "stdout_b64", "stderr_b64"}
DEPENDENCY_FIELDS = {"name", "version", "requirement", "satisfied"}
SUPPLEMENT_SHA256 = "c00b4ead1bbcfbe18a4a4363869e3e9aea55df0d888dc9b515db21357fedea4f"
SUPPLEMENT_PATH = "tests/test_platform_supplement.py"
SUPPLEMENT_CASE_IDS = ("test_context_connection_lifecycle", "test_init_db_recreates_empty_tables",
                       "test_created_post_belongs_to_current_user")
SUPPLEMENT_FIELDS = {"plan_id", "plan_sha256", "confirmation_id", "confirmation_sha256", "suite_sha256", "case_ids"}


# 回执用带时区UTC；期限和竞争排序另用单调时钟。
def utc():
    return datetime.now(timezone.utc).isoformat()


# 摘要核原始字节，不经重新序列化消除差异。
def digest(raw):
    return hashlib.sha256(raw).hexdigest()


# 内部JSON固定排序、紧凑分隔和末行换行，拒绝非有限数值。
def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")


# 所有回执沿只增文件写入，不覆盖已经落盘的管理事实。
def save(path, value):
    lp.save_new(path, value if isinstance(value, bytes) else encoded(value))


# 严格UTF-8解析并拒绝重复键／非有限值，不能以最后一个同名键掩盖冲突。
def strict_json(raw):
    # 逐对象维护键集合，在构造字典前发现重名。
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("D18_DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    return json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=pairs,
        parse_constant=lambda _: (_ for _ in ()).throw(ValueError("D18_NONFINITE_JSON")))


# 先限编码长度，再核严格Base64、解码字节上限和规范往返，不能靠声明长度放行。
def decode(value, maximum):
    if type(value) is not str or len(value) > 4 * ((maximum + 2) // 3):
        raise ValueError("D18_ENCODED_OUTPUT_LIMIT")
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("D18_OUTPUT_ENCODING") from exc
    if len(raw) > maximum or base64.b64encode(raw).decode("ascii") != value:
        raise ValueError("D18_OUTPUT_ENCODING_OR_LIMIT")
    return raw


# runtime再次核固定源、镜像、版本及22文件精确清单，不将管理层准入当作唯一证据。
# 补充模式只添加具名固定测试，核路径冲突和suite身份，不接受任意额外原项目文件。
def validate_input(binding, files):
    """The runtime repeats target and byte binding instead of trusting a caller."""
    if (type(binding) is not dict or binding.get("source_sha256") != SOURCE_SHA
            or binding.get("image_id") != IMAGE or binding.get("test_path") != "tests"
            or type(binding.get("timeout_seconds")) is not int
            or not 10 <= binding["timeout_seconds"] <= 300
            or type(files) is not list or len(files) != 22):
        raise ValueError("D18_APPROVED_INPUT_REQUIRED")
    if not lp.IMPORT_ID.fullmatch(binding.get("import_id", "")):
        raise ValueError("D18_IMPORT_BINDING")
    try:
        uuid.UUID(binding["project_id"])
    except (KeyError, ValueError, TypeError, AttributeError) as exc:
        raise ValueError("D18_PROJECT_BINDING") from exc
    for field in ("project_version", "plan_revision", "environment_revision"):
        if type(binding.get(field)) is not int or binding[field] < 1:
            raise ValueError("D18_BINDING_VERSION")
    for field in ("plan_sha256", "environment_sha256", "worker_sha256"):
        if type(binding.get(field)) is not str or not re.fullmatch(r"[0-9a-f]{64}", binding[field]):
            raise ValueError("D18_BINDING_DIGEST")
    expected, entries, folded, total = {}, [], set(), 0
    for item in files:
        if type(item) is not dict or set(item) != {"path", "bytes", "sha256", "content_base64"}:
            raise ValueError("D18_SOURCE_FIELDS")
        name = lp.safe_path(item["path"])
        if name.casefold() in folded or lp.excluded(name):
            raise ValueError("D18_SOURCE_PATH_COLLISION_OR_EXCLUDED")
        folded.add(name.casefold())
        if type(item["bytes"]) is not int or not 0 <= item["bytes"] <= 1024 * 1024:
            raise ValueError("D18_SOURCE_BYTES")
        raw = decode(item["content_base64"], 1024 * 1024)
        if len(raw) != item["bytes"] or digest(raw) != item["sha256"]:
            raise ValueError("D18_SOURCE_DIGEST")
        total += len(raw)
        if total > 10 * 1024 * 1024:
            raise ValueError("D18_SOURCE_TOTAL_LIMIT")
        expected[name] = item["sha256"]
        entries.append({key: item[key] for key in ("path", "bytes", "sha256")})
    for name in folded:
        if any("/".join(name.split("/")[:index]) in folded for index in range(1, len(name.split("/")))):
            raise ValueError("D18_SOURCE_FILE_DIRECTORY_COLLISION")
    if digest(encoded(sorted(entries, key=lambda item: item["path"]))) != SOURCE_SHA:
        raise ValueError("D18_SOURCE_INVENTORY_CHANGED")
    if "supplemental" in binding:
        extra = binding["supplemental"]
        if (type(extra) is not dict or set(extra) != SUPPLEMENT_FIELDS
                or type(extra["plan_id"]) is not str or not re.fullmatch(r"sp-[0-9a-f]{32}", extra["plan_id"])
                or type(extra["confirmation_id"]) is not str or not re.fullmatch(r"sc-[0-9a-f]{32}", extra["confirmation_id"])
                or any(type(extra[field]) is not str or not re.fullmatch(r"[0-9a-f]{64}", extra[field])
                       for field in ("plan_sha256", "confirmation_sha256", "suite_sha256"))
                or extra["suite_sha256"] != SUPPLEMENT_SHA256
                or supplement.SUITE_SHA256 != SUPPLEMENT_SHA256
                or supplement.SUITE_PATH != SUPPLEMENT_PATH or supplement.CASE_IDS != SUPPLEMENT_CASE_IDS
                or digest(supplement.SUITE_BYTES) != SUPPLEMENT_SHA256
                or type(extra["case_ids"]) is not list or extra["case_ids"] != list(supplement.CASE_IDS)):
            raise ValueError("D20_SUPPLEMENT_BINDING")
        path = lp.safe_path(supplement.SUITE_PATH)
        if path.casefold() in folded or lp.excluded(path) or any(
                "/".join(path.casefold().split("/")[:index]) in folded
                for index in range(1, len(path.split("/")))):
            raise ValueError("D20_SUPPLEMENT_PATH_COLLISION")
        expected[path] = SUPPLEMENT_SHA256
    return expected


# 总记录须为24+3，补充classname和三个唯一名字须精确匹配，缺一或多义结果拒绝。
def supplemental_junit(raw):
    """Count only exact fixed cases and require the 24+3 JUnit denominator."""
    try:
        root = ET.fromstring(raw)
    except (ET.ParseError, ValueError) as exc:
        raise ValueError("D20_SUPPLEMENT_JUNIT_INVALID") from exc
    cases = list(root.iter("testcase"))
    if len(cases) != 27:
        raise ValueError("D20_SUPPLEMENT_JUNIT_DENOMINATOR")
    supplemental = [item for item in cases if item.get("classname") == "tests.test_platform_supplement"]
    names = [item.get("name") for item in supplemental]
    if len(names) != len(supplement.CASE_IDS) or set(names) != set(supplement.CASE_IDS):
        raise ValueError("D20_SUPPLEMENT_JUNIT_CASES")
    counts = {"passed": 0, "failed": 0, "errors": 0, "skipped": 0, "total": len(names)}
    for item in supplemental:
        outcomes = [name for name in ("failure", "error", "skipped") if item.find(name) is not None]
        if len(outcomes) > 1:
            raise ValueError("D20_SUPPLEMENT_JUNIT_AMBIGUOUS")
        key = {"failure": "failed", "error": "errors", "skipped": "skipped"}.get(outcomes[0], None) if outcomes else "passed"
        counts[key] += 1
    return counts


# 运行／管理现场无法确认时的显式异常类型，与测试断言失败分开。
class RuntimeErrorState(RuntimeError):
    pass


# 仅持本次具名容器和管理回执；命令失败、输出未排空或helper未知都不能释放责任。
class DockerSession:
    """Local-only commands with durable, bounded byte capture and no forced stop."""
    # 容器名与任务、工作区、绑定和源摘要标签同时固定，后续操作先核归属。
    def __init__(self, root, folder, binding):
        self.root, self.folder, self.binding = Path(root), Path(folder), binding
        self.management = self.folder / "original/tests/management"
        lp.ordinary(self.management).mkdir(parents=True, exist_ok=True)
        if not JOB.fullmatch(self.folder.name):
            raise ValueError("D18_JOB_ID_REQUIRED")
        self.name = "d18-import-" + self.folder.name.removeprefix("d18-")
        self.workspace = digest(str(self.root.resolve()).casefold().encode("utf-8"))
        self.binding_sha = digest(encoded(binding))
        self.labels = {"project.d18": self.folder.name, "workspace.d18": self.workspace,
                       "binding.d18": self.binding_sha, "source.d18": SOURCE_SHA}
        self.ordinal = 0
        self.cid = None
        self.helper_unknown = False
        self.running_observed = False
        self.started_at = utc()

    # 本机CLI按字节双流采集、限量留存并实时监控；终止管理helper不代表目标容器已停止。
    def command(self, arguments, *, timeout=MANAGEMENT_TIMEOUT, input_path=None,
                stdout_limit=4 * 1024 * 1024, stderr_limit=MAX_STDERR,
                cancel_event=None, on_interrupt=None, monitor=None):
        """Readers cap retained bytes even when a process keeps producing output."""
        self.ordinal += 1
        prefix = self.management / f"{self.ordinal:04d}"
        stdout_path, stderr_path = Path(str(prefix) + ".stdout.log"), Path(str(prefix) + ".stderr.log")
        stop = threading.Event()
        capture = {"stdout": {"captured": 0, "observed": 0, "truncated": False, "complete": False},
                   "stderr": {"captured": 0, "observed": 0, "truncated": False, "complete": False}}
        streams = {"stdout": stdout_path.open("xb"), "stderr": stderr_path.open("xb")}
        stdin = None
        process = None
        readers = []
        started = utc()
        interrupted, error = None, None

        # 超额流量继续被观察但不继续落盘，触发停止；complete只有读到EOF才成立。
        def drain(pipe, label, maximum):
            try:
                while True:
                    raw = pipe.read(65536)
                    if not raw:
                        capture[label]["complete"] = True
                        break
                    fact = capture[label]
                    fact["observed"] += len(raw)
                    retained = raw[:max(0, maximum - fact["captured"])]
                    if retained:
                        streams[label].write(retained)
                        streams[label].flush()
                        fact["captured"] += len(retained)
                    if len(retained) != len(raw):
                        fact["truncated"] = True
                        stop.set()
            except (OSError, ValueError):
                stop.set()
            finally:
                pipe.close()
                streams[label].flush()
                streams[label].close()

        try:
            if not DOCKER.is_file():
                raise RuntimeErrorState("D18_LOCAL_DOCKER_UNAVAILABLE")
            stdin = input_path.open("rb") if input_path is not None else subprocess.DEVNULL
            argv = [str(DOCKER), "--host", DOCKER_HOST, *map(str, arguments)]
            process = subprocess.Popen(argv, cwd=self.root, stdin=stdin,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            for label, maximum, pipe in (("stdout", stdout_limit, process.stdout), ("stderr", stderr_limit, process.stderr)):
                reader = threading.Thread(target=drain, args=(pipe, label, maximum), daemon=True)
                reader.start()
                readers.append(reader)
            end = time.monotonic() + timeout
            grace = None
            next_monitor = time.monotonic() + 0.25
            while process.poll() is None:
                now = time.monotonic()
                cause = ("output_limit" if stop.is_set() else "cancelled" if cancel_event is not None and cancel_event.is_set()
                         else "deadline" if now >= end else None)
                if cause is not None and interrupted is None:
                    interrupted = cause
                    if on_interrupt is not None:
                        try:
                            on_interrupt(cause)
                        except Exception as exc:
                            error = type(exc).__name__ + ":" + str(exc)[:256]
                        grace = time.monotonic() + STOP_WINDOW
                    else:
                        process.terminate()  # Management helper only; never a target process.
                        grace = time.monotonic() + 2
                if interrupted is None and monitor is not None and now >= next_monitor:
                    try:
                        monitor()
                    except Exception as exc:
                        error = type(exc).__name__ + ":" + str(exc)[:256]
                        stop.set()
                    next_monitor = time.monotonic() + 0.5
                if grace is not None and time.monotonic() >= grace:
                    if process.poll() is None:
                        process.terminate()
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        self.helper_unknown = True
                    break
                time.sleep(0.05)
            if process.poll() is None:
                self.helper_unknown = True
            for reader in readers:
                reader.join(timeout=2)
            if any(reader.is_alive() for reader in readers):
                self.helper_unknown = True
        except BaseException as exc:
            error = type(exc).__name__ + ":" + str(exc)[:256]
            if process is not None and process.poll() is None:
                try:
                    process.terminate()
                    process.wait(timeout=2)
                except (OSError, subprocess.TimeoutExpired):
                    self.helper_unknown = True
            if not readers:
                for stream in streams.values():
                    stream.close()
        finally:
            if input_path is not None and stdin is not None:
                stdin.close()
        # Live reader/helper state is an explicit retained responsibility. The
        # caller never seals or claims cleanup on these mutable captures.
        complete = all(value["complete"] for value in capture.values())
        helper_exit = process is None or process.poll() is not None
        value = {"schema": "d18-management-command/v1", "arguments": list(map(str, arguments)),
            "local_endpoint": DOCKER_HOST, "started_at": started, "finished_at": utc(),
            "pid": process.pid if process is not None else None,
            "exit_code": process.returncode if process is not None else None,
            "helper_exit_confirmed": helper_exit, "capture_complete": complete,
            "capture": deepcopy(capture), "interrupted": interrupted, "error": error,
            "stdout_ref": stdout_path.relative_to(self.folder).as_posix(),
            "stderr_ref": stderr_path.relative_to(self.folder).as_posix()}
        save(Path(str(prefix) + ".json"), value)
        return {**value, "stdout": stdout_path.read_bytes(), "stderr": stderr_path.read_bytes()}

    # 退出码合格还不够：helper退出、双流完整、无截断及无采集错误须同时成立。
    @staticmethod
    def require(result, accepted=(0,)):
        if (result["exit_code"] not in accepted or not result["helper_exit_confirmed"]
                or not result["capture_complete"] or result["error"]
                or any(item["truncated"] for item in result["capture"].values())):
            raise RuntimeErrorState("D18_MANAGEMENT_COMMAND_NOT_CONFIRMED")
        return result

    # 管理命令不得越过剩余总收尾窗口，窗口用尽直接保留未知。
    @staticmethod
    def remaining(deadline):
        if deadline is None:
            return MANAGEMENT_TIMEOUT
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeErrorState("D18_STOP_CHECK_WINDOW_ENDED")
        return min(MANAGEMENT_TIMEOUT, remaining)

    # inspect失败不等于不存在；只有完整CID及成功空列表交叉核对才接受缺席。
    def inspect(self, identifier, *, absent_allowed=False, deadline=None):
        result = self.command(["container", "inspect", identifier], timeout=self.remaining(deadline))
        self.require(result, (0, 1) if absent_allowed else (0,))
        if result["exit_code"] != 0:
            # A failed inspect is not proof of absence. A successful full-ID
            # listing must independently be empty before absence is accepted.
            listed = self.command(["container", "ls", "--all", "--no-trunc", "--filter", "id=" + identifier,
                                   "--format", "{{.ID}}"], timeout=self.remaining(deadline))
            self.require(listed)
            if listed["stdout"].strip() or not CID.fullmatch(identifier):
                raise RuntimeErrorState("D18_CONTAINER_ABSENCE_NOT_CONFIRMED")
            return None
        values = strict_json(result["stdout"])
        if type(values) is not list or len(values) != 1 or type(values[0]) is not dict:
            raise ValueError("D18_INSPECT_SHAPE")
        value = values[0]
        self.own(value)
        return value

    # 完整CID、名字、镜像与本轮标签共同绑定资源，不按短ID或名称相似进行管理。
    def own(self, value):
        actual = value.get("Id")
        if (type(actual) is not str or not CID.fullmatch(actual)
                or self.cid is not None and actual != self.cid
                or value.get("Name") != "/" + self.name or value.get("Image") != IMAGE
                or not isinstance(value.get("Config", {}).get("Labels"), dict)
                or any(value["Config"]["Labels"].get(key) != item for key, item in self.labels.items())):
            raise RuntimeErrorState("D18_CONTAINER_OWNERSHIP_MISMATCH")
        return value

    # 从实际inspect核非root、无网络、只读根、tmpfs及CPU／内存／PID等边界，不能只相信create参数。
    def boundary(self, value, worker):
        self.own(value)
        config, host = value["Config"], value["HostConfig"]
        mounts = value.get("Mounts", [])
        if (config.get("User") != "65532:65532" or config.get("WorkingDir") != "/tmp"
                or config.get("Entrypoint") != ["python"] or config.get("Cmd") != ["-I", "-B", "-c", worker]
                or config.get("OpenStdin") is not True or host.get("ReadonlyRootfs") is not True
                or host.get("NetworkMode") != "none" or host.get("CapDrop") != ["ALL"]
                or host.get("Privileged") is not False or host.get("Binds") or host.get("PortBindings")
                or host.get("Memory") != 512 * 1024 * 1024 or host.get("PidsLimit") != 64
                or host.get("NanoCpus") != 1_000_000_000 or host.get("Init") is not True
                or set(host.get("Tmpfs", {})) != {"/tmp"}
                or not {"rw", "nosuid", "nodev", "noexec", "size=67108864", "mode=1777"}.issubset(set(host["Tmpfs"]["/tmp"].split(",")))
                or "no-new-privileges:true" not in host.get("SecurityOpt", [])
                or any(item.get("Type") != "tmpfs" or item.get("Destination") != "/tmp" for item in mounts)
                or not {"PYTHONDONTWRITEBYTECODE=1", "PYTEST_DISABLE_PLUGIN_AUTOLOAD=1", "PYTHONNOUSERSITE=1"}.issubset(set(config.get("Env", [])))):
            raise RuntimeErrorState("D18_ACTUAL_BOUNDARY_MISMATCH")
        return value

    # 运行中重复核身份和边界，真实Running观察单独锁存。
    def monitor(self, worker):
        value = self.inspect(self.cid)
        self.boundary(value, worker)
        if value["State"].get("Running") is True:
            self.running_observed = True

    # 只向已核自有容器请求SIGTERM；命令回执明确不作为退出确认。
    def signal_stop(self, cause, deadline=None):
        deadline = time.monotonic() + STOP_WINDOW if deadline is None else deadline
        current = self.inspect(self.cid, deadline=deadline)
        if current["State"].get("Running") is True:
            result = self.command(["container", "kill", "--signal", "SIGTERM", self.cid], timeout=self.remaining(deadline))
            self.require(result, (0, 1))
        save(self.management / ("stop-request-" + str(self.ordinal) + ".json"),
             {"requested_at": utc(), "cause": cause, "container_id": self.cid,
              "statement": "Normal signal requested; this receipt alone does not establish exit."})

    # create回包丢失时仅以唯一名字加本轮标签找回完整CID，再inspect核归属，不重发创建。
    def recover_created(self):
        """A unique saved name and exact labels can recover a lost create reply."""
        listed = self.command(["container", "ls", "--all", "--no-trunc", "--filter", "name=^/" + self.name + "$",
                               "--filter", "label=project.d18=" + self.folder.name, "--format", "{{.ID}}"])
        self.require(listed)
        identifiers = listed["stdout"].decode("ascii", errors="strict").split()
        if len(identifiers) != 1 or not CID.fullmatch(identifiers[0]):
            return False
        self.cid = identifiers[0]
        self.inspect(self.cid)
        return True

    # 有界核Running=false／Pid=0及created或exited，普通移除后再证缺席；不强杀或强删。
    # 即使容器已移除，只要管理helper未知也保留责任，不能据单边事实报cleaned。
    def cleanup(self):
        fact = {"cleanup_state": "unknown", "container_id": self.cid, "exit_confirmed": False,
            "removed": False, "actual_pid_after_exit": None, "responsibility_retained": True}
        if self.cid is None:
            return fact
        try:
            end = time.monotonic() + STOP_WINDOW
            final = self.inspect(self.cid, deadline=end)
            if final["State"].get("Running") is True:
                self.signal_stop("finalization", deadline=end)
                while time.monotonic() < end:
                    final = self.inspect(self.cid, deadline=end)
                    if final["State"].get("Running") is False:
                        break
                    time.sleep(0.25)
            state = final["State"]
            fact.update(actual_status=state.get("Status"), container_exit_code=state.get("ExitCode"),
                        oom_killed=state.get("OOMKilled"), actual_pid_after_exit=state.get("Pid"))
            # A never-started, owned container is removable, but is not reported
            # as a completed test execution.
            if (state.get("Running") is not False or type(state.get("Pid")) is not int or state["Pid"] != 0
                    or state.get("Status") not in {"exited", "created"}):
                return fact
            fact["exit_confirmed"] = True
            save(self.folder / "original/tests/container-exited.json", final)
            removed = self.command(["container", "rm", self.cid], timeout=self.remaining(end))
            self.require(removed)
            if self.inspect(self.cid, absent_allowed=True, deadline=end) is not None:
                return fact
            fact["removed"] = True
            if self.helper_unknown:
                return fact
            fact.update(cleanup_state="cleaned", responsibility_retained=False)
        except Exception as exc:
            fact["cleanup_error"] = type(exc).__name__ + ":" + str(exc)[:256]
        return fact


# worker回包字段、身份、依赖与阶段形状闭合，日志／XML独立限量解码，前后源集合再与期望比较。
def validate_worker(raw, expected):
    if (type(raw) is not dict or set(raw) != WORKER_FIELDS or raw["schema"] != "d18-import-worker/v1"
            or raw["source_sha256"] != SOURCE_SHA or type(raw["source_before"]) is not dict or type(raw["source_after"]) is not dict
            or raw["cwd"] not in {None, "/tmp/project"} or type(raw["uid"]) is not int or type(raw["gid"]) is not int
            or raw["uid"] != 65532 or raw["gid"] != 65532
            or raw["application_origin"] is not None and (type(raw["application_origin"]) is not str or not raw["application_origin"].startswith("/tmp/project/"))
            or type(raw["python_version"]) is not str or type(raw["dependency_ready"]) is not bool
            or type(raw["children_exit_confirmed"]) is not bool
            or raw["stop_reason"] not in {None, "cancelled", "deadline", "output_limit"}
            or type(raw["started_at"]) is not str or type(raw["finished_at"]) is not str
            or raw["error"] is not None and type(raw["error"]) is not str
            or type(raw["dependencies"]) is not list or len(raw["dependencies"]) > 32):
        raise ValueError("D18_WORKER_RECEIPT_BINDING_OR_FIELDS")
    for item in raw["dependencies"]:
        if (type(item) is not dict or set(item) != DEPENDENCY_FIELDS
                or not all(type(item[name]) is str for name in ("name", "requirement"))
                or item["version"] is not None and type(item["version"]) is not str
                or type(item["satisfied"]) is not bool
                or item["satisfied"] and (type(item["version"]) is not str or not item["version"])):
            raise ValueError("D18_DEPENDENCY_FIELDS")
    if raw["dependency_ready"] and ({item["name"] for item in raw["dependencies"]} != {"flask", "pytest"}
            or len(raw["dependencies"]) != 2 or not all(item["satisfied"] for item in raw["dependencies"])):
        raise ValueError("D18_DEPENDENCY_READINESS_DISAGREEMENT")
    decoded = {}
    for phase in ("collection", "test"):
        value = raw[phase]
        if value is None:
            decoded[phase] = {"stdout": b"", "stderr": b""}
            continue
        if (type(value) is not dict or set(value) != PHASE_FIELDS
                or value["exit_code"] is not None and (type(value["exit_code"]) is not int or not -255 <= value["exit_code"] <= 255)):
            raise ValueError("D18_PHASE_FIELDS")
        decoded[phase] = {name: decode(value[name + "_b64"], MAX_LOG) for name in ("stdout", "stderr")}
    decoded["junit"] = decode(raw["junit_b64"], MAX_XML)
    decoded["source_matches"] = raw["source_before"] == expected and raw["source_after"] == expected
    return decoded


# 预核输入、worker、已准备镜像后才创建；源走stdin，本轮原件保存在独立任务目录。
# 无论测试／解析是否成功都收尾，资源事实与测试进程退出码不一致时不能报成功。
def execute(root, folder, binding, files, cancel_event):
    """Return only after cleanup was observed or retained responsibility recorded."""
    root, folder = Path(root).resolve(), lp.ordinary(folder)
    folder.relative_to(root / "runtime/d18/jobs")
    started = utc()
    session, attach, raw, observed, summary, supplemental_summary = None, None, None, None, None, None
    created_attempted, stop_reason, reason = False, None, None
    completion_observed_at, completion_observed_order = None, None
    status = "error"
    cleanup = {"cleanup_state": "not_created", "container_id": None, "exit_confirmed": True,
               "removed": False, "actual_pid_after_exit": None, "responsibility_retained": False}
    tests = folder / "original/tests"
    lp.ordinary(tests).mkdir(parents=True, exist_ok=True)
    try:
        expected = validate_input(binding, files)
        worker_raw = lp.ordinary(root / WORKER).read_bytes()
        if (digest(worker_raw) != binding.get("worker_sha256") or len(worker_raw) > 24000):
            raise ValueError("D18_FROZEN_WORKER_CHANGED_OR_TOO_LARGE")
        worker = worker_raw.decode("utf-8", errors="strict")
        # Reuse only the frozen observation parser, never the old tests function.
        producer = load_runner(root)[0]
        observer = producer.junit_observer(root)
        if cancel_event.is_set():
            status, reason = "cancelled", "cancelled_before_creation"
        else:
            session = DockerSession(root, folder, binding)
            save(tests / "management/intent.json", {"schema": "d18-container-intent/v1", "started_at": started,
                "name": session.name, "labels": session.labels, "binding_sha256": session.binding_sha,
                "image_id": IMAGE, "worker_sha256": binding["worker_sha256"], "source_sha256": SOURCE_SHA})
            image_result = session.command(["image", "inspect", IMAGE])
            session.require(image_result)
            images = strict_json(image_result["stdout"])
            if type(images) is not list or len(images) != 1 or images[0].get("Id") != IMAGE:
                raise ValueError("D18_PREPARED_IMAGE_ID_CHANGED")
            payload = {"schema": "d18-import-input/v1", "source_sha256": SOURCE_SHA, "files": files,
                "test_path": binding["test_path"], "timeout_seconds": binding["timeout_seconds"]}
            if "supplemental" in binding:
                payload["supplemental_suite"] = {"path": supplement.SUITE_PATH, "bytes": len(supplement.SUITE_BYTES),
                    "sha256": SUPPLEMENT_SHA256, "content_base64": base64.b64encode(supplement.SUITE_BYTES).decode("ascii")}
            payload_raw = encoded(payload)
            if len(payload_raw) > 16 * 1024 * 1024:
                raise ValueError("D18_INPUT_BYTES_LIMIT")
            input_path = folder / "original/inputs/worker-input.json"
            save(input_path, payload_raw)
            args = ["container", "create", "--name", session.name, "--interactive", "--network", "none",
                "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                "--cpus", "1", "--memory", "512m", "--pids-limit", "64", "--user", "65532:65532", "--init",
                "--log-driver", "json-file", "--log-opt", "max-size=8m", "--log-opt", "max-file=2",
                "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=67108864,mode=1777", "--workdir", "/tmp",
                "--env", "PYTHONDONTWRITEBYTECODE=1", "--env", "PYTEST_DISABLE_PLUGIN_AUTOLOAD=1",
                "--env", "PYTHONNOUSERSITE=1", "--entrypoint", "python"]
            for key, value in session.labels.items():
                args.extend(["--label", key + "=" + value])
            args.extend([IMAGE, "-I", "-B", "-c", worker])
            created_attempted = True
            result = session.command(args)
            session.require(result)
            identifier = result["stdout"].decode("ascii", errors="strict").strip()
            if not CID.fullmatch(identifier):
                raise ValueError("D18_CREATE_IDENTIFIER")
            session.cid = identifier
            initial = session.inspect(identifier)
            session.boundary(initial, worker)
            save(tests / "container-created.json", initial)
            if cancel_event.is_set():
                status, reason = "cancelled", "cancelled_before_start"
            else:
                attach = session.command(["container", "start", "--attach", "--interactive", identifier],
                    input_path=input_path, timeout=binding["timeout_seconds"], stdout_limit=MAX_STDOUT,
                    stderr_limit=MAX_STDERR, cancel_event=cancel_event,
                    on_interrupt=lambda cause: session.signal_stop(cause), monitor=lambda: session.monitor(worker))
                stop_reason = attach["interrupted"]
                save(tests / "container.stdout", attach["stdout"])
                save(tests / "container.stderr", attach["stderr"])
                if not attach["helper_exit_confirmed"] or not attach["capture_complete"]:
                    raise RuntimeErrorState("D18_ATTACH_STATE_UNKNOWN")
                if attach["error"]:
                    raise RuntimeErrorState("D18_ATTACH_OR_BOUNDARY_CHECK_ERROR")
                if any(item["truncated"] for item in attach["capture"].values()):
                    raise ValueError("D18_CONTAINER_OUTPUT_LIMIT")
                after_start = session.inspect(identifier)
                session.boundary(after_start, worker)
                save(tests / "container-after-start.json", after_start)
                if (after_start["State"].get("Running") is False and type(after_start["State"].get("Pid")) is int
                        and after_start["State"]["Pid"] == 0 and after_start["State"].get("Status") == "exited"):
                    completion_observed_order = time.monotonic()
                    completion_observed_at = utc()
                # attach结束后先回读容器状态；仅满足结束条件时记录观察时刻，再解析worker回包供取消排序。
                raw = strict_json(attach["stdout"])
                decoded = validate_worker(raw, expected)
                save(tests / "worker-receipt.json", raw)
                for phase in ("collection", "test"):
                    prefix = "collection-" if phase == "collection" else ""
                    for label in ("stdout", "stderr"):
                        save(tests / (prefix + label + ".log"), decoded[phase][label])
                save(tests / "junit.xml", decoded["junit"])
                effective_stop = stop_reason or raw["stop_reason"]
                if effective_stop in {"deadline", "cancelled"}:
                    status, reason = "cancelled", effective_stop
                elif effective_stop:
                    status, reason = "error", effective_stop
                elif raw["error"] is not None or not raw["dependency_ready"] or not raw["children_exit_confirmed"]:
                    status, reason = "error", "worker_or_dependency_conditions_not_confirmed"
                elif not decoded["source_matches"]:
                    status, reason = "error", "imported_source_before_or_after_disagrees"
                elif (raw["collection"] is None or raw["collection"]["exit_code"] != 0 or raw["test"] is None
                        or type(raw["test"]["exit_code"]) is not int):
                    status, reason = "error", "test_collection_not_completed"
                elif raw["cwd"] != "/tmp/project" or raw["application_origin"] != "/tmp/project/flaskr/__init__.py":
                    status, reason = "error", "imported_application_origin_not_confirmed"
                else:
                    observed = observer.observe_pytest(raw["test"]["exit_code"], decoded["junit"], exit_reason="exited")
                    save(tests / "observation.json", observed)
                    counts = (observed.get("junit") or {}).get("counts", {})
                    summary = {key: counts.get(key, 0) for key in ("passed", "failed", "errors", "skipped")}
                    summary["total"] = sum(summary.values())
                    tool_status = observed.get("tool_status")
                    status = {"observed_consistent": "completed", "test_failures": "failed"}.get(tool_status, "error")
                    reason = None if status == "completed" else "test_failures" if status == "failed" else "junit_not_sufficient_for_success"
                    if "supplemental" in binding:
                        supplemental_summary = supplemental_junit(decoded["junit"])
                        if summary["total"] != 27 or (status == "completed" and supplemental_summary != {
                                "passed": 3, "failed": 0, "errors": 0, "skipped": 0, "total": 3}):
                            status, reason = "error", "supplemental_junit_not_sufficient_for_success"
    except BaseException as exc:
        status = "error"
        reason = type(exc).__name__ + ":" + str(exc)[:512]
        save(tests / "runtime-failure.json", {"recorded_at": utc(), "failure_type": type(exc).__name__,
             "failure_message": str(exc)[:2048], "created_attempted": created_attempted,
             "stop_reason": stop_reason, "worker_receipt_decoded": raw is not None})
    finally:
        if session is not None and created_attempted:
            if session.cid is None:
                try:
                    session.recover_created()
                except Exception:
                    pass
            cleanup = session.cleanup()
        if session is not None and session.helper_unknown:
            cleanup.update(cleanup_state="unknown", responsibility_retained=True)
        if cleanup["responsibility_retained"] is False and completion_observed_order is None:
            completion_observed_order = time.monotonic()
            completion_observed_at = utc()
        if session is not None and session.helper_unknown:
            cleanup.update(cleanup_state="unknown", responsibility_retained=True)
        if cleanup["responsibility_retained"]:
            status, reason = "execution_unknown", reason or "stop_or_cleanup_not_confirmed"
        elif attach is not None and cleanup.get("container_exit_code") is not None:
            # A complete report still needs agreement between independently
            # recorded container exit and the actual test subprocess result.
            if raw is not None and raw.get("stop_reason") is None and stop_reason is None:
                test = raw.get("test")
                if test is not None and cleanup["container_exit_code"] != test["exit_code"]:
                    status, reason = "error", "container_and_test_exit_disagree"
            if cleanup.get("oom_killed"):
                status, reason = "error", "container_resource_limit"
        missing = []
        for name in ("stdout.log", "stderr.log", "collection-stdout.log", "collection-stderr.log", "junit.xml"):
            if not (tests / name).exists():
                # 空文件只是内部缺失占位，同时登记artifact_unavailable，客户投影不得把它当原日志。
                save(tests / name, b"")
                missing.append(name)
        receipt = {"schema": "d18-container-receipt/v1", "started_at": started, "finished_at": utc(),
            "image_id": IMAGE, "source_sha256": binding.get("source_sha256"),
            "worker_sha256": binding.get("worker_sha256"), "created_attempted": created_attempted,
            "running_observed": session.running_observed if session else False,
            "management_helper_unknown": session.helper_unknown if session else False,
            "completion_observed_at": completion_observed_at, "completion_observed_order": completion_observed_order,
            "artifact_unavailable": missing, "status": status, "reason": reason, **cleanup,
            # 声明观察深度仅为Docker API和worker回执，不外推独立宿主OS或业务规则复核。
            "observation_scope": "Local Docker API and worker receipts; not an independent host-process or business-rule review."}
        save(tests / "container-receipt.json", receipt)
    result = {"status": status, "summary": summary, "reason": reason, "cleanup": cleanup,
        "completion_observed_at": completion_observed_at, "completion_observed_order": completion_observed_order}
    if "supplemental" in binding:
        result["supplemental_summary"] = supplemental_summary
    return result
