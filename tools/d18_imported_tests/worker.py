# 仅从stdin接收固定快照，不回退镜像示例源码。
"""Fixed imported-source pytest worker; no installation or external access.

The caller supplies one approved immutable snapshot over stdin.  The worker
uses a fresh tmpfs directory and reports actual child exit facts separately
from test observations.  It never falls back to the image's /work source.
"""
from __future__ import annotations

import base64
import binascii
from datetime import datetime, timezone
import hashlib
import importlib.metadata as metadata
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import select
import signal
import stat
import subprocess
import sys
import tempfile
import time
import tomllib


SOURCE_SHA256 = "1b36759f61c3a73f20f179d17db8e26ea8ad43af9d1a7987e9b4664512ebcf21"
SUPPLEMENT_PATH = "tests/test_platform_supplement.py"
SUPPLEMENT_SHA256 = "c00b4ead1bbcfbe18a4a4363869e3e9aea55df0d888dc9b515db21357fedea4f"
SUPPLEMENT_BYTES = 1551
INPUT_LIMIT = 16 * 1024 * 1024
FILE_LIMIT = 1024 * 1024
SOURCE_LIMIT = 10 * 1024 * 1024
LOG_LIMIT = 512 * 1024
XML_LIMIT = 2 * 1024 * 1024
RECEIPT_LIMIT = 8 * 1024 * 1024
ROOT = Path("/tmp/project")
GRACE_SECONDS = 5
SHA = re.compile(r"[0-9a-f]{64}\Z")
DEVICE = re.compile(r"(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)", re.I)

# pytest is imported before the project path is added to the child's search
# path.  The only variable inputs below are a closed phase name and a local
# worker-owned observation filename; the test arguments are fixed here.
# 固定子程序原字符串保持不变。
CHILD_CODE = r'''
import json, os, pathlib, sys
import pytest
phase, origin_path = sys.argv[1:]
root = pathlib.Path('/tmp/project')
if str(pathlib.Path(pytest.__file__).resolve()).startswith(str(root) + '/'):
    raise RuntimeError('TEST_TOOL_ORIGIN_INVALID')
sys.path.insert(0, str(root))
os.chdir(root)
arguments = ['-q', '-p', 'no:cacheprovider']
if phase == 'collection':
    arguments += ['--collect-only', 'tests']
elif phase == 'test':
    arguments += ['-o', 'junit_family=xunit2', '--junitxml=/tmp/d18-junit.xml', 'tests']
else:
    raise RuntimeError('PHASE_INVALID')
result = pytest.main(arguments)
module = sys.modules.get('flaskr')
origin = getattr(module, '__file__', None)
pathlib.Path(origin_path).write_text(json.dumps({'origin': origin, 'cwd': os.getcwd()}, sort_keys=True), encoding='utf-8')
raise SystemExit(int(result))
'''


# 输入／执行契约错误，不作测试成功。
class WorkerError(ValueError):
    pass


# 记录UTC，期限另用单调时钟。
def now():
    return datetime.now(timezone.utc).isoformat()


# 固定JSON字节形状，拒绝非有限值。
def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")


# 核字节，不按文件名相信内容。
def digest(raw):
    return hashlib.sha256(raw).hexdigest()


# 拒绝无效UTF-8、重复键和非有限值。
def strict_json(raw):
    # 对象重名字段直接拒绝。
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise WorkerError("DUPLICATE_JSON_FIELD")
            result[key] = value
        return result
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(WorkerError("NONFINITE_JSON")))
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise WorkerError("INPUT_JSON_INVALID") from exc


# 跨平台歧义路径也须拒绝。
def relative_path(value):
    if (type(value) is not str or not value or len(value) > 240 or "\\" in value
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        raise WorkerError("SOURCE_PATH_INVALID")
    parts = value.split("/")
    if (PurePosixPath(value).is_absolute() or any(not part or part in {".", ".."}
            or len(part) > 100 or part.endswith((".", " ")) or DEVICE.match(part)
            or any(char in '<>:"|?*' for char in part) for part in parts)):
        raise WorkerError("SOURCE_PATH_INVALID")
    return value


# 从同一普通文件描述符有界读取。
def regular_bytes(path, maximum):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
            raise WorkerError("OUTPUT_FILE_LIMIT_OR_TYPE")
        chunks, total = [], 0
        while True:
            raw = os.read(descriptor, min(65536, maximum + 1 - total))
            if not raw:
                break
            chunks.append(raw)
            total += len(raw)
            if total > maximum:
                raise WorkerError("OUTPUT_FILE_LIMIT_OR_TYPE")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


class Worker:
    # 资源退出与测试观察各自初始化。
    def __init__(self):
        self.started = time.monotonic()
        self.deadline = self.started + 300
        self.stop_reason = None
        self.process = None
        self.pending_group = None
        self.control = None
        self.receipt = {"schema": "d18-import-worker/v1", "source_sha256": SOURCE_SHA256,
            "source_before": {}, "source_after": {}, "cwd": None,
            "application_origin": None, "python_version": platform.python_version(),
            "uid": os.getuid(), "gid": os.getgid(), "dependencies": [],
            "dependency_ready": False, "collection": None, "test": None,
            "junit_b64": "", "stop_reason": None, "children_exit_confirmed": True,
            "started_at": now(), "finished_at": None, "error": None}

    # 信号只锁存，不在handler中写回执。
    def on_term(self, signum, frame):
        if self.stop_reason is None:
            self.stop_reason = "cancelled"

    # 停止意图和总截止先于下一动作核对。
    def budget(self):
        if self.stop_reason is not None:
            raise WorkerError("STOP_REQUESTED")
        if time.monotonic() >= self.deadline:
            self.stop_reason = "deadline"
            raise WorkerError("WORKER_DEADLINE")

    # 15秒收stdin，再核22原件及可选固定补充。
    def read_input(self):
        result, total = [], 0
        input_deadline = min(self.deadline, self.started + 15)
        descriptor = sys.stdin.buffer.fileno()
        while True:
            self.budget()
            if time.monotonic() >= input_deadline:
                self.stop_reason = "deadline"
                raise WorkerError("INPUT_DEADLINE")
            ready, _, _ = select.select([descriptor], [], [], 0.1)
            if not ready:
                continue
            raw = os.read(descriptor, min(65536, INPUT_LIMIT + 1 - total))
            if not raw:
                break
            result.append(raw)
            total += len(raw)
            if total > INPUT_LIMIT:
                raise WorkerError("INPUT_BYTE_LIMIT")
        value = strict_json(b"".join(result))
        base_fields = {"schema", "source_sha256", "files", "test_path", "timeout_seconds"}
        if (type(value) is not dict or set(value) not in (base_fields, base_fields | {"supplemental_suite"})
                or value["schema"] != "d18-import-input/v1" or value["source_sha256"] != SOURCE_SHA256
                or value["test_path"] != "tests" or type(value["timeout_seconds"]) is not int
                or not 10 <= value["timeout_seconds"] <= 300
                or type(value["files"]) is not list or len(value["files"]) != 22):
            raise WorkerError("INPUT_PROFILE_INVALID")
        self.deadline = self.started + value["timeout_seconds"]
        entries, contents, seen, total = [], {}, set(), 0
        for item in value["files"]:
            self.budget()
            if type(item) is not dict or set(item) != {"path", "bytes", "sha256", "content_base64"}:
                raise WorkerError("SOURCE_FILE_FIELDS")
            name = relative_path(item["path"])
            if name.casefold() in seen:
                raise WorkerError("SOURCE_FILE_COLLISION")
            seen.add(name.casefold())
            if (type(item["bytes"]) is not int or not 0 <= item["bytes"] <= FILE_LIMIT
                    or type(item["sha256"]) is not str or not SHA.fullmatch(item["sha256"])
                    or type(item["content_base64"]) is not str
                    or len(item["content_base64"]) > 4 * ((FILE_LIMIT + 2) // 3)):
                raise WorkerError("SOURCE_FILE_ENCODING_OR_LIMIT")
            try:
                raw = base64.b64decode(item["content_base64"], validate=True)
            except (ValueError, binascii.Error) as exc:
                raise WorkerError("SOURCE_FILE_ENCODING_OR_LIMIT") from exc
            if (base64.b64encode(raw).decode("ascii") != item["content_base64"]
                    or len(raw) != item["bytes"] or digest(raw) != item["sha256"]):
                raise WorkerError("SOURCE_FILE_DIGEST")
            total += len(raw)
            if total > SOURCE_LIMIT:
                raise WorkerError("SOURCE_TOTAL_LIMIT")
            entries.append({"path": name, "bytes": len(raw), "sha256": digest(raw)})
            contents[name] = raw
        entries.sort(key=lambda item: item["path"])
        for name in seen:
            if any("/".join(name.split("/")[:index]) in seen for index in range(1, len(name.split("/")))):
                raise WorkerError("SOURCE_FILE_COLLISION")
        if digest(encoded(entries)) != SOURCE_SHA256:
            raise WorkerError("SOURCE_INVENTORY_DIGEST")
        if "supplemental_suite" in value:
            item = value["supplemental_suite"]
            if (type(item) is not dict or set(item) != {"path", "bytes", "sha256", "content_base64"}
                    or item["path"] != SUPPLEMENT_PATH or item["sha256"] != SUPPLEMENT_SHA256
                    or type(item["bytes"]) is not int or item["bytes"] != SUPPLEMENT_BYTES
                    or type(item["content_base64"]) is not str
                    or len(item["content_base64"]) != 4 * ((SUPPLEMENT_BYTES + 2) // 3)):
                raise WorkerError("SUPPLEMENT_FIELDS_OR_BINDING")
            try:
                supplemental = base64.b64decode(item["content_base64"], validate=True)
            except (ValueError, binascii.Error) as exc:
                raise WorkerError("SUPPLEMENT_ENCODING") from exc
            if (base64.b64encode(supplemental).decode("ascii") != item["content_base64"]
                    or len(supplemental) != SUPPLEMENT_BYTES or digest(supplemental) != SUPPLEMENT_SHA256
                    or SUPPLEMENT_PATH.casefold() in seen
                    or any("/".join(SUPPLEMENT_PATH.casefold().split("/")[:index]) in seen
                           for index in range(1, len(SUPPLEMENT_PATH.split("/"))))):
                raise WorkerError("SUPPLEMENT_DIGEST_OR_COLLISION")
            contents[SUPPLEMENT_PATH] = supplemental
        return contents

    # 拒绝链接并记录实际源文件摘要。
    def inventory(self):
        result = {}
        for parent, directories, names in os.walk(ROOT, followlinks=False):
            self.budget() if self.stop_reason is None else None
            for name in directories:
                if (Path(parent) / name).is_symlink():
                    raise WorkerError("SOURCE_LINK_AFTER_EXECUTION")
            for name in sorted(names):
                path = Path(parent) / name
                if path.is_symlink() or len(result) >= 1000:
                    raise WorkerError("SOURCE_LINK_OR_INVENTORY_LIMIT")
                relative = relative_path(path.relative_to(ROOT).as_posix())
                result[relative] = digest(regular_bytes(path, FILE_LIMIT))
        return dict(sorted(result.items()))

    # 新建私有tmpfs源目录并重核写入字节。
    def prepare(self, contents):
        if self.receipt["uid"] != 65532 or self.receipt["gid"] != 65532:
            raise WorkerError("WORKER_IDENTITY_INVALID")
        self.budget()
        if ROOT.exists() or ROOT.is_symlink():
            raise WorkerError("PROJECT_DIRECTORY_ALREADY_EXISTS")
        ROOT.mkdir(mode=0o700)
        for name, raw in sorted(contents.items()):
            self.budget()
            path = ROOT / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as output:
                output.write(raw)
        self.receipt["source_before"] = self.inventory()
        if self.receipt["source_before"] != {name: digest(raw) for name, raw in sorted(contents.items())}:
            raise WorkerError("WRITTEN_SOURCE_DISAGREEMENT")
        self.control = Path(tempfile.mkdtemp(prefix="d18-control-", dir="/tmp"))
        self.control.chmod(0o700)
        os.chdir(ROOT)
        self.receipt["cwd"] = str(Path.cwd())

    # 只核已装依赖，不安装或联网补齐。
    def dependencies(self):
        from packaging.requirements import Requirement
        from packaging.specifiers import SpecifierSet
        from packaging.utils import canonicalize_name
        # The -I worker's sys.path still excludes the project and /work.
        import pytest
        if str(Path(pytest.__file__).resolve()).startswith(str(ROOT) + "/"):
            raise WorkerError("TEST_TOOL_ORIGIN_INVALID")
        config = tomllib.loads(regular_bytes(ROOT / "pyproject.toml", FILE_LIMIT).decode("utf-8-sig"))
        project = config.get("project", {})
        if type(project) is not dict:
            raise WorkerError("PROJECT_METADATA_INVALID")
        python_requirement = project.get("requires-python")
        if python_requirement is not None and (type(python_requirement) is not str
                or not SpecifierSet(python_requirement).contains(platform.python_version(), prereleases=True)):
            raise WorkerError("PYTHON_REQUIREMENT_NOT_SATISFIED")
        optional = project.get("optional-dependencies", {})
        if type(optional) is not dict:
            raise WorkerError("PROJECT_METADATA_INVALID")
        runtime, tests = project.get("dependencies", []), optional.get("test", [])
        if type(runtime) is not list or type(tests) is not list or len(runtime) + len(tests) > 20:
            raise WorkerError("DEPENDENCY_DECLARATIONS_INVALID")
        rows = []
        for raw in [*runtime, *tests]:
            self.budget()
            if type(raw) is not str or len(raw) > 256:
                raise WorkerError("DEPENDENCY_DECLARATIONS_INVALID")
            requirement = Requirement(raw)
            name = canonicalize_name(requirement.name)
            if name not in {"flask", "pytest"} or requirement.url or requirement.extras or requirement.marker:
                raise WorkerError("DEPENDENCY_DECLARATION_OUTSIDE_PROFILE")
            try:
                version = metadata.version(name)
                satisfied = requirement.specifier.contains(version, prereleases=True)
            except metadata.PackageNotFoundError:
                version, satisfied = None, False
            rows.append({"name": name, "version": version, "requirement": raw, "satisfied": bool(satisfied)})
        self.receipt["dependencies"] = rows
        self.receipt["dependency_ready"] = bool(rows) and {item["name"] for item in rows} == {"flask", "pytest"} and all(item["satisfied"] for item in rows)
        if not self.receipt["dependency_ready"]:
            raise WorkerError("DEPENDENCIES_NOT_READY")

    # 非阻塞回收已退出的子进程。
    @staticmethod
    def reap_orphans():
        while True:
            try:
                observed, _ = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return
            if observed == 0:
                return

    # 权限错误仍作可能存活，不能当缺席。
    def group_alive(self, group):
        if self.process is None or self.process.poll() is not None:
            self.reap_orphans()
        try:
            os.killpg(group, 0)
            return True
        except ProcessLookupError:
            return False
        except (PermissionError, OSError):
            return True

    # 仅请求SIGTERM，不强杀进程组。
    @staticmethod
    def normal_stop(group):
        try:
            os.killpg(group, signal.SIGTERM)
        except ProcessLookupError:
            pass

    # 阶段单独进程组；主进程退出不代表组空。
    def phase(self, label):
        self.budget()
        origin_path = self.control / (label + "-origin.json")
        environment = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
            "HOME": "/tmp", "TMPDIR": "/tmp", "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
            "PYTEST_ADDOPTS": "", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1"}
        with (self.control / (label + ".stdout")).open("w+b") as stdout, (self.control / (label + ".stderr")).open("w+b") as stderr:
            self.process = subprocess.Popen([sys.executable, "-I", "-B", "-c", CHILD_CODE, label, str(origin_path)],
                cwd=ROOT, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                env=environment, start_new_session=True)
            group = self.process.pid
            self.receipt["children_exit_confirmed"] = False
            stopping_at = None
            try:
                while True:
                    code = self.process.poll()
                    oversized = os.fstat(stdout.fileno()).st_size > LOG_LIMIT or os.fstat(stderr.fileno()).st_size > LOG_LIMIT
                    xml = Path("/tmp/d18-junit.xml")
                    if xml.exists() and (xml.is_symlink() or xml.stat().st_size > XML_LIMIT):
                        oversized = True
                    if oversized and self.stop_reason is None:
                        self.stop_reason = "output_limit"
                    if time.monotonic() >= self.deadline and self.stop_reason is None:
                        self.stop_reason = "deadline"
                    if code is not None and not self.group_alive(group):
                        self.receipt["children_exit_confirmed"] = True
                        break
                    if (self.stop_reason is not None or code is not None) and stopping_at is None:
                        if code is not None and self.stop_reason is None:
                            self.receipt["error"] = "CHILDREN_REMAINED_AFTER_PHASE"
                        self.normal_stop(group)
                        stopping_at = time.monotonic()
                    if stopping_at is not None and time.monotonic() - stopping_at >= GRACE_SECONDS:
                        self.pending_group = group
                        self.receipt["error"] = "CHILD_GROUP_EXIT_UNCONFIRMED"
                        break
                    time.sleep(0.05)
            except BaseException:
                self.normal_stop(group)
                end = time.monotonic() + GRACE_SECONDS
                while self.group_alive(group) and time.monotonic() < end:
                    time.sleep(0.05)
                self.receipt["children_exit_confirmed"] = not self.group_alive(group)
                if not self.receipt["children_exit_confirmed"]:
                    self.pending_group = group
                raise
            stdout.flush()
            stderr.flush()
            stdout.seek(0)
            stderr.seek(0)
            value = {"exit_code": self.process.poll(),
                "stdout_b64": base64.b64encode(stdout.read(LOG_LIMIT)).decode("ascii"),
                "stderr_b64": base64.b64encode(stderr.read(LOG_LIMIT)).decode("ascii")}
        self.receipt[label] = value
        if origin_path.exists():
            observation = strict_json(regular_bytes(origin_path, 4096))
            if (type(observation) is not dict or set(observation) != {"origin", "cwd"}
                    or observation["cwd"] != str(ROOT)):
                raise WorkerError("APPLICATION_ORIGIN_RECEIPT_INVALID")
            origin = observation["origin"]
            if origin is not None and origin != "/tmp/project/flaskr/__init__.py":
                raise WorkerError("APPLICATION_SOURCE_ORIGIN_MISMATCH")
            self.receipt["application_origin"] = origin
        if value["exit_code"] == 0 and self.receipt["application_origin"] is None:
            raise WorkerError("APPLICATION_ORIGIN_UNAVAILABLE")
        return value

    # 收集成功且子组已退才开放测试阶段。
    def execute(self):
        contents = self.read_input()
        self.prepare(contents)
        self.dependencies()
        collection = self.phase("collection")
        if (collection["exit_code"] == 0 and self.stop_reason is None
                and self.receipt["children_exit_confirmed"] and self.receipt["error"] is None):
            self.phase("test")

    # 子组未退仍保持worker存活，回执不代替停止。
    def finish(self):
        if self.receipt["children_exit_confirmed"] and ROOT.is_dir():
            try:
                self.receipt["source_after"] = self.inventory()
                if self.receipt["source_after"] != self.receipt["source_before"]:
                    self.receipt["error"] = self.receipt["error"] or "PROJECT_SOURCE_CHANGED_DURING_RUN"
            except Exception as exc:
                self.receipt["error"] = self.receipt["error"] or (str(exc) if isinstance(exc, WorkerError) else type(exc).__name__)
        junit = Path("/tmp/d18-junit.xml")
        if self.receipt["children_exit_confirmed"] and junit.exists():
            try:
                self.receipt["junit_b64"] = base64.b64encode(regular_bytes(junit, XML_LIMIT)).decode("ascii")
            except WorkerError:
                self.stop_reason = self.stop_reason or "output_limit"
                self.receipt["error"] = self.receipt["error"] or "JUNIT_LIMIT_OR_TYPE"
        self.receipt["stop_reason"] = self.stop_reason
        self.receipt["finished_at"] = now()
        raw = encoded(self.receipt)
        if len(raw) > RECEIPT_LIMIT:
            # Never emit an unbounded result or silently call a partial result complete.
            self.receipt.update(junit_b64="", collection=None, test=None,
                error="RECEIPT_BYTE_LIMIT", stop_reason="output_limit")
            raw = encoded(self.receipt)
        sys.stdout.buffer.write(raw)
        sys.stdout.buffer.flush()
        # A partial receipt is not a stopped-resource claim.  Keep PID 1 alive
        # while a child group remains, so the caller can retain real ownership.
        while self.pending_group is not None and self.group_alive(self.pending_group):
            time.sleep(0.1)
        self.reap_orphans()
        tested = self.receipt["test"]
        if self.receipt["error"] is not None or self.stop_reason is not None:
            return 2
        return tested["exit_code"] if tested and tested["exit_code"] is not None else 2


# 两种信号同样锁存，异常仍留真实收尾。
def main():
    worker = Worker()
    signal.signal(signal.SIGTERM, worker.on_term)
    signal.signal(signal.SIGINT, worker.on_term)
    try:
        worker.execute()
    except BaseException as exc:
        worker.receipt["error"] = worker.receipt["error"] or (str(exc) if isinstance(exc, WorkerError) else type(exc).__name__)
    return worker.finish()


if __name__ == "__main__":
    raise SystemExit(main())
