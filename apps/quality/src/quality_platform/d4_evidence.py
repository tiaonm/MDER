# D4可信owner的有界字节包，精确成员／主体／摘要核对及同卷排他落位；落位仍不等于DB已提交。
"""D4 local byte bundles: bounded staging, atomic placement, and verification.

This is not an authorization or database-commit boundary. The trusted caller
must authenticate its collector, check the signed receipt and every existing
Scope/parent/source binding, perform HTTP redaction, and commit an Observation
only after placement. No caller boolean grants that authority here. A placed
bundle without its caller-owned database index is an orphan, not committed
evidence; reports must resolve that index before using ``verify``.

The store directory must be writable only by its trusted owner. Worker code
must not have concurrent write access to it. Files retain opaque original bytes
(including corrupt or missing JUnit facts); an extension does not certify JSON,
XML, contract validity, successful execution, or response-body correctness.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
from uuid import UUID, uuid4

from .d2_evidence import EvidenceError, _mkdir, _no_links


SCHEMA = "d4-evidence-manifest/v1"
MAX_FILES = 128  # Includes manifest.json, not only payload files.
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_SCHEMA_DOCUMENT_BYTES = 4 * 1024 * 1024
MAX_TOTAL_BYTES = 8 * 1024 * 1024  # Includes manifest.json.
UUID_FIELDS = ("workspace_id", "scope_id", "run_id", "task_id", "attempt_id",
               "operation_id", "target_snapshot_id", "identity_ref",
               "provenance_ref", "source_assurance_ref")
SUBJECT_FIELDS = frozenset((*UUID_FIELDS, "driver_revision", "received_at", "execution_platform_version"))
_KINDS = frozenset({"pytest", "openapi", "flow"})
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}\Z")
_VERSION = re.compile(r"v?[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9.+-]*\Z")
_UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)\Z")
_HTTP_FILES = frozenset({"request.json", "response.json", "body.sha256", "meta.json"})
_PYTEST_FILES = frozenset({"junit.xml", "stdout.log", "stderr.log", "execution.json"})
_RESERVED = frozenset({"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))})


def _fail(code):
    raise EvidenceError(code)


def _uuid(value):
    try:
        if type(value) is not str or str(UUID(value)) != value:
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        _fail("D4_EVIDENCE_SUBJECT_INVALID")
    return value


# 主体字段集合封闭，UUID、UTC接收时间和执行版本都必须显式提供。
def _subject(value):
    if type(value) is not dict or set(value) != SUBJECT_FIELDS:
        _fail("D4_EVIDENCE_SUBJECT_FIELDS_INVALID")
    result = {key: _uuid(value[key]) for key in UUID_FIELDS}
    driver = value["driver_revision"]
    if (type(driver) is not str or not driver or len(driver) > 256
            or any(ord(char) < 32 or ord(char) == 127 for char in driver)):
        _fail("D4_EVIDENCE_DRIVER_REVISION_INVALID")
    version = value["execution_platform_version"]
    if type(version) is not str or len(version) > 64 or not _VERSION.fullmatch(version):
        _fail("D4_EVIDENCE_EXECUTION_VERSION_INVALID")
    received = value["received_at"]
    try:
        if type(received) is not str or not _UTC.fullmatch(received):
            raise ValueError
        parsed = datetime.fromisoformat(received.replace("Z", "+00:00"))
        if parsed.utcoffset() != timedelta(0):
            raise ValueError
    except (ValueError, TypeError):
        _fail("D4_EVIDENCE_RECEIVED_AT_INVALID")
    result.update(driver_revision=driver, received_at=received, execution_platform_version=version)
    return result


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True,
                       indent=2) + "\n").encode("utf-8")


def _json_object(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError
            result[key] = value
        return result

    def constant(value):
        raise ValueError

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)
        if type(value) is not dict:
            raise ValueError
        return value
    except (ValueError, TypeError, UnicodeError, RecursionError):
        _fail("D4_EVIDENCE_MANIFEST_INVALID")


def _path(value):
    if (type(value) is not str or not value or len(value) > 256 or "\\" in value
            or ":" in value or PurePosixPath(value).is_absolute()
            or PurePosixPath(value).as_posix() != value
            or any(part in {"", ".", ".."} or part.startswith(".") for part in value.split("/"))):
        _fail("D4_EVIDENCE_PATH_INVALID")
    return tuple(value.split("/"))


# 每入口仅接收登记文件布局，叶文件与父目录均拒绝大小写碰撞，不以扩展名推断内容有效。
def _layout(kind, subject, paths):
    if type(kind) is not str or kind not in _KINDS:
        _fail("D4_EVIDENCE_KIND_INVALID")
    if not paths or len(paths) + 1 > MAX_FILES:
        _fail("D4_EVIDENCE_FILE_COUNT_LIMIT")
    if any(type(path) is not str for path in paths):
        _fail("D4_EVIDENCE_PATH_INVALID")
    if len({path.casefold() for path in paths}) != len(paths):
        _fail("D4_EVIDENCE_CASE_COLLISION")
    task_id = subject["task_id"]
    observation = task_id + "/observation.json"
    if observation not in paths:
        _fail("D4_EVIDENCE_OBSERVATION_REQUIRED")
    groups = {}
    pytest_names = set()
    contract_names = set()
    directories = {task_id}
    for path in paths:
        parts = _path(path)
        if parts[0] != task_id:
            _fail("D4_EVIDENCE_TASK_PATH_MISMATCH")
        if parts == (task_id, "observation.json"):
            continue
        if len(parts) != 3:
            _fail("D4_EVIDENCE_FILE_SHAPE_INVALID")
        _, group, filename = parts
        directories.add(task_id + "/" + group)
        if kind == "pytest" and group == "pytest" and filename in _PYTEST_FILES:
            pytest_names.add(filename)
        elif kind == "openapi" and group == "contract" and filename in {"source.json", "source.yaml"}:
            contract_names.add(filename)
        elif kind in {"openapi", "flow"} and filename in _HTTP_FILES:
            if not _ID.fullmatch(group) or group.casefold() in _RESERVED:
                _fail("D4_EVIDENCE_STEP_ID_INVALID")
            groups.setdefault(group, set()).add(filename)
        else:
            _fail("D4_EVIDENCE_FILE_SHAPE_INVALID")
    if kind == "pytest" and not {"stdout.log", "stderr.log", "execution.json"} <= pytest_names:
        _fail("D4_EVIDENCE_PYTEST_FILES_REQUIRED")
    if len(contract_names) > 1:
        _fail("D4_EVIDENCE_CONTRACT_SOURCE_COLLISION")
    if any(names != _HTTP_FILES for names in groups.values()):
        _fail("D4_EVIDENCE_HTTP_FILE_SET_INVALID")
    # Distinct spelling of parent directories is a collision on Windows even
    # when the leaf names differ. Match all ancestor spellings as well.
    if len({directory.casefold() for directory in directories}) != len(directories):
        _fail("D4_EVIDENCE_CASE_COLLISION")
    return directories


# 只有原生schema文件享具名4MiB上限，其余沿普通文件预算；此函数不授予采集权。
def evidence_file_limit(kind, subject, relative_path):
    """Derive a fixed bound from the checked kind and original Task namespace.

    This is a byte bound, never authorization. Full collection shape, signed
    parent bindings and ownership are still checked by the existing callers.
    """
    checked = _subject(subject)
    if type(kind) is not str or kind not in _KINDS:
        _fail("D4_EVIDENCE_KIND_INVALID")
    parts = _path(relative_path)
    task = checked["task_id"]
    if parts[0] != task:
        _fail("D4_EVIDENCE_TASK_PATH_MISMATCH")
    if parts == (task, "observation.json"):
        return MAX_FILE_BYTES
    if len(parts) != 3:
        _fail("D4_EVIDENCE_FILE_SHAPE_INVALID")
    _, group, filename = parts
    if kind == "openapi" and group == "contract" and filename in {"source.json", "source.yaml"}:
        return MAX_SCHEMA_DOCUMENT_BYTES
    if kind == "pytest" and group == "pytest" and filename in _PYTEST_FILES:
        return MAX_FILE_BYTES
    if kind in {"openapi", "flow"} and filename in _HTTP_FILES:
        if not _ID.fullmatch(group) or group.casefold() in _RESERVED:
            _fail("D4_EVIDENCE_STEP_ID_INVALID")
        return MAX_FILE_BYTES
    _fail("D4_EVIDENCE_FILE_SHAPE_INVALID")


# 总量包含manifest，并核每文件限额及精确布局，不能通过拆小文件绕过总包上限。
def _entries(kind, subject, entries, *, manifest_size):
    if type(entries) is not list or not entries or len(entries) + 1 > MAX_FILES:
        _fail("D4_EVIDENCE_FILE_COUNT_LIMIT")
    paths = []
    total = manifest_size
    for entry in entries:
        if (type(entry) is not dict or set(entry) != {"path", "size_bytes", "sha256"}
                or type(entry["path"]) is not str
                or type(entry["size_bytes"]) is not int or entry["size_bytes"] < 0
                or type(entry["sha256"]) is not str or not _HEX.fullmatch(entry["sha256"])):
            _fail("D4_EVIDENCE_FILE_ENTRY_INVALID")
        if entry["size_bytes"] > evidence_file_limit(kind, subject, entry["path"]):
            _fail("D4_EVIDENCE_FILE_ENTRY_INVALID")
        paths.append(entry["path"])
        total += entry["size_bytes"]
    if len(set(paths)) != len(paths):
        _fail("D4_EVIDENCE_FILE_SET_INVALID")
    if total > MAX_TOTAL_BYTES:
        _fail("D4_EVIDENCE_TOTAL_BYTES_LIMIT")
    return _layout(kind, subject, paths)


# 普通单链接文件经句柄／路径inode对照有界读；上游仍负责可信owner独占存储目录。
def _read(path, limit=MAX_FILE_BYTES):
    path = _no_links(path)
    try:
        before = path.stat()
        if not stat.S_ISREG(before.st_mode):
            _fail("D4_EVIDENCE_REGULAR_FILE_REQUIRED")
        if before.st_nlink != 1:
            _fail("EVIDENCE_LINK_DENIED")
        if before.st_size > limit:
            _fail("D4_EVIDENCE_FILE_BYTES_LIMIT")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags)
        with os.fdopen(descriptor, "rb") as stream:
            opened = os.fstat(stream.fileno())
            if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino) or opened.st_nlink != 1:
                _fail("D4_EVIDENCE_FILE_CHANGED")
            raw = stream.read(limit + 1)
        after = _no_links(path).stat()
        if (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino) or after.st_nlink != 1:
            _fail("D4_EVIDENCE_FILE_CHANGED")
        if len(raw) > limit:
            _fail("D4_EVIDENCE_FILE_BYTES_LIMIT")
        return raw
    except OSError:
        _fail("D4_EVIDENCE_FILE_UNAVAILABLE")


def _write(path, raw, *, kind=None, subject=None, relative_path=None):
    _no_links(path, must_exist=False)
    limit = (MAX_FILE_BYTES if kind is None and subject is None and relative_path is None
             else evidence_file_limit(kind, subject, relative_path))
    if len(raw) > limit:
        _fail("D4_EVIDENCE_FILE_BYTES_LIMIT")
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    except FileExistsError:
        _fail("EVIDENCE_OVERWRITE_DENIED")
    except OSError:
        _fail("D4_EVIDENCE_WRITE_FAILED")


def _sync_directory(path):
    if os.name != "nt":
        try:
            descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        except OSError:
            _fail("D4_EVIDENCE_DIRECTORY_SYNC_FAILED")


# Windows rename或Linux renameat2的真实不替换原语，不支持即拒绝，不回退覆盖／复制。
def _atomic_move_noreplace(source, destination):
    """Use an actual no-replace primitive; never fall back to replace/copy."""
    try:
        if os.name == "nt":
            # Python's Windows rename refuses an existing destination, even
            # when it is an empty directory. It does not call replace().
            os.rename(source, destination)
        elif sys.platform.startswith("linux"):
            library = ctypes.CDLL(None, use_errno=True)
            rename = getattr(library, "renameat2", None)
            if rename is None:
                _fail("D4_EVIDENCE_ATOMIC_MOVE_UNSUPPORTED")
            rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
            rename.restype = ctypes.c_int
            if rename(-100, os.fsencode(source), -100, os.fsencode(destination), 1) != 0:
                code = ctypes.get_errno()
                if code in {errno.ENOSYS, errno.EINVAL, errno.ENOTSUP}:
                    _fail("D4_EVIDENCE_ATOMIC_MOVE_UNSUPPORTED")
                raise OSError(code, os.strerror(code))
        else:
            _fail("D4_EVIDENCE_ATOMIC_MOVE_UNSUPPORTED")
    except OSError as exc:
        # Windows may return AccessDenied rather than AlreadyExists for an
        # existing directory. Both facts still mean the run cannot be replaced.
        if (exc.errno in {errno.EEXIST, errno.ENOTEMPTY} or isinstance(exc, FileExistsError)
                or os.path.lexists(destination)):
            _fail("EVIDENCE_OVERWRITE_DENIED")
        if exc.errno == errno.EXDEV:
            _fail("EVIDENCE_SAME_VOLUME_REQUIRED")
        _fail("EVIDENCE_ATOMIC_MOVE_FAILED")


class D4EvidenceStore:
    """A trusted-owner local store; placement is never a database commitment."""

    def __init__(self, root: Path):
        raw = Path(root).absolute()
        _no_links(raw, must_exist=False)
        root = raw.resolve(strict=False)
        release = Path(__file__).resolve().parents[2]
        if root.is_relative_to(release) or release.is_relative_to(root):
            _fail("EVIDENCE_ROOT_MUST_BE_OUTSIDE_RELEASE")
        self.root = _mkdir(root)
        self.staging = _mkdir(self.root / "staging")
        self.final = _mkdir(self.root / "evidence")

    # 新建私有暂存，逐字节摘要并封存manifest；不得替换已有Run或将暂存直接称已提交。
    def stage(self, kind: str, subject: dict, files: dict[str, bytes]) -> dict:
        """Write a new private staging folder; return a relative staging ticket."""
        checked = _subject(subject)
        if type(files) is not dict:
            _fail("D4_EVIDENCE_FILES_INVALID")
        directories = _layout(kind, checked, list(files))
        entries = []
        for path in sorted(files):
            raw = files[path]
            if type(raw) is not bytes:
                _fail("D4_EVIDENCE_FILE_BYTES_REQUIRED")
            if len(raw) > evidence_file_limit(kind, checked, path):
                _fail("D4_EVIDENCE_FILE_BYTES_LIMIT")
            entries.append({"path": path, "size_bytes": len(raw), "sha256": _digest(raw)})
        manifest = {"schema": SCHEMA, "kind": kind, "subject": checked, "files": entries}
        manifest_raw = _json_bytes(manifest)
        if len(manifest_raw) > MAX_FILE_BYTES:
            _fail("D4_EVIDENCE_FILE_BYTES_LIMIT")
        _entries(kind, checked, entries, manifest_size=len(manifest_raw))
        _no_links(self.root)
        _no_links(self.staging)
        _no_links(self.final)
        if os.path.lexists(self.final / checked["run_id"]):
            _fail("EVIDENCE_OVERWRITE_DENIED")
        stage_id = str(uuid4())
        folder = self.staging / stage_id
        try:
            folder.mkdir(exist_ok=False)
        except OSError:
            _fail("D4_EVIDENCE_STAGE_CREATION_FAILED")
        _no_links(folder)
        for directory in sorted(directories):
            _mkdir(folder.joinpath(*PurePosixPath(directory).parts))
        for path, raw in files.items():
            _write(folder.joinpath(*PurePosixPath(path).parts), raw, kind=kind, subject=checked, relative_path=path)
        _write(folder / "manifest.json", manifest_raw)
        for directory in sorted(directories, key=lambda value: value.count("/"), reverse=True):
            _sync_directory(folder.joinpath(*PurePosixPath(directory).parts))
        _sync_directory(folder)
        reference = {"manifest_ref": "evidence/" + checked["run_id"] + "/manifest.json",
                     "manifest_sha256": _digest(manifest_raw)}
        self._verify_folder(folder, reference, expected_subject=checked)
        return {"stage_id": stage_id, **reference}

    def _reference(self, reference):
        if type(reference) is not dict or set(reference) != {"manifest_ref", "manifest_sha256"}:
            _fail("D4_EVIDENCE_REFERENCE_INVALID")
        parts = _path(reference["manifest_ref"])
        if len(parts) != 3 or parts[0] != "evidence" or parts[2] != "manifest.json":
            _fail("D4_EVIDENCE_REFERENCE_PATH_INVALID")
        run_id = _uuid(parts[1])
        if type(reference["manifest_sha256"]) is not str or not _HEX.fullmatch(reference["manifest_sha256"]):
            _fail("D4_EVIDENCE_REFERENCE_DIGEST_INVALID")
        return run_id

    # 从已绑定manifest核全部目录、文件与原字节，未解释成员、硬链接或主体不合均拒绝。
    def _verify_folder(self, folder, reference, *, expected_subject=None):
        run_id = self._reference(reference)
        folder = _no_links(folder)
        if not folder.is_dir():
            _fail("EVIDENCE_DIRECTORY_REQUIRED")
        raw_manifest = _read(folder / "manifest.json")
        if _digest(raw_manifest) != reference["manifest_sha256"]:
            _fail("EVIDENCE_MANIFEST_DIGEST_MISMATCH")
        manifest = _json_object(raw_manifest)
        if set(manifest) != {"schema", "kind", "subject", "files"} or manifest["schema"] != SCHEMA:
            _fail("D4_EVIDENCE_MANIFEST_INVALID")
        subject = _subject(manifest["subject"])
        if subject["run_id"] != run_id or (expected_subject is not None and subject != _subject(expected_subject)):
            _fail("D4_EVIDENCE_SUBJECT_MISMATCH")
        directories = _entries(manifest["kind"], subject, manifest["files"], manifest_size=len(raw_manifest))
        wanted = {entry["path"] for entry in manifest["files"]} | {"manifest.json"}
        found_files, found_directories = set(), set()
        pending = [folder]
        while pending:
            current = pending.pop()
            try:
                with os.scandir(current) as iterator:
                    for entry in iterator:
                        checked = _no_links(Path(entry.path))
                        if not checked.is_relative_to(folder):
                            _fail("EVIDENCE_PATH_OUTSIDE_ROOT")
                        relative = checked.relative_to(folder).as_posix()
                        info = checked.stat()
                        if stat.S_ISDIR(info.st_mode):
                            if relative not in directories:
                                _fail("EVIDENCE_FILE_SET_INVALID")
                            found_directories.add(relative)
                            pending.append(checked)
                        elif stat.S_ISREG(info.st_mode):
                            if relative not in wanted or info.st_nlink != 1:
                                _fail("EVIDENCE_FILE_SET_INVALID")
                            found_files.add(relative)
                        else:
                            _fail("EVIDENCE_FILE_SET_INVALID")
                        if len(found_files) > MAX_FILES or len(found_directories) > MAX_FILES:
                            _fail("EVIDENCE_FILE_SET_INVALID")
            except OSError:
                _fail("D4_EVIDENCE_DIRECTORY_UNAVAILABLE")
        if found_files != wanted or found_directories != directories:
            _fail("EVIDENCE_FILE_SET_INVALID")
        for entry in manifest["files"]:
            raw = _read(folder.joinpath(*PurePosixPath(entry["path"]).parts),
                        limit=evidence_file_limit(manifest["kind"], subject, entry["path"]))
            if len(raw) != entry["size_bytes"] or _digest(raw) != entry["sha256"]:
                _fail("EVIDENCE_FILE_DIGEST_MISMATCH")
        return {"available": True, "reason": None, "placement": "placed", "manifest": manifest,
                "files": deepcopy(manifest["files"])}

    # 同卷暂存复核后排他移动并再次核字节；独立DB owner事务才可提交Observation。
    def finish(self, staged: dict) -> dict:
        """Atomically place a checked stage without replacing any run folder."""
        if type(staged) is not dict or set(staged) != {"stage_id", "manifest_ref", "manifest_sha256"}:
            _fail("D4_EVIDENCE_STAGE_TICKET_INVALID")
        stage_id = _uuid(staged["stage_id"])
        reference = {key: staged[key] for key in ("manifest_ref", "manifest_sha256")}
        run_id = self._reference(reference)
        _no_links(self.root)
        _no_links(self.staging)
        _no_links(self.final)
        destination = self.final / run_id
        if os.path.lexists(destination):
            _fail("EVIDENCE_OVERWRITE_DENIED")
        folder = _no_links(self.staging / stage_id)
        self._verify_folder(folder, reference)
        if folder.stat().st_dev != self.final.stat().st_dev:
            _fail("EVIDENCE_SAME_VOLUME_REQUIRED")
        _atomic_move_noreplace(folder, destination)
        _sync_directory(self.final)
        self._verify_folder(destination, reference)
        return reference

    # 只核最终放置可用性，调用者必须另查DB索引；缺失不返回空成功。
    def verify(self, reference: dict, *, expected_subject: dict | None = None) -> dict:
        """Verify only a final placement; caller must separately resolve DB index."""
        try:
            run_id = self._reference(reference)
            _no_links(self.root)
            _no_links(self.final)
            return self._verify_folder(self.final / run_id, reference, expected_subject=expected_subject)
        except (EvidenceError, OSError, ValueError, TypeError, AttributeError) as exc:
            return {"available": False, "reason": getattr(exc, "code", "D4_EVIDENCE_REFERENCE_INVALID"),
                    "placement": None, "manifest": None, "files": []}
