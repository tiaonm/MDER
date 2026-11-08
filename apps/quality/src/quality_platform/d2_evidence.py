# D2/D3证据字节存储与客户投影：文件落位不是DB提交，调用者另负责签名、Scope及来源授权。
"""D2 local ObjectStorePort: checked bytes, atomic placement, DB-owned commit.

The caller is evidence_service and must authenticate the collector, verify its
signature and resolve every Scope/Attempt/source reference before calling stage.
This module never creates a committed Observation or grants access by itself.
"""
from __future__ import annotations

import base64
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import html
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
from uuid import UUID, uuid4

from . import __version__


class EvidenceError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


UUID_FIELDS = ("workspace_id", "scope_id", "run_id", "task_id", "attempt_id",
    "operation_id", "target_snapshot_id", "instance_id", "target_ref",
    "provenance_ref", "source_assurance_ref", "identity_ref")
SUBJECT_FIELDS = UUID_FIELDS + ("driver_revision", "received_at")
FILE_NAMES = ("request.json", "response.json", "body.sha256", "meta.json")
MAX_BODY = 4096
MAX_FILE = 131072
HEX = re.compile(r"[0-9a-f]{64}\Z")
SENSITIVE_HEADERS = {"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key"}
SAFE_HEADERS = {"content-type", "content-length", "connection", "date", "server"}
REPORT_VERDICTS = ('观察一致', '观察不一致', '错误', '未执行')
REPORT_TEMPLATE_VERSION = 'v2'
REPORT_TEMPLATE_PATH = Path(__file__).parent / 'templates/customer_observation_v2.md'
REPORT_TEMPLATE_FIELDS = frozenset({
    'target_name', 'target_ref', 'snapshot_at', 'snapshot_id', 'revision_digest',
    'profile', 'identity_ref', 'started_at', 'finished_at', 'elapsed',
    'executed_count', 'implemented_count', 'coverage_scope', 'coverage_source',
    'consistent_count', 'different_count', 'error_count', 'unexecuted_count',
    'probe_count', 'check_count', 'check_row', 'comparison_reason', 'expected_source',
    'unexecuted_gaps', 'coverage_gaps', 'evidence_section', 'retest_section', 'runtime_section', 'execution_platform_version',
    'generator_version', 'template_version', 'generated_at', 'template_sha256', 'execution_version_source',
})
REPORT_PLACEHOLDER = re.compile(r'\{\{([a-z_][a-z0-9_]*)\}\}')


def _now():
    return datetime.now(timezone.utc).isoformat()


def _json_bytes(body):
    try:
        return (json.dumps(body, ensure_ascii=False, allow_nan=False, sort_keys=True,
            indent=2) + "\n").encode("utf-8")
    except (ValueError, TypeError, RecursionError):
        raise EvidenceError("EVIDENCE_JSON_INVALID") from None


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _uuid(value):
    try:
        if not isinstance(value, str) or str(UUID(value)) != value:
            raise ValueError
        return value
    except (ValueError, AttributeError, TypeError):
        raise EvidenceError("EVIDENCE_SUBJECT_INVALID") from None


def _bounded(value, depth=0, counter=None):
    counter = [0] if counter is None else counter
    counter[0] += 1
    if depth > 12 or counter[0] > 2048:
        raise EvidenceError("EVIDENCE_INPUT_LIMIT")
    if isinstance(value, dict):
        if len(value) > 128 or any(not isinstance(k, str) or len(k) > 128 for k in value):
            raise EvidenceError("EVIDENCE_INPUT_LIMIT")
        for item in value.values():
            _bounded(item, depth + 1, counter)
    elif isinstance(value, list):
        if len(value) > 128:
            raise EvidenceError("EVIDENCE_INPUT_LIMIT")
        for item in value:
            _bounded(item, depth + 1, counter)
    elif isinstance(value, str) and len(value) > MAX_FILE:
        raise EvidenceError("EVIDENCE_INPUT_LIMIT")


# 递归拒绝登记的凭据字段，不能把此字段检查称任意秘密内容检测。
def _no_credential_fields(value):
    if isinstance(value, dict):
        forbidden = {"password", "passwd", "private_key", "secret", "token", "access_token",
            "refresh_token", "authorization", "cookie", "dsn", "connection_string"}
        if any(key.casefold() in forbidden for key in value):
            raise EvidenceError("D2_CREDENTIAL_FIELD_DENIED")
        for child in value.values():
            _no_credential_fields(child)
    elif isinstance(value, list):
        for child in value:
            _no_credential_fields(child)


def _no_links(path, *, must_exist=True):
    path = Path(path).absolute()
    for component in [*reversed(path.parents), path]:
        try:
            info = component.lstat()
        except FileNotFoundError:
            if must_exist:
                raise EvidenceError("EVIDENCE_PATH_MISSING") from None
            continue
        except OSError:
            raise EvidenceError("EVIDENCE_PATH_UNAVAILABLE") from None
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise EvidenceError("EVIDENCE_LINK_DENIED")
    return path.resolve(strict=must_exist)


def _mkdir(path):
    _no_links(path, must_exist=False)
    try:
        path.mkdir(parents=True, exist_ok=True)
    except OSError:
        raise EvidenceError("EVIDENCE_DIRECTORY_UNAVAILABLE") from None
    real = _no_links(path)
    if not real.is_dir():
        raise EvidenceError("EVIDENCE_DIRECTORY_REQUIRED")
    return real


def _strict_json(raw):
    def mapping(items):
        body = {}
        for key, value in items:
            if key in body:
                raise ValueError
            body[key] = value
        return body
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=mapping,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        _bounded(value)
        if not isinstance(value, dict):
            raise ValueError
        return value
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise EvidenceError("EVIDENCE_JSON_INVALID") from None


def _read(path, limit=MAX_FILE):
    path = _no_links(path)
    if not path.is_file():
        raise EvidenceError("EVIDENCE_FILE_REQUIRED")
    try:
        if path.stat().st_size > limit:
            raise EvidenceError("EVIDENCE_FILE_LIMIT")
        with path.open("rb") as stream:
            raw = stream.read(limit + 1)
        if len(raw) > limit:
            raise EvidenceError("EVIDENCE_FILE_LIMIT")
        return raw
    except OSError:
        raise EvidenceError("EVIDENCE_FILE_UNAVAILABLE") from None


def _write(path, raw):
    if len(raw) > MAX_FILE:
        raise EvidenceError("EVIDENCE_FILE_LIMIT")
    try:
        with path.open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    except FileExistsError:
        raise EvidenceError("EVIDENCE_OVERWRITE_DENIED") from None
    except OSError:
        raise EvidenceError("EVIDENCE_WRITE_FAILED") from None


def _subject(bundle):
    subject = {}
    for key in UUID_FIELDS:
        subject[key] = _uuid(bundle.get(key))
    driver = bundle.get("driver_revision")
    if not isinstance(driver, str) or not driver or len(driver) > 256 or any(ord(c) < 32 for c in driver):
        raise EvidenceError("EVIDENCE_DRIVER_REVISION_INVALID")
    subject["driver_revision"] = driver
    try:
        received = bundle["received_at"]
        parsed = datetime.fromisoformat(received)
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise EvidenceError("EVIDENCE_SERVICE_TIME_REQUIRED") from None
    subject["received_at"] = received
    return subject


def _headers(headers):
    if not isinstance(headers, dict) or len(headers) > 32:
        raise EvidenceError("EVIDENCE_HEADERS_INVALID")
    result, omitted = {}, []
    for name, value in headers.items():
        if (not isinstance(name, str) or not isinstance(value, str) or not name
                or len(name) > 128 or len(value) > 2048
                or any(ord(c) < 32 for c in name + value)):
            raise EvidenceError("EVIDENCE_HEADERS_INVALID")
        lower = name.casefold()
        if lower in SENSITIVE_HEADERS:
            raise EvidenceError("D2_CREDENTIAL_HEADER_DENIED")
        if lower in result:
            raise EvidenceError("EVIDENCE_HEADERS_INVALID")
        if lower in SAFE_HEADERS:
            result[lower] = value
        else:
            omitted.append(lower)
    return result, omitted


# 按具名D2/D3捕获契约核发送／响应／正文摘要，未捕获正文保持不可用；四文件不保留正文原文。
def _capture(bundle):
    request, response = bundle.get("request"), bundle.get("response")
    if not isinstance(request, dict) or not isinstance(response, dict):
        raise EvidenceError("EVIDENCE_HTTP_CAPTURE_REQUIRED")
    d3 = bundle.get("profile") == "d3-local-windows-v1"
    if d3:
        check = bundle.get("check")
        if (not isinstance(check, dict)
                or set(check) != {"method", "path", "port", "request_timeout_seconds"}
                or check.get("method") != "GET" or type(check.get("port")) is not int
                or not isinstance(check.get("path"), str)
                or (check.get("port"), check.get("path")) not in {
                    (18761, "/health"), (18761, "/slow"), (18762, "/health")}
                or type(check.get("request_timeout_seconds")) is not int
                or check["request_timeout_seconds"] not in (1, 6)
                or request.get("method") != check["method"]
                or request.get("url") != "http://127.0.0.1:" + str(check["port"]) + check["path"]
                or request.get("body") not in (None, "")
                or (type(request.get("actually_sent")) is not bool and request.get("actually_sent") is not None)
                or "actually_sent" not in request):
            raise EvidenceError("D3_CAPTURE_PROFILE_MISMATCH")
    elif (bundle.get("profile") not in (None, "d2-local-windows-v1")
            or request.get("method") != "GET" or request.get("url") != "http://127.0.0.1:18761/health"
            or request.get("body") not in (None, "") or type(request.get("actually_sent")) is not bool):
        raise EvidenceError("D2_HTTP_PROFILE_MISMATCH")
    request_headers, request_omitted = _headers(request.get("headers", {}))
    response_headers, response_omitted = _headers(response.get("headers", {}))
    required = ("received", "body_complete", "body_available")
    if any(type(response.get(key)) is not bool for key in required):
        raise EvidenceError("EVIDENCE_HTTP_CAPTURE_INVALID")
    count = response.get("captured_bytes")
    if type(count) is not int or not 0 <= count <= MAX_BODY:
        raise EvidenceError("EVIDENCE_HTTP_CAPTURE_INVALID")
    encoded = bundle.get("response_body_b64")
    if encoded is None:
        raw = None
    else:
        try:
            if not isinstance(encoded, str) or len(encoded) > 5464:
                raise ValueError
            raw = base64.b64decode(encoded, validate=True)
        except (ValueError, TypeError):
            raise EvidenceError("EVIDENCE_BODY_ENCODING_INVALID") from None
    digest = response.get("body_sha256")
    status = response.get("status")
    if response["received"]:
        if request["actually_sent"] is not True or type(status) is not int or not 100 <= status <= 599:
            raise EvidenceError("EVIDENCE_HTTP_CAPTURE_INVALID")
    elif (status is not None or response["body_available"] or response["body_complete"]
            or count != 0 or digest is not None or response_headers):
        raise EvidenceError("EVIDENCE_MISSING_RESPONSE_INVALID")
    if response["body_available"]:
        if (not response["received"] or raw is None or len(raw) != count
                or len(raw) > MAX_BODY or not isinstance(digest, str) or not HEX.fullmatch(digest)
                or _digest(raw) != digest):
            raise EvidenceError("EVIDENCE_BODY_DIGEST_MISMATCH")
        body_digest_file = (digest + "\n").encode("ascii")
    else:
        if count != 0 or raw not in (None, b"") or digest is not None or response["body_complete"]:
            raise EvidenceError("EVIDENCE_BODY_UNAVAILABLE_INVALID")
        body_digest_file = b""
    request_record = {"method": "GET", "url": request["url"], "headers": request_headers,
        "body": None, "actually_sent": request["actually_sent"], "redacted": bool(request_omitted),
        "omitted_header_names": sorted(request_omitted)}
    response_record = {"received": response["received"], "status": status,
        "headers": response_headers, "body_sha256": digest, "captured_bytes": count,
        "body_complete": response["body_complete"], "body_available": response["body_available"],
        "body_retained": False, "body_retention_scope": "four_file_artifact_set",
        "original_capture_retained_in": "scope_restricted_signed_supervisor_receipt",
        "missing_reason": None if response["received"] else "NO_RESPONSE_CAPTURED",
        "redacted": bool(response_omitted), "omitted_header_names": sorted(response_omitted)}
    if d3:
        reason = response.get("missing_reason")
        if ((reason is None and not response["received"])
                or (reason is not None and (not isinstance(reason, str)
                    or re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,127}", reason) is None))):
            raise EvidenceError("D3_CAPTURE_ERROR_REASON_INVALID")
        response_record["missing_reason"] = reason
    return request_record, response_record, body_digest_file


# 仅D3签名profile带运行版本、期限及追加停止复核来源，零新业务动作等边界不能省略。
def _d3_meta(bundle):
    """Only the signed D3 profile adds these execution bindings to its metadata."""
    if bundle.get("profile") != "d3-local-windows-v1":
        return None
    version = bundle.get("execution_platform_version")
    baseline = bundle.get("execution_baseline_sha256")
    if (not isinstance(version, str) or len(version) > 64
            or re.fullmatch(r"v?[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9.+-]*", version) is None
            or not isinstance(baseline, str) or HEX.fullmatch(baseline) is None
            or "deadline_at" not in bundle):
        raise EvidenceError("D3_EXECUTION_METADATA_INVALID")
    deadline = bundle["deadline_at"]
    if deadline is not None:
        try:
            parsed = datetime.fromisoformat(deadline)
            if parsed.utcoffset() is None:
                raise ValueError
        except (TypeError, ValueError):
            raise EvidenceError("D3_EXECUTION_METADATA_INVALID") from None
    metadata = {"profile": bundle["profile"], "check": deepcopy(bundle["check"]),
        "execution_platform_version": version, "execution_baseline_sha256": baseline,
        "deadline_at": deadline}
    if bundle.get("kind") == "stop_resolution":
        resolution = bundle.get("resolution")
        if (not isinstance(resolution, dict)
                or resolution.get("schema") != "d3-stop-resolution/v1"
                or resolution.get("original_status") != "unknown"
                or type(resolution.get("new_business_actions")) is not int
                or resolution["new_business_actions"] != 0
                or not isinstance(resolution.get("original_unknown_digest"), str)
                or HEX.fullmatch(resolution["original_unknown_digest"]) is None):
            raise EvidenceError("D3_STOP_RESOLUTION_METADATA_INVALID")
        metadata["stop_resolution"] = deepcopy(resolution)
    return metadata


class EvidenceStore:
    """Place checked D2 files; only the caller's later DB transaction commits."""
    def __init__(self, root: Path):
        raw = Path(root).absolute()
        _no_links(raw, must_exist=False)
        root = raw.resolve(strict=False)
        release = Path(__file__).resolve().parents[2]
        if root.is_relative_to(release) or release.is_relative_to(root):
            raise EvidenceError("EVIDENCE_ROOT_MUST_BE_OUTSIDE_RELEASE")
        self.root = _mkdir(root)
        self.staging = _mkdir(self.root / "staging")
        self.final = _mkdir(self.root / "evidence")

    def _reference(self, reference):
        if not isinstance(reference, dict):
            raise EvidenceError("EVIDENCE_REFERENCE_INVALID")
        subject = _subject(reference)
        if reference.get("final_relative_path") != "evidence/" + subject["run_id"]:
            raise EvidenceError("EVIDENCE_REFERENCE_PATH_INVALID")
        if not isinstance(reference.get("manifest_sha256"), str) or not HEX.fullmatch(reference["manifest_sha256"]):
            raise EvidenceError("EVIDENCE_REFERENCE_INVALID")
        entries = reference.get("files")
        expected_paths = {subject["task_id"] + "/" + name for name in FILE_NAMES}
        if not isinstance(entries, list) or len(entries) != 4:
            raise EvidenceError("EVIDENCE_FILE_SET_INVALID")
        seen = set()
        for item in entries:
            if (not isinstance(item, dict) or set(item) != {"path", "size_bytes", "sha256"}
                    or item.get("path") not in expected_paths or item["path"] in seen
                    or type(item.get("size_bytes")) is not int or not 0 <= item["size_bytes"] <= MAX_FILE
                    or not isinstance(item.get("sha256"), str) or not HEX.fullmatch(item["sha256"])):
                raise EvidenceError("EVIDENCE_FILE_SET_INVALID")
            seen.add(item["path"])
        artifacts = reference.get("artifact_ids")
        if (not isinstance(artifacts, list) or len(artifacts) != 4
                or any(not isinstance(item, str) for item in artifacts) or len(set(artifacts)) != 4):
            raise EvidenceError("EVIDENCE_ARTIFACT_IDS_INVALID")
        for artifact in artifacts:
            _uuid(artifact)
        return subject

    # 生成独立staging及四文件／manifest并核字节；不会创建已提交Observation，也不会覆盖历史Run目录。
    def stage(self, bundle: dict) -> dict:
        if not isinstance(bundle, dict):
            raise EvidenceError("EVIDENCE_BUNDLE_INVALID")
        _bounded(bundle)
        if len(_json_bytes(bundle)) > MAX_FILE:
            raise EvidenceError("EVIDENCE_INPUT_LIMIT")
        _no_credential_fields(bundle)
        subject = _subject(bundle)
        request, response, body_digest_file = _capture(bundle)
        d3_meta = _d3_meta(bundle)
        if not isinstance(bundle.get("process"), dict) or not isinstance(bundle.get("cleanup"), dict):
            raise EvidenceError("EVIDENCE_SUPERVISION_FACTS_REQUIRED")
        cleanup = bundle["cleanup"]
        if type(cleanup.get("confirmed")) is not bool or not isinstance(cleanup.get("attempts"), list):
            raise EvidenceError("EVIDENCE_CLEANUP_HISTORY_REQUIRED")
        folder = self.staging / str(uuid4())
        try:
            folder.mkdir(exist_ok=False)
        except OSError:
            raise EvidenceError("EVIDENCE_STAGE_CREATION_FAILED") from None
        folder = _no_links(folder)
        task_folder = _mkdir(folder / subject["task_id"])
        meta = {"schema": "d2-http-meta/v1", **subject,
            "service_recorded_at": _now(), "origin_kind": "platform_execution",
            "source_verification": "Caller verified signed supervisor receipt and resolved Scope/parent/source bindings",
            "response_body_state": "captured" if response["body_available"] else "unavailable",
            "body_complete": response["body_complete"], "body_retained": False,
            "body_retention_scope": "four_file_artifact_set",
            "original_capture_retained_in": "scope_restricted_signed_supervisor_receipt",
            "offline_original_body_reconstruction": False,
            "redaction": {"profile": "d2-health-no-credentials/v1", "request_body_absent": True,
                "headers_omitted": request["redacted"] or response["redacted"]},
            "truncated": response["body_available"] and not response["body_complete"],
            "process": deepcopy(bundle["process"]), "cleanup": deepcopy(cleanup)}
        if d3_meta is not None:
            meta.update(d3_meta)
            meta["redaction"]["profile"] = "d3-controlled-http-no-credentials/v1"
        payloads = {"request.json": _json_bytes(request), "response.json": _json_bytes(response),
            "body.sha256": body_digest_file, "meta.json": _json_bytes(meta)}
        files = []
        for name in FILE_NAMES:
            raw = payloads[name]
            _write(task_folder / name, raw)
            files.append({"path": subject["task_id"] + "/" + name,
                "size_bytes": len(raw), "sha256": _digest(raw)})
        artifacts = [str(uuid4()) for _ in FILE_NAMES]
        manifest = {"schema": "d2-http-manifest/v1", **subject,
            "artifact_ids": artifacts, "files": files,
            "body_digest_semantics": "SHA256 of actually captured original response bytes; four files retain digest only; bounded original capture remains in the Scope-restricted signed receipt",
            "storage_digest_semantics": "SHA256 of each stored file; distinct from original response-body digest"}
        manifest_raw = _json_bytes(manifest)
        _write(folder / "manifest.json", manifest_raw)
        result = {**subject, "stage_path": str(folder),
            "final_relative_path": "evidence/" + subject["run_id"],
            "manifest_sha256": _digest(manifest_raw), "files": files,
            "artifact_ids": artifacts, "manifest": manifest,
            "observation_subject": deepcopy(subject)}
        self._verify_folder(folder, result)
        return result

    # 目录成员须精确闭合，manifest／每文件／主体元数据逐一核摘要与绑定。
    def _verify_folder(self, folder, reference):
        subject = self._reference(reference)
        folder = _no_links(folder)
        if not folder.is_dir():
            raise EvidenceError("EVIDENCE_DIRECTORY_REQUIRED")
        found_files, found_dirs = set(), set()
        for path in folder.rglob("*"):
            checked = _no_links(path)
            if not checked.is_relative_to(folder):
                raise EvidenceError("EVIDENCE_PATH_OUTSIDE_ROOT")
            relative = path.relative_to(folder).as_posix()
            if checked.is_file():
                found_files.add(relative)
            elif checked.is_dir():
                found_dirs.add(relative)
            else:
                raise EvidenceError("EVIDENCE_FILE_SET_INVALID")
            if len(found_files) > 5 or len(found_dirs) > 1:
                raise EvidenceError("EVIDENCE_FILE_SET_INVALID")
        wanted = {item["path"] for item in reference["files"]} | {"manifest.json"}
        if found_files != wanted or found_dirs != {subject["task_id"]}:
            raise EvidenceError("EVIDENCE_FILE_SET_INVALID")
        raw_manifest = _read(folder / "manifest.json")
        if _digest(raw_manifest) != reference["manifest_sha256"]:
            raise EvidenceError("EVIDENCE_MANIFEST_DIGEST_MISMATCH")
        manifest = _strict_json(raw_manifest)
        if (manifest.get("schema") != "d2-http-manifest/v1"
                or any(manifest.get(key) != value for key, value in subject.items())
                or manifest.get("files") != reference["files"]
                or manifest.get("artifact_ids") != reference["artifact_ids"]):
            raise EvidenceError("EVIDENCE_MANIFEST_BINDING_MISMATCH")
        for item in reference["files"]:
            raw = _read(folder.joinpath(*PurePosixPath(item["path"]).parts))
            if len(raw) != item["size_bytes"] or _digest(raw) != item["sha256"]:
                raise EvidenceError("EVIDENCE_FILE_DIGEST_MISMATCH")
        meta = _strict_json(_read(folder / subject["task_id"] / "meta.json"))
        if any(meta.get(key) != value for key, value in subject.items()):
            raise EvidenceError("EVIDENCE_META_BINDING_MISMATCH")
        return {"available": True, "reason": None, "manifest": manifest,
            "files": deepcopy(reference["files"]), "final_relative_path": reference["final_relative_path"],
            "evidence_directory": str(self.root / reference["final_relative_path"]),
            "manifest_path": str(self.root / reference["final_relative_path"] / "manifest.json")}

    # 仅同卷、经核staging可移入新Run目录；目标存在即拒绝，孤立目录也不替换。
    def finish(self, staged: dict) -> dict:
        subject = self._reference(staged)
        raw_stage = staged.get("stage_path")
        if not isinstance(raw_stage, str):
            raise EvidenceError("EVIDENCE_STAGE_PATH_INVALID")
        stage = _no_links(Path(raw_stage))
        if stage.parent != self.staging or str(stage.name) != _uuid(stage.name):
            raise EvidenceError("EVIDENCE_STAGE_PATH_INVALID")
        self._verify_folder(stage, staged)
        _no_links(self.final)
        destination = self.final / subject["run_id"]
        if destination.exists() or destination.is_symlink():
            raise EvidenceError("EVIDENCE_OVERWRITE_DENIED")
        if stage.stat().st_dev != self.final.stat().st_dev:
            raise EvidenceError("EVIDENCE_SAME_VOLUME_REQUIRED")
        try:
            # Windows rename fails if the destination exists. This controlled
            # profile never replaces a run directory, including an orphan.
            os.rename(stage, destination)
        except FileExistsError:
            raise EvidenceError("EVIDENCE_OVERWRITE_DENIED") from None
        except OSError:
            raise EvidenceError("EVIDENCE_ATOMIC_MOVE_FAILED") from None
        reference = deepcopy(staged)
        reference.pop("stage_path", None)
        self._verify_folder(destination, reference)
        return reference

    # 不可用以available=false及原因返回；不能把文件缺失当空证据成功。
    def verify(self, reference: dict) -> dict:
        try:
            subject = self._reference(reference)
            return self._verify_folder(self.final / subject["run_id"], reference)
        except (EvidenceError, OSError, ValueError, TypeError) as exc:
            return {"available": False, "reason": getattr(exc, "code", "EVIDENCE_REFERENCE_INVALID"),
                "manifest": None, "files": []}


def _display(value):
    value = html.escape(str(value)).replace('\\', '\\\\')
    for char in ['|', '[', ']', '`']:
        value = value.replace(char, '\\' + char)
    return value.replace("\r", " ").replace("\n", " ")[:4096]


def _file_link(label, path):
    from urllib.parse import quote
    return "[" + _display(label) + "](" + quote(path, safe="/.-_") + ")"


# 导航只能由固定相对包布局生成，非法主体或四文件集合不给链接。
def _report_links(run, verification):
    """Only the declared portable bundle layout can create navigation links."""
    try:
        run_id, task_id = _uuid(run.get('run_id')), _uuid(run.get('task_id'))
        expected = {task_id + '/' + name for name in FILE_NAMES}
        entries = verification.get('files', [])
        if (len(entries) != 4 or {entry.get('path') for entry in entries} != expected
                or len({entry.get('path') for entry in entries}) != 4):
            return None
        manifest = verification.get('manifest', {})
        if manifest and (manifest.get('run_id') != run_id or manifest.get('task_id') != task_id):
            return None
        prefix = './evidence/' + run_id + '/'
        return prefix, entries
    except (EvidenceError, ValueError, TypeError, AttributeError):
        return None


def _utc_display(value):
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.utcoffset() is None:
            raise ValueError
        return parsed.astimezone(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z')
    except (TypeError, ValueError):
        return '未提供'


def _elapsed(start, finish):
    try:
        a, b = datetime.fromisoformat(start), datetime.fromisoformat(finish)
        if a.utcoffset() is None or b.utcoffset() is None or b < a:
            raise ValueError
        return format((b - a).total_seconds(), '.3f') + ' 秒'
    except (TypeError, ValueError):
        return '未提供（没有可核对的开始 / 结束时间）'


# “已启动检查”和“已发HTTP”分开；缺观察、连接失败、缺来源及不完整捕获各按现有四值规则处理。
def _observation_comparison(observation, verification, context, payload):
    if observation is None:
        return '未执行', '没有数据库已提交的 Observation；不据此推断外部动作未发生'
    if not verification.get('available'):
        return '错误', '证据当前不可用：' + str(verification.get('reason', '未知原因'))
    expected, actual = context.get('expected', {}), context.get('actual', {})
    request, response = payload.get('request', {}), payload.get('response', {})
    if not all(isinstance(item, dict) for item in [expected, actual, request, response]):
        return '错误', '检查元数据格式不完整，未进行比较'
    sent = actual.get('actually_sent', request.get('actually_sent'))
    received = actual.get('received', response.get('received'))
    count = payload.get('check_count')
    if type(count) is not int or count not in (0, 1):
        return '错误', '缺少可核对的实际检查计数，未进行比较'
    check_started = count == 1
    if ('check_started' in actual and (type(actual['check_started']) is not bool
            or actual['check_started'] != check_started)):
        return '错误', '检查启动元数据与实际检查计数矛盾'
    if not check_started and (sent is True or received is True):
        return '错误', '检查计数与实际发送 / 响应事实矛盾'
    if not check_started:
        return '未执行', '检查未启动'
    if actual.get('check_failure'):
        return '错误', '检查已启动，存在执行异常事实：' + str(actual['check_failure']) + '；响应不作为正常完成证明'
    if sent is False:
        return '错误', '检查已启动，但连接 / 请求阶段未取得可比较响应'
    if sent is not True or received is not True:
        return '错误', '未取得完整的发送 / 响应事实'
    if (not expected.get('source_ref') or type(expected.get('status')) is not int
            or type(expected.get('initialized')) is not bool):
        return '错误', '缺少可核对的期望或来源，未进行比较'
    if (type(actual.get('status')) is not int or type(actual.get('initialized')) is not bool
            or type(actual.get('instance_matches')) is not bool or actual.get('capture_complete') is not True):
        return '错误', '实际值、实例绑定或完整捕获记录缺失'
    if (actual['status'] != expected['status'] or actual['initialized'] != expected['initialized']
            or actual['instance_matches'] is not True):
        return '观察不一致', '实际响应与有来源的期望或本次实例绑定不一致'
    return '观察一致', '仅表示本次观察与所列期望一致'


def report_template_metadata(raw=None):
    """Identify the actual bundled template; an installed package must carry it."""
    raw = _read(REPORT_TEMPLATE_PATH) if raw is None else raw
    return {'version': REPORT_TEMPLATE_VERSION, 'sha256': _digest(raw),
            'generator_version': __version__}


# 仅替换冻结占位符，不将客户文本中的花括号再次解释为代码或模板。
def _render_report_template(fields, raw=None):
    raw = _read(REPORT_TEMPLATE_PATH) if raw is None else raw
    try:
        template = raw.decode('utf-8')
    except UnicodeError:
        raise EvidenceError('REPORT_TEMPLATE_ENCODING_INVALID') from None
    placeholders = set(REPORT_PLACEHOLDER.findall(template))
    remainder = REPORT_PLACEHOLDER.sub('', template)
    if (placeholders != REPORT_TEMPLATE_FIELDS or set(fields) != REPORT_TEMPLATE_FIELDS
            or '{{' in remainder or '}}' in remainder):
        raise EvidenceError('REPORT_TEMPLATE_PLACEHOLDER_INVALID')
    # Substitute only template tokens. Customer data containing braces is never
    # interpreted as another token or evaluated as code.
    return REPORT_PLACEHOLDER.sub(lambda match: str(fields[match[1]]), template)


def _version_display(value):
    if not isinstance(value, str) or not value:
        return '未提供'
    return _display(value if value.startswith('v') else 'v' + value)


def _report_execution_count(observation, actual, payload):
    # Count the sole actual check, including a failed connection attempt.
    # Sending an HTTP request is a later fact than starting the check.
    if observation is None:
        return 0
    count = payload.get('check_count')
    if type(count) is int and count in (0, 1):
        return count
    return '未提供'


def _report_gaps(context, key, fallback):
    gaps = context.get('gaps', {})
    value = gaps.get(key) if isinstance(gaps, dict) else None
    if isinstance(value, list) and value and all(isinstance(item, str) and item.strip() for item in value):
        return '；'.join(_display(item) for item in value)
    return fallback


# 只投影DB已提交观察及当前可核证据；正文摘要和存储文件摘要分列，覆盖与复测缺口明确保留。
def render_report(run: dict, observation: dict | None, verification: dict) -> str:
    """Versioned customer template; links are relative to an exported bundle root."""
    run = run if isinstance(run, dict) else {}
    context = run.get('report_context', {})
    context = context if isinstance(context, dict) else {}
    payload = observation.get('payload', {}) if isinstance(observation, dict) else {}
    payload = payload if isinstance(payload, dict) else {}
    expected, actual = context.get('expected', {}), context.get('actual', {})
    expected = expected if isinstance(expected, dict) else {}
    actual = actual if isinstance(actual, dict) else {}
    verdict, reason = _observation_comparison(observation, verification, context, payload)
    links = _report_links(run, verification) if observation is not None and verification.get('available') else None
    if observation is not None and verification.get('available') and links is None:
        verdict, reason = '错误', '证据相对路径或主体绑定无效，未生成链接'
    counts = {label:int(verdict == label) for label in REPORT_VERDICTS}
    name = context.get('target_name', '未提供目标名')
    snapshot_at = _utc_display(context.get('target_snapshot_at'))
    initialized = lambda value: 'true' if value is True else ('false' if value is False else '未提供')
    expected_text = _display(expected.get('status') if expected.get('status') is not None else '未提供') + ' + initialized=' + initialized(expected.get('initialized'))
    actual_text = _display(actual.get('status') if actual.get('status') is not None else '未提供') + ' + initialized=' + initialized(actual.get('initialized'))
    check_row = '| ' + _display(context.get('check_name') or 'health') + ' | ' + _display(expected.get('method', 'GET')) + ' ' + _display(expected.get('path', '/health')) \
        + ' | ' + expected_text + ' | ' + actual_text + ' | ' + verdict + ' |'
    evidence_rows = []
    if observation is None:
        evidence_rows.append('没有数据库已提交的 Observation。staging 或孤立文件不进入报告。')
    elif not verification.get('available'):
        evidence_rows.append('证据当前不可用：' + _display(verification.get('reason', '未知原因')) + '。')
    elif links is None:
        evidence_rows.append('证据链接未生成：相对路径或主体绑定无效。')
    else:
        prefix, entries = links
        response = payload.get('response', {})
        body_digest = response.get('body_sha256')
        evidence_rows.extend(['响应正文摘要（SHA256，实际捕获字节）：' + _display(body_digest if body_digest is not None else '不可用（未捕获响应正文）'), '',
            _file_link('run manifest', prefix + 'manifest.json'), '',
            '| 证据文件 | 字节数 | 证据文件摘要（SHA256） |', '| --- | --- | --- |'])
        for entry in entries:
            evidence_rows.append('| ' + _file_link(entry['path'], prefix + entry['path']) + ' | ' + str(entry['size_bytes']) + ' | ' + _display(entry['sha256']) + ' |')
        capture_kind = 'HTTP' if context.get('profile') == 'd3-local-windows-v1' else 'health'
        evidence_rows.extend(['', '响应正文摘要与 body.sha256 文件的证据文件摘要是不同对象，数值不应被当作同一个摘要。',
            '四文件证据只保留响应体摘要；摘要本身不能还原原文。本次受控 ' + capture_kind + ' 原始捕获另保存在按 Scope 限制访问的监督签名回执中。'])
    retest = context.get('retest', {})
    if isinstance(retest, dict) and retest.get('baseline_run_id'):
        retest_section = '已登记对比对象：' + _display(retest['baseline_run_id']) + '；本报告未执行复测差异计算。'
    else:
        retest_section = _display(retest.get('reason', '本次为独立运行，无已绑定对比对象') if isinstance(retest, dict) else '本次为独立运行，无已绑定对比对象')
    rows = ['| 项 | 实际记录 |', '| --- | --- |']
    for key in ['run_id', 'task_id', 'attempt_id', 'operation_id', 'execution_state', 'cleanup_state']:
        rows.append('| ' + key + ' | ' + _display(run.get(key, '未提供')) + ' |')
    for key in ['deadline_at', 'deadline_exceeded_at']:
        if run.get(key) is not None:
            rows.append('| ' + key + ' | ' + _display(run[key]) + ' |')
    details = context.get('execution_details', {})
    if isinstance(details, dict):
        for key, label in [('display_reason', '展示原因'), ('cancel_reason', '取消原因'),
                ('cancel_outcome', '取消结果'), ('cancel_sequence', '取消事实序号'),
                ('ended_sequence', '结束事实序号'),
                ('resolution_producer_version', '停止复核生产者版本'),
                ('resolution_observed_at', '追加停止复核时间'),
                ('original_unknown_digest', '原 unknown 回执摘要（规范化JSON）'),
                ('resolution_source', '停止复核来源')]:
            if details.get(key) is not None:
                rows.append('| ' + label + ' | ' + _display(details[key]) + ' |')
    if observation is not None:
        for key in ['observation_id', 'provenance_ref', 'source_assurance_ref', 'committed_at']:
            if key in observation:
                rows.append('| ' + key + ' | ' + _display(observation[key]) + ' |')
    cleanup = run.get("cleanup", {})
    if isinstance(cleanup, dict):
        rows.extend(["", "清理整体确认：" + _display(cleanup.get("confirmed", False)) + "。", "",
            "| 次序 | 资源 | 动作 | 时间 | 确认 | 来源 |", "| --- | --- | --- | --- | --- | --- |"])
        for number, item in enumerate(cleanup.get("attempts", []), 1):
            if isinstance(item, dict):
                rows.append("| " + str(number) + " | " + _display(item.get("resource")) + " | "
                    + _display(item.get("action")) + " | " + _display(item.get("at")) + " | "
                    + _display(item.get("confirmed")) + " | " + _display(item.get("source")) + " |")
        rows.append("")
    coverage = context.get('coverage', {})
    coverage = coverage if isinstance(coverage, dict) else {}
    implemented = coverage.get('implemented_check_count')
    if type(implemented) is not int or implemented < 0 or not coverage.get('source_ref'):
        implemented = '未提供'
    template_raw = _read(REPORT_TEMPLATE_PATH)
    metadata = report_template_metadata(template_raw)
    return _render_report_template({
        'target_name': _display(name), 'target_ref': _display(context.get('target_ref', '未提供')),
        'snapshot_at': snapshot_at, 'snapshot_id': _display(context.get('target_snapshot_id', '未提供')),
        'revision_digest': _display(context.get('target_revision_digest', '未提供')),
        'profile': _display(context.get('profile', '未提供')),
        'identity_ref': _display(context.get('identity_ref', '未提供')),
        'started_at': _utc_display(context.get('started_at')),
        'finished_at': _utc_display(context.get('finished_at')),
        'elapsed': _elapsed(context.get('started_at'), context.get('finished_at')),
        'executed_count': _report_execution_count(observation, actual, payload),
        'implemented_count': implemented,
        'coverage_scope': _display(coverage.get('scope', '未提供覆盖口径')),
        'coverage_source': _display(coverage.get('source_ref', '未提供')),
        'consistent_count': counts['观察一致'], 'different_count': counts['观察不一致'],
        'error_count': counts['错误'], 'unexecuted_count': counts['未执行'],
        'probe_count': _display(payload.get('probe_count', '未提供')),
        'check_count': _display(payload.get('check_count', '未提供')),
        'check_row': check_row, 'comparison_reason': _display(reason),
        'expected_source': _display(expected.get('source_ref', '未提供')),
        'unexecuted_gaps': _report_gaps(context, 'unexecuted',
            'D3 的慢请求、期限、连接失败、手动取消及竞争验收；pytest、OpenAPI 与安全方法检查。'),
        'coverage_gaps': _report_gaps(context, 'not_covered',
            '业务质量或安全结论、Linux 隔离、任意客户代码、第二目标适配、正式独立复核。'),
        'evidence_section': '\n'.join(evidence_rows), 'retest_section': retest_section,
        'runtime_section': '\n'.join(rows),
        'execution_platform_version': _version_display(context.get('execution_platform_version')),
        'execution_version_source': _display(context.get('execution_platform_version_source', '未提供可核对的历史版本来源')),
        'generator_version': _version_display(metadata['generator_version']),
        'template_version': metadata['version'], 'template_sha256': metadata['sha256'],
        'generated_at': _utc_display(_now()),
    }, template_raw)
