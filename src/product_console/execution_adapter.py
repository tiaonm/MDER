# 固定依赖公告profile的原生适配：父进程持准入／句柄，子进程只解析，未核清资源不能封存为完成证据。
"""D12 finite native wrapper around frozen D6 parsing/matching and OSV bytes.

This is a new adapter, not an invocation (or monkeypatch) of the old D6 CLI.
Only the parent owns process handles and source-request admission. The analysis
worker receives no database credentials or signing key and has no network role.
"""
from __future__ import annotations

from datetime import datetime, timezone
import importlib
import importlib.util
import json
import os
from pathlib import Path
import queue
import re
import subprocess
import sys
import threading
import time
from workspace_layout import working_path

from .execution_evidence import (MAX_BYTES, MAX_FILES, MAX_MEMBER_BYTES, digest, encoded, file_identity,
    operation_folder, ordinary, require, scan, seal, utc, verify_evidence, write_json, write_new)

ADAPTER_VERSION = "0.4.0rc1"
TARGET_KEY = "inventree-requirements-b9793b0a1fb8"
SOURCE_VERSION = "0.1.0rc4"
BASELINE_SHA = "7fe6cb719b50118183b5617478700fd55e6f965b665b3d004a0e7e6e94880797"
PROFILE = "d12-local-dependencies-v1"
TOTAL_SECONDS, CLEANUP_SECONDS, SOURCE_REQUEST_LIMIT = 1875, 45, 1024
FORMAL_SECONDS, PILOT_SECONDS, POSITIVE_SECONDS = 840, 900, 90
PILOT_NAMES = ("annotated-types", "asgiref", "attrs", "babel", "bcrypt", "bleach",
               "blessed", "boto3", "botocore", "django")
INPUT_PINS = {
    "inventree-v1": {
        "business_rules.yaml": "467def83fd7fedc6387180bfcbd3c7949b63f9e0cf502d917faa95908c58ba8d",
        "identity_data.yaml": "d59a5f49c2b22e344dde25a2a9c7d3431f34235c646317ed05fd12ba85108595",
        "requirements.txt": "95687aa18c7bdb11c0b5b7990d4d3f34a1f13a7462a8ea5cbf2721109e7f55f5",
        "source_binding.json": "d4105e99ccbc4c5328fb3e32ba0e7ae347dd5100754119397375887dbdb59465",
        "startup.yaml": "f9514f7879c43721b9407878fbc2bd593cd7469093b96784551c950fa7e3f2ca"},
    "django-old-v1": {
        "business_rules.yaml": "467def83fd7fedc6387180bfcbd3c7949b63f9e0cf502d917faa95908c58ba8d",
        "identity_data.yaml": "d59a5f49c2b22e344dde25a2a9c7d3431f34235c646317ed05fd12ba85108595",
        "requirements.txt": "f37a28bf89edcbab26754d6cda49dce614774dc2836ddf613dfe4b16087fefa7",
        "source_binding.json": "ddddd1d12b3600eba121af0e2f4ab6d85812918fc275d5b800d5774262db2132",
        "startup.yaml": "aca4a0113b311f4a9b9c69dd0bfb98e530d83b6fc4c530536052c19e3cc3d282"}}
IDENTITY_FIELDS = ("workspace_id", "scope_id", "run_id", "task_id", "attempt_id", "operation_id",
                   "target_snapshot_id", "generation", "holder_ref", "lease_ref")
# Unknown processes keep their actual owned handles. There is no automated takeover/retry.
_RETAINED_HANDLES = {}


# 先核D6基线和完整发布文件集合，再用隔离模块名载入，既不改冻结实现也不调用旧CLI。
# 要求-B避免读取冻结发布时生成字节码副产物。
def frozen_modules(root):
    """Verify complete frozen release before importing it under a distinct name."""
    root = Path(root).resolve()
    require(sys.dont_write_bytecode, "D12_PYTHON_B_REQUIRED")
    release = root / "releases/d6-advisory-0.1.0rc4"
    raw = ordinary(root / "runtime/d6/baselines/d6-advisory-0.1.0rc4.json")
    require(digest(raw) == BASELINE_SHA, "D6_FROZEN_BASELINE_CHANGED")
    baseline = json.loads(raw)
    require({item["path"]: item["sha256"] for item in scan(release)[0]} == baseline["files"],
            "D6_FROZEN_RELEASE_CHANGED")
    name = "_d12_frozen_d6_" + digest(str(release).encode())[:16]
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, release / "src/d6_advisory/__init__.py",
                    submodule_search_locations=[str(release / "src/d6_advisory")])
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return {part: importlib.import_module(name + "." + part)
            for part in ("inventory", "matching", "osv", "runner", "analysis")}


# 重新核两个固定输入集合及SHA、165组件分母、十包校准和正例身份；只准备清单，不访问目标服务。
def prepare_input(root, target_key=TARGET_KEY):
    require(target_key == TARGET_KEY, "FIXED_DEPENDENCY_TARGET_REQUIRED")
    root = Path(root).resolve()
    modules = frozen_modules(root)
    actual_runtime = modules["runner"].dependencies()
    snapshots = {}
    for kind, pins in INPUT_PINS.items():
        folder = root / "runtime/d6/inputs" / kind
        require(sorted(path.name for path in folder.iterdir()) == sorted(pins), "FIXED_INPUT_FILE_SET_CHANGED")
        raws = {name: ordinary(folder / name) for name in pins}
        require({name: digest(raw) for name, raw in raws.items()} == pins, "FIXED_INPUT_BYTES_CHANGED")
        snapshots[kind] = modules["inventory"].load_inventory(folder)
    inventory = snapshots["inventree-v1"]
    require(len(inventory["components"]) == 165, "FIXED_INVENTORY_DENOMINATOR_CHANGED")
    for name in PILOT_NAMES:
        rows = [row for row in inventory["components"] if row["name"] == name]
        require(len(rows) == 1 and rows[0]["status"] == "eligible", "FIXED_PILOT_UNAVAILABLE")
    oracle = json.loads(ordinary(root / "releases/d6-advisory-0.1.0rc4/oracles/django-initial-v1.json"))
    positive = snapshots["django-old-v1"]["components"]
    require(len(positive) == 1 and positive[0]["name"] == oracle["package"]["name"]
            and positive[0]["version"] == oracle["package"]["version"], "POSITIVE_INPUT_CHANGED")
    public = {"id": TARGET_KEY, "target_key": TARGET_KEY, "name": "InvenTree 后端依赖清单", "profile": PROFILE,
              "target_ref": inventory["project_ref"], "source_snapshot": inventory["snapshot_ref"],
              "snapshot_ref": inventory["snapshot_ref"],
              "revision": "b9793b0a1fb803f2d2833d58ac77e6020acc5381",
              "input_sha256": INPUT_PINS["inventree-v1"]["requirements.txt"],
              "source_binding_sha256": INPUT_PINS["inventree-v1"]["source_binding.json"],
              "input_files": INPUT_PINS["inventree-v1"], "component_count": 165,
              "eligible_component_count": inventory["coverage"]["eligible_components"],
              "unknown_component_count": inventory["coverage"]["unknown_items"],
              "source_binding": inventory["provenance"],
              "adapter_version": ADAPTER_VERSION, "matcher_version": SOURCE_VERSION,
              "matcher_baseline_sha256": BASELINE_SHA, "actual_runtime": actual_runtime,
              "matcher_sha256": json.loads(ordinary(root / "runtime/d6/baselines/d6-advisory-0.1.0rc4.json"))["files"]["src/d6_advisory/matching.py"],
              "source": "OSV API v1 · api.osv.dev:443", "target_access": False,
              "limits": {"total_seconds": TOTAL_SECONDS, "cleanup_seconds": CLEANUP_SECONDS,
                  "source_requests": SOURCE_REQUEST_LIMIT, "formal_seconds": FORMAL_SECONDS,
                  "positive_seconds": POSITIVE_SECONDS, "pilot_seconds": PILOT_SECONDS,
                  "connect_seconds": 5, "read_seconds": 30, "rpc_seconds": 35,
                  "component_seconds": 90, "max_pages": 5, "response_bytes": 2 * 1024 * 1024,
                  "evidence_files": MAX_FILES, "evidence_bytes": MAX_BYTES,
                  "member_bytes": MAX_MEMBER_BYTES}}
    return public


# 目录条目来自当前输入预核，不以旧历史结果宣称当前环境已可运行。
def catalog(root):
    return [prepare_input(root)]


# 版本、工具／适配器摘要及可选基线／核心摘要按相应文件核对，不凭空补元数据。
# product_binding仅核字段集合、ID／版本／摘要形状和固定target_key；实际绑定由上游准入负责，不回查数据库。
def evidence_metadata(root, manifest, prepared):
    """Closed non-secret provenance retained in the portable evidence manifest."""
    from . import __version__
    root = Path(root).resolve()
    out = {}
    version_values = {"execution_platform_version": __version__, "tool_version": prepared["matcher_version"],
                      "adapter_version": prepared["adapter_version"]}
    for name, expected in version_values.items():
        if name in manifest:
            require(type(manifest[name]) is str and manifest[name] == expected, "EXECUTION_VERSION_METADATA_MISMATCH")
            out[name] = manifest[name]
    digest_values = {"tool_baseline_sha256": prepared["matcher_baseline_sha256"],
                     "adapter_source_sha256": digest(ordinary(working_path(root, "product_console/execution_adapter.py")))}
    for name in ("execution_baseline_sha256", "tool_baseline_sha256", "adapter_source_sha256"):
        if name in manifest:
            require(type(manifest[name]) is str and re.fullmatch(r"[0-9a-f]{64}", manifest[name]) is not None,
                    "EXECUTION_DIGEST_METADATA_MISMATCH")
    if "execution_baseline_sha256" in manifest:
        baseline_raw = ordinary(root / ("runtime/d12/baselines/product-console-" + __version__ + ".json"))
        baseline = json.loads(baseline_raw)
        require(baseline.get("version") == __version__ and type(baseline.get("files")) is dict,
                "EXECUTION_BASELINE_METADATA_MISMATCH")
        for name in ("execution_adapter.py", "execution_worker.py", "execution_evidence.py"):
            require(baseline["files"].get("product_console/" + name) == digest(ordinary(working_path(root, "product_console/" + name))),
                    "EXECUTION_BASELINE_METADATA_MISMATCH")
        digest_values["execution_baseline_sha256"] = digest(baseline_raw)
    for name, expected in digest_values.items():
        if name in manifest:
            value = manifest[name]
            require(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None
                    and value == expected, "EXECUTION_DIGEST_METADATA_MISMATCH")
            out[name] = value
    if "core_contract_sha256" in manifest:
        from .core_contract import load
        hashes = load(root)[3]
        require(type(manifest["core_contract_sha256"]) is dict
                and manifest["core_contract_sha256"] == hashes, "EXECUTION_CORE_METADATA_MISMATCH")
        out["core_contract_sha256"] = dict(hashes)
    if "product_binding" in manifest:
        binding = manifest["product_binding"]
        fields = {"subject_id", "expected_subject_version", "plan_id", "plan_revision",
                  "plan_body_sha256", "check_id", "target_key"}
        require(type(binding) is dict and set(binding) == fields, "EXECUTION_PRODUCT_BINDING_FIELDS")
        require(all(type(binding[name]) is str and 0 < len(binding[name]) <= 128
                    and not any(ord(ch) < 32 for ch in binding[name]) for name in ("subject_id", "plan_id", "check_id"))
                and all(type(binding[name]) is int and binding[name] > 0
                        for name in ("expected_subject_version", "plan_revision"))
                and type(binding["plan_body_sha256"]) is str
                and re.fullmatch(r"[0-9a-f]{64}", binding["plan_body_sha256"]) is not None
                and binding["target_key"] == prepared["target_key"], "EXECUTION_PRODUCT_BINDING_INVALID")
        out["product_binding"] = dict(binding)
    return out


# 逐一核运行身份、正世代、带时区截止及请求预算，再构造封闭子进程清单；未知输入字段不透传。
def clean_manifest(root, manifest):
    require(type(manifest) is dict, "EXECUTION_MANIFEST_REQUIRED")
    for field in IDENTITY_FIELDS:
        if field == "generation":
            require(type(manifest.get(field)) is int and manifest[field] > 0, "EXECUTION_GENERATION_REQUIRED")
        else:
            require(type(manifest.get(field)) is str and 0 < len(manifest[field]) <= 200
                    and not any(ord(ch) < 32 for ch in manifest[field]), "EXECUTION_IDENTITY_REQUIRED")
    prepared = prepare_input(root, manifest.get("target_key"))
    require(type(manifest.get("deadline_at")) is str, "EXECUTION_DEADLINE_REQUIRED")
    deadline = datetime.fromisoformat(manifest["deadline_at"].replace("Z", "+00:00"))
    require(deadline.tzinfo is not None, "EXECUTION_UTC_DEADLINE_REQUIRED")
    budget = manifest.get("source_request_limit", SOURCE_REQUEST_LIMIT)
    require(type(budget) is int and 0 < budget <= SOURCE_REQUEST_LIMIT, "SOURCE_REQUEST_BUDGET_INVALID")
    # No credentials, user-provided paths/commands, or arbitrary fields reach child/evidence.
    return {**{key: manifest[key] for key in IDENTITY_FIELDS}, **evidence_metadata(root, manifest, prepared), "target_key": TARGET_KEY,
            "profile": PROFILE, "deadline_at": deadline.astimezone(timezone.utc).isoformat(),
            "source_request_limit": budget, "input": prepared}


# 子环境仅保留Windows启动所需键，不继承数据库凭据、签名密钥或任意用户配置。
def child_environment():
    allowed = ("SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP", "SYSTEMDRIVE")
    return {key: value for key, value in os.environ.items() if key.upper() in allowed}


# 创建时间从本次Popen实际拥有的Windows句柄取得，不重新按可能复用的PID找进程。
def process_identity(process):
    """Creation time comes from the owned Windows handle, never a reopened PID."""
    value = {"pid": process.pid, "handle_owned": True, "process_create_time_utc": None}
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        creation, exited, kernel, user = (wintypes.FILETIME() for _ in range(4))
        ok = ctypes.windll.kernel32.GetProcessTimes(wintypes.HANDLE(int(process._handle)),
                ctypes.byref(creation), ctypes.byref(exited), ctypes.byref(kernel), ctypes.byref(user))
        if ok:
            ticks = (creation.dwHighDateTime << 32) | creation.dwLowDateTime
            value["process_create_time_utc"] = datetime.fromtimestamp(
                (ticks - 116444736000000000) / 10000000, timezone.utc).isoformat()
    return value


# 只监督自有Popen句柄；取消查询失败按需停止并保留原因，terminate／kill尝试均留真实结果。
# 这里的强制结束仅针对本适配器自有分析／公告helper，不是管理任意用户目标的通用入口。
def supervise_owned(process, end, cancel_checker, *, on_tick=None, cleanup_seconds=2):
    """A bounded wait for our Popen handle; ACK or a PID guess is never closure."""
    fact = {"pid": process.pid, "exit_confirmed": False, "exit_code": None,
            "termination_attempts": [], "cancel_requested": False, "timed_out": False}
    while process.poll() is None:
        try:
            cancelled = bool(cancel_checker())
        except Exception:
            cancelled = True
            fact["cancel_check_failed"] = True
        if cancelled or time.monotonic() >= end:
            fact.update(cancel_requested=cancelled, timed_out=time.monotonic() >= end)
            break
        if on_tick is not None:
            on_tick()
        time.sleep(.05)
    if process.poll() is None:
        cleanup_end = time.monotonic() + max(0, cleanup_seconds)
        for action, grace in (("terminate", min(1., cleanup_seconds / 2)), ("kill", cleanup_seconds)):
            if process.poll() is not None:
                break
            attempt = {"action": action, "at": utc(), "exit_confirmed": False}
            fact["termination_attempts"].append(attempt)
            try:
                getattr(process, action)()
                process.wait(timeout=max(0, min(grace, cleanup_end - time.monotonic())))
                attempt["exit_confirmed"] = True
            except subprocess.TimeoutExpired:
                pass
            except OSError as exc:
                attempt["error"] = type(exc).__name__
    fact.update(exit_code=process.poll(), exit_confirmed=process.poll() is not None, finished_at=utc())
    return fact


# 父侧再次核固定OSV调用和证据标识，先留请求原件并预留容量，再启动唯一有取源职责的helper。
# helper未知时仅保存未确认正文快照，不能解析成完整公告响应或正式查询成功。
def _rpc(root, staging, request, end, cancel_checker, frozen, action_id):
    """Parent owns the only process that may contact the fixed public OSV host."""
    osv = frozen["osv"]
    osv._validate_call(request["path"], request["payload"])
    require(request["stage"] in {"positive", "pilot", "formal"}
            and re.fullmatch(r"component-[a-f0-9]{24}", request["component_id"])
            and re.fullmatch(r"[a-z0-9-]{1,64}", request["label"]), "RPC_EVIDENCE_ID_INVALID")
    prefix = "stages/" + request["stage"] + "/queries/" + request["component_id"] + "/" + request["label"]
    # Reserve maximal response plus metadata/logs; a new request never knowingly exceeds capacity.
    scan(staging, reserve_files=6, reserve_bytes=osv.MAX_BODY_BYTES + 2 * 1024 * 1024)
    started, begin = utc(), time.monotonic()
    rpc_end = min(end, begin + osv.RPC_SECONDS, begin + max(0, request["remaining_seconds"]))
    if rpc_end <= begin:
        return {"error": "COMPONENT_TIME_LIMIT", "value": None, "exchange": None}
    rpc = {"schema": "d6-osv-request/v1", "host": osv.HOST, "port": 443, "tls_verification": True,
           "method": "GET" if request["payload"] is None else "POST", "path": request["path"],
           "body": request["payload"], "started_at": started, "retry": False,
           "target_access": False, "rpc_timeout_seconds": max(.001, rpc_end - begin)}
    path = write_json(staging, prefix + "/request.json", rpc)
    helper = {"started": False, "pid": None, "exit_code": None, "exit_confirmed": True,
              "termination_attempts": [], "timed_out": False, "cancel_requested": False,
              "generation": request["generation"], "action_id": action_id}
    folder = path.parent
    with (folder / "helper.stdout").open("xb") as stdout, (folder / "helper.stderr").open("xb") as stderr:
        try:
            command = [sys.executable, "-I", "-S", "-B", str(Path(osv.__file__).resolve()), "--rpc-worker", str(path)]
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                        close_fds=True, env=child_environment(), cwd=str(Path(root).resolve()))
            helper.update(started=True, started_at=utc(), **process_identity(process))
            # RPC 35s includes its owned helper cleanup reserve.
            stop_at = max(time.monotonic(), rpc_end - min(2, (rpc_end - begin) / 3))
            helper.update(supervise_owned(process, stop_at, cancel_checker,
                            cleanup_seconds=max(0, rpc_end - stop_at)))
            if helper["exit_confirmed"] is not True:
                # 退出未确认时保留实际句柄，不能丢掉所有权后仅记一个PID。
                _RETAINED_HANDLES[(str(staging), "rpc", str(process.pid))] = process
        except OSError as exc:
            helper["start_error"] = type(exc).__name__
    halted = helper["exit_confirmed"] is not True
    raw_path = folder / "response.raw"
    if not raw_path.exists() and not halted:
        write_new(staging, prefix + "/response.raw", b"")
    raw = ordinary(raw_path, osv.MAX_BODY_BYTES + 1) if raw_path.exists() else b""
    raw_name = "response.raw"
    # 未知helper仍可能写原文件，因此另存快照并明确非完整响应，不封存可变原件。
    if halted:
        raw_name = "response-unconfirmed-snapshot.raw"
        write_new(staging, prefix + "/" + raw_name, raw)
    worker = None
    worker_path = folder / "worker-result.json"
    if worker_path.exists() and not halted:
        try:
            worker = osv.json_value(ordinary(worker_path))
        except (ValueError, UnicodeError, RecursionError):
            pass
    code = ("RPC_HELPER_EXIT_UNCONFIRMED" if halted else "EXECUTION_CANCELLED" if helper["cancel_requested"]
            else "RPC_TIME_LIMIT" if helper["timed_out"] else "RPC_HELPER_START_FAILED" if not helper["started"]
            else "RPC_HELPER_FAILED" if helper["exit_code"] != 0 else "RPC_HELPER_RESULT_MISSING"
            if type(worker) is not dict or worker.get("schema") != "d6-osv-worker-result/v1" else worker.get("error"))
    value = None
    if code is None:
        try:
            require(worker.get("status") == 200 and worker.get("body_complete") is True
                    and worker.get("declared_content_length") in (None, len(raw)), "RPC_COMPLETENESS_INVALID")
            value = osv.json_value(raw)
            require(type(value) is dict, "JSON_OBJECT_REQUIRED")
        except (ValueError, UnicodeError, RecursionError) as exc:
            code = str(exc) if re.fullmatch(r"[A-Z_0-9]+", str(exc)) else type(exc).__name__
    meta = {"schema": "d6-osv-response/v1", "finished_at": utc(), "elapsed_seconds": time.monotonic() - begin,
            "status": worker.get("status") if type(worker) is dict else None,
            "headers": worker.get("headers", {}) if type(worker) is dict else {}, "bytes": len(raw),
            "sha256": digest(raw), "error": code, "body_complete": code is None,
            "source_version": "OSV API v1", "endpoint_host": osv.HOST, "request_ref": "request.json",
            "body_ref": raw_name, "helper": helper, "raw_snapshot_only": halted,
            "worker_result_ref": "worker-result.json" if worker_path.exists() else None,
            "parent_action_id": action_id, "current_live_query": True}
    write_json(staging, prefix + "/response.json", meta)
    return {"error": code, "value": value, "exchange": {"label": request["label"], **meta}}


# IPC每行必须以换行闭合且不超4MiB，解析失败发协议错误并最终发EOF，不拼接截断消息。
def _read_lines(stream, messages):
    try:
        while True:
            raw = stream.readline(4 * 1024 * 1024 + 1)
            if not raw:
                break
            if len(raw) > 4 * 1024 * 1024 or not raw.endswith(b"\n"):
                messages.put({"type": "protocol_error", "error": "IPC_LINE_LIMIT"})
                return
            try:
                value = json.loads(raw)
                require(type(value) is dict, "IPC_OBJECT_REQUIRED")
                messages.put(value)
            except (ValueError, UnicodeError, RecursionError):
                messages.put({"type": "protocol_error", "error": "IPC_INVALID_JSON"})
                return
    finally:
        messages.put({"type": "eof"})


# 父侧按本次请求事实投影：已发起组件及正式阶段已开始的未知清单条目记无法判定，其余未开始项保留未执行。
# 旧历史或已成功的前置阶段不能补成正式清单的匹配结论。
def _partial_result(root, staging, manifest, frozen, state, failure, progress):
    """Preserve an interrupted run without inventing a finished matcher result."""
    inventory = frozen["inventory"].load_inventory(root / "runtime/d6/inputs/inventree-v1")
    for name, raw in inventory["raw_files"].items():
        path = staging / "input/formal" / name
        if not path.exists():
            write_new(staging, "input/formal/" + name, raw)
    rows = []
    formal_started = progress.get("stage") == "formal"
    for source in inventory["components"]:
        row = dict(source)
        folder = staging / "stages/formal/queries" / source["component_id"]
        refs = sorted(folder.glob("*/response.json")) if folder.exists() else []
        started = any(json.loads(ordinary(path)).get("helper", {}).get("started") is True for path in refs)
        row.update(queried=started, query_complete=False, advisories=[],
                   network_refs=[path.relative_to(staging).as_posix() for path in refs],
                   conclusion="无法判定" if started or formal_started and source["status"] == "unknown" else "未执行",
                   reasons=["WORKER_RESULT_NOT_FINALIZED"] if started else source.get("reasons", []))
        rows.append(row)
    counts = {value: sum(row["conclusion"] == value for row in rows)
              for value in ("命中", "未命中", "无法判定", "未执行")}
    stages = []
    for stage in ("positive", "pilot"):
        path = staging / "stages" / stage / "result.json"
        if path.exists():
            stages.append(json.loads(ordinary(path)))
    return {"schema": "d12-native-dependency-analysis/v1", "adapter_version": ADAPTER_VERSION,
            "matcher_version": SOURCE_VERSION, "formal_verdict": None, "independently_reviewed": False,
            "history_replay": False, "source_kind": "current_source_attempts_only", "target_access_count": 0,
            "partial_supervisor_projection": True, "execution_state": state,
            "blocked_reason": failure or "WORKER_RESULT_NOT_FINALIZED", "stages": stages,
            "formal": {"stage": "formal", "state": "interrupted" if formal_started else "not_executed",
                       "component_count": 165, "components": rows, "counts": counts,
                       "queried_components": sum(row["queried"] for row in rows), "complete_queries": 0},
            "target": manifest["input"], "finished_at": utc(), "report_file_id": file_identity("report.md")}


# 新建operation目录并封存身份／适配器原字节绑定，所有准入回调同步在持数据库责任的父线程调用。
# 先准入tool_start，再逐请求准入与计数；清理总窗先预留，收到取消不开放下一动作。
def run_worker(root, manifest, action_callback, progress_callback, cancel_checker):
    """Execute a single frozen profile, returning parent-observed closure and evidence.

    Callbacks run synchronously on this parent thread; it alone owns DB/admission.
    There is deliberately no retry, arbitrary transport, child command or PID API.
    """
    root = Path(root).resolve()
    manifest = clean_manifest(root, manifest)
    identity = {key: manifest[key] for key in IDENTITY_FIELDS}
    folder = operation_folder(root, manifest["operation_id"])
    folder.mkdir(parents=True, exist_ok=False)
    staging = folder / "staging"
    staging.mkdir()
    write_json(staging, "execution-manifest.json", manifest)
    write_json(staging, "adapter-baseline.json", {"adapter_version": ADAPTER_VERSION,
        "files": {name: digest(ordinary(working_path(root, "product_console/" + name))) for name in
                  ("execution_adapter.py", "execution_worker.py", "execution_evidence.py")},
        "frozen_d6_baseline_sha256": BASELINE_SHA, "matcher_version": SOURCE_VERSION})
    frozen = frozen_modules(root)
    absolute = datetime.fromisoformat(manifest["deadline_at"])
    end = time.monotonic() + min(TOTAL_SECONDS, max(0, (absolute - datetime.now(timezone.utc)).total_seconds()))
    action_count, child_facts, failure, outcome, worker = 0, [], None, None, None
    holder = {"pid": None, "started_at": None, "exit_code": None, "exit_confirmed": True,
              "termination_attempts": [], "generation": manifest["generation"]}
    desired_stop, timed_out, cooperative_end, latest_progress = False, False, None, {}

    # 结合本地停止锁存和上游取消事实，供本轮取源helper有界监督使用。
    def cancelled():
        return desired_stop or bool(cancel_checker())

    try:
        admission = action_callback({"key": manifest["operation_id"] + ":tool-start", "kind": "tool_start",
            "stage": "positive", "host": None, "path": None, "method": None})
        require(type(admission) is dict and admission.get("execute") is True, "TOOL_START_NOT_ADMITTED")
        desired_stop = bool(cancel_checker())
        timed_out = time.monotonic() >= end - CLEANUP_SECONDS
        require(not desired_stop and not timed_out, "EXECUTION_NOT_STARTABLE")
        command = [sys.executable, "-I", "-B", "-X", "utf8", str(working_path(root, "product_console/execution_worker.py")),
                   "--workspace", str(root), "--operation", manifest["operation_id"]]
        with (staging / "worker.stderr").open("xb") as stderr:
            worker = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr,
                    close_fds=True, env=child_environment(), cwd=str(root))
            holder.update(started_at=utc(), exit_confirmed=False, **process_identity(worker))
            messages = queue.Queue(maxsize=16)
            reader = threading.Thread(target=_read_lines, args=(worker.stdout, messages), daemon=True)
            reader.start()
            request_identity = {}
            while True:
                if bool(cancel_checker()):
                    desired_stop = True
                if time.monotonic() >= end - CLEANUP_SECONDS:
                    desired_stop, timed_out = True, True
                if desired_stop and cooperative_end is None:
                    cooperative_end = min(end, time.monotonic() + 3)
                try:
                    message = messages.get(timeout=.1)
                except queue.Empty:
                    if worker.poll() is not None:
                        break
                    if desired_stop and time.monotonic() >= cooperative_end:
                        break
                    require((staging / "worker.stderr").stat().st_size <= 1024 * 1024, "WORKER_STDERR_LIMIT")
                    continue
                kind = message.get("type")
                if kind == "progress":
                    event = {key: message[key] for key in ("phase", "stage", "message", "completed", "total") if key in message}
                    latest_progress.update(event)
                    progress_callback(event)
                elif kind == "rpc":
                    request = message.get("request", {})
                    require(type(request) is dict and type(request.get("remaining_seconds")) in {int, float}
                            and 0 < request["remaining_seconds"] <= 90, "RPC_PROTOCOL_INVALID")
                    key = ":".join((request.get("stage", ""), request.get("component_id", ""), request.get("label", "")))
                    # 阶段／组件／标签组成一次性请求身份，同一消息重复不能再次消费源请求动作。
                    require(key not in request_identity, "RPC_REPLAY_DENIED")
                    request_identity[key] = True
                    frozen["osv"]._validate_call(request.get("path"), request.get("payload"))
                    # The child cannot expand the public package/version inventory through IPC.
                    stage = request.get("stage")
                    require(stage in {"positive", "pilot", "formal"}, "RPC_STAGE_INVALID")
                    payload = request.get("payload")
                    # 查询包名与版本须属于本阶段清单，子进程不能通过IPC扩大受检组件集合。
                    if payload is not None:
                        inv_folder = root / "runtime/d6/inputs" / ("django-old-v1" if stage == "positive" else "inventree-v1")
                        allowed = frozen["inventory"].load_inventory(inv_folder)["components"]
                        if stage == "pilot":
                            allowed = [item for item in allowed if item["name"] in PILOT_NAMES]
                        require(any(item["component_id"] == request.get("component_id") and item["status"] == "eligible"
                                    and item["name"] == payload["package"]["name"] and item["version"] == payload["version"]
                                    for item in allowed), "RPC_INPUT_NOT_IN_FIXED_STAGE")
                    if desired_stop or action_count >= manifest["source_request_limit"]:
                        response = {"error": "EXECUTION_TIME_LIMIT" if timed_out else "EXECUTION_CANCELLED" if desired_stop else "SOURCE_REQUEST_BUDGET_EXHAUSTED",
                                    "value": None, "exchange": None}
                    else:
                        admitted = action_callback({"key": manifest["operation_id"] + ":" + key,
                            "kind": "osv_query" if payload is not None else "osv_detail", "stage": stage,
                            "host": "api.osv.dev", "path": request["path"],
                            "method": "POST" if payload is not None else "GET"})
                        if type(admitted) is not dict or admitted.get("execute") is not True:
                            response = {"error": "SOURCE_ACTION_NOT_ADMITTED", "value": None, "exchange": None}
                        else:
                            # 仅父侧准入后计一次动作尝试；源失败不触发自动重试或补历史响应。
                            action_count += 1
                            response = _rpc(root, staging, {**request, "generation": manifest["generation"]},
                                        end - CLEANUP_SECONDS, cancelled, frozen, admitted.get("action_id"))
                            if response.get("exchange"):
                                child_facts.append(response["exchange"]["helper"])
                    if response.get("error") == "RPC_HELPER_EXIT_UNCONFIRMED":
                        desired_stop = True
                    worker.stdin.write(json.dumps(response, ensure_ascii=False, allow_nan=False).encode("utf-8") + b"\n")
                    worker.stdin.flush()
                elif kind == "result":
                    require(message.get("result_ref") == "result.json", "WORKER_RESULT_REF_INVALID")
                    result_raw = ordinary(staging / "result.json")
                    require(digest(result_raw) == message.get("sha256"), "WORKER_RESULT_DIGEST_CHANGED")
                    outcome = json.loads(result_raw)
                elif kind == "error":
                    failure = message.get("code", "WORKER_FAILED")
                elif kind == "protocol_error":
                    raise ValueError(message.get("error", "IPC_PROTOCOL_INVALID"))
                elif kind == "eof":
                    break
                else:
                    raise ValueError("IPC_MESSAGE_INVALID")
            holder.update(supervise_owned(worker, min(end, time.monotonic() + CLEANUP_SECONDS),
                            lambda: desired_stop, cleanup_seconds=min(3, max(0, end - time.monotonic()))))
            if holder["exit_confirmed"] is True:
                worker.stdin.close()
                reader.join(timeout=1)
                worker.stdout.close()
    except Exception as exc:
        failure = str(exc) if re.fullmatch(r"[A-Z_0-9]+", str(exc)) else type(exc).__name__
    finally:
        if worker is not None and worker.poll() is None:
            holder.update(supervise_owned(worker, time.monotonic(), lambda: True, cleanup_seconds=3))
        if worker is not None:
            if worker.poll() is None:
                _RETAINED_HANDLES[(str(staging), "worker", str(worker.pid))] = worker
            else:
                if worker.stdin is not None and not worker.stdin.closed:
                    worker.stdin.close()
                if worker.stdout is not None and not worker.stdout.closed:
                    worker.stdout.close()
    # 分析进程与所有已记取源helper同时退出才构成可收尾事实；ACK或成功结果不能代替此条件。
    all_closed = holder["exit_confirmed"] is True and all(item["exit_confirmed"] is True for item in child_facts)
    if not all_closed:
        state = "execution_unknown"
    elif timed_out or (outcome or {}).get("execution_state") == "timed_out":
        state = "timed_out"
    elif desired_stop or holder.get("cancel_requested") or (outcome or {}).get("execution_state") == "cancelled":
        state = "cancelled"
    elif failure or holder.get("exit_code") not in (0, None) or outcome is None:
        state = "failed"
    else:
        state = outcome.get("execution_state", "failed")
    if all_closed and outcome is None:
        outcome = _partial_result(root, staging, manifest, frozen, state, failure, latest_progress)
        # 已有未完整结果不覆盖，父侧中断投影使用新文件并给出对应报告ID。
        result_name = "parent-partial-result.json" if (staging / "result.json").exists() else "result.json"
        report_name = "parent-partial-report.md" if (staging / "report.md").exists() else "report.md"
        outcome["report_file_id"] = file_identity(report_name)
        write_json(staging, result_name, outcome)
        counts = outcome["formal"]["counts"]
        raw_report = ("# 本次依赖公告检查：未完整完成\n\n执行状态：" + state
            + "。原因：" + str(failure or "WORKER_RESULT_NOT_FINALIZED")
            + "。\n\n" + " · ".join(name + " " + str(count) for name, count in counts.items())
            + "\n\n这里只保留本次原始输入、源请求与收尾事实；未最终写入的匹配判定保持无法判定。"
            + "尚未开始的正式组件保持未执行；无历史响应重放或正式安全判定。\n").encode("utf-8")
        write_new(staging, report_name, raw_report)
    observation = {**holder, "no_live_children": all_closed, "child_facts": child_facts,
                   "source_requests": action_count, "listener_created": False,
                   "target_access_count": 0, "finished_at": utc()}
    receipt = {"schema": "d12-supervised-execution-receipt/v1", "identity": identity,
               "execution_state": state, "result": outcome, "failure": failure,
               "report_file_id": (outcome or {}).get("report_file_id"),
               "parent_observation": observation, "responsibility_retained": not all_closed}
    write_json(staging, "parent-closeout.json", {key: value for key, value in receipt.items() if key != "result"})
    # 只对所有写入进程已闭合的目录封存；封存失败与资源未知分别表达，不把两种失败合成成功。
    if all_closed:
        try:
            receipt["evidence"] = seal(root, manifest, staging)
        except Exception as exc:
            receipt.update(execution_state="failed", failure="EVIDENCE_SEAL_" + type(exc).__name__,
                           evidence={"sealed": False, "relative_root":
                               ((folder / "final") if (folder / "final").exists() else staging).relative_to(root).as_posix()})
    else:
        receipt["evidence"] = {"sealed": False, "relative_root": staging.relative_to(root).as_posix()}
    return receipt
