# 具名stopped_removed的只读追加证明；无启动、停止、移除、信号或业务HTTP动作。
"""Read-only append-only proof for one registered stopped/removed container.

No start, stop, remove, signal, exec or business HTTP exists in this provider.
The original signed receipt and complete journal supply past facts. Current
facts are limited to exact daemon identities and original host PID/cgroup.
"""
from __future__ import annotations

from copy import deepcopy
from decimal import Decimal
import os
from pathlib import Path, PurePosixPath
import re
import threading
from uuid import UUID

from . import __version__
from .d2_common import canonical, sign, utcnow, verify
from .d3_control import aware
from .d4_control import BINDINGS, FROZEN
from .d4_docker import DockerBackend, PROFILE as DOCKER_PROFILE, run_cli
from .d4_evidence import _read
from .d4_supervisor import LinuxProof, validate_environment
from .release import regular_path, verify_release
from .d4_recovery_proof import (RecoveryProof, RecoveryProofError, MAX_FILE_BYTES, MAX_TOTAL_BYTES,
    HEX, decode, digest, fields, fsync_dir, raw_digest, require, validate_request, write_new)

MODE = "d4-stopped-removed-management/v1"
CASE_SCHEMA = "d4-stopped-removed-case/v1"
PROOF_SCHEMA = "d4-stopped-removed-proof/v1"
PROOF_FILES = frozenset({"request.json", "approval.json", "manifest.json", "unknown.json", "journal.json",
    "expected-binding.json", "original-resources.json", "container-after-id.json", "container-after-name.json",
    "operation-inventory.json", "os-current.json", "intake-verification.json"})


# 原签名回执与完整journal须绑定同一pytest容器及初始OS身份，当前缺席不能补造过去启动／停止事实。
def original_resource(case, manifest, journal, receipt):
    """Reject absent past identity, extra resources and unrelated cleanup facts."""
    fields(journal, {"schema", "operation_id", "manifest_digest", "phase", "actions", "resources", "dispatches", "started_at", "sequence", "stop"})
    action = case["bindings"]["action_id"]
    require(journal["schema"] == "d4-supervisor-journal/v1" and journal["operation_id"] == manifest["operation_id"]
        and journal["manifest_digest"] == digest(manifest) and journal["phase"] == "receipted"
        and type(journal["sequence"]) is int and journal["sequence"] >= 0
        and journal["started_at"] == receipt["started_at"] and journal["started_at"] is not None,
        "RECOVERY_STOPPED_JOURNAL_INVALID")
    aware(journal["started_at"])
    expected = [{"key": "pytest", "kind": "pytest", "action_id": action}]
    require(manifest["entry"] == "pytest" and journal["actions"] == receipt["actions"] == expected
        and journal["dispatches"] == [{"key": "pytest", "action_id": action, "create_attempted": True, "start_attempted": True}],
        "RECOVERY_STOPPED_DISPATCH_INVALID")
    require(type(journal["resources"]) is list and len(journal["resources"]) == 1
        and type(receipt["resources"]) is list and len(receipt["resources"]) == 1, "RECOVERY_STOPPED_RESOURCE_SET_INVALID")
    resource = journal["resources"][0]
    fields(resource, {"action_key", "action_id", "handle", "initial", "proof", "nonce", "output", "final"})
    require(resource["action_key"] == "pytest" and resource["action_id"] == action
        and type(resource["nonce"]) is str and HEX.fullmatch(resource["nonce"]), "RECOVERY_STOPPED_RESOURCE_INVALID")
    handle, initial, proof, final = (resource[key] for key in ("handle", "initial", "proof", "final"))
    fields(handle, {"schema", "container_id", "name", "created_at", "binding", "spec_sha256"})
    fields(initial, {"host_pid", "processes", "listener"})
    fields(proof, {"host_pid", "processes", "cgroup"})
    require(type(initial["host_pid"]) is int and initial["host_pid"] > 1 and initial["listener"] is None
        and proof["host_pid"] == initial["host_pid"] and proof["processes"] == initial["processes"]
        and type(proof["processes"]) is list and 1 <= len(proof["processes"]) <= 1024,
        "RECOVERY_INITIAL_OS_PROOF_REQUIRED")
    identities = set()
    for item in proof["processes"]:
        fields(item, {"pid", "starttime"})
        require(type(item["pid"]) is int and item["pid"] > 1 and type(item["starttime"]) is int and item["starttime"] > 0
            and item["pid"] not in identities, "RECOVERY_INITIAL_OS_PROOF_REQUIRED")
        identities.add(item["pid"])
    require(proof["host_pid"] in identities, "RECOVERY_INITIAL_OS_PROOF_REQUIRED")
    group = "/sys/fs/cgroup/system.slice/docker-" + case["container"]["container_id"] + ".scope"
    require(proof["cgroup"] == group, "RECOVERY_ORIGINAL_CGROUP_BINDING_INVALID")
    expected_receipt = {"action_key": "pytest", "action_id": action, **{key: case["container"][key] for key in ("container_id", "created_at", "image_id")},
        "initial": deepcopy(initial), "final": deepcopy(final)}
    # The receipt calls the immutable image field image_id, exactly as case.
    require(receipt["resources"][0] == expected_receipt, "RECOVERY_SIGNED_RESOURCE_JOURNAL_MISMATCH")
    fields(final, {"exit_code", "listener_absent", "observed_at", "original_processes", "pid", "running", "status"})
    require(type(final["exit_code"]) is int and final["pid"] == 0 and type(final["pid"]) is int
        and final["running"] is False and final["status"] == "removed" and final["listener_absent"] is True,
        "RECOVERY_ORIGINAL_REMOVAL_REQUIRED")
    aware(final["observed_at"])
    require(type(final["original_processes"]) is list and len(final["original_processes"]) == len(proof["processes"]),
        "RECOVERY_ORIGINAL_STOP_FACTS_INVALID")
    for ended, original in zip(final["original_processes"], proof["processes"]):
        fields(ended, {"pid", "starttime", "end", "active"})
        require({key: ended[key] for key in ("pid", "starttime")} == original and ended["active"] is False
            and ended["end"] in {"gone", "zombie", "dead"}, "RECOVERY_ORIGINAL_STOP_FACTS_INVALID")
    require(type(receipt["cleanup"]) is dict and receipt["cleanup"].get("confirmed") is True
        and type(receipt["cleanup"].get("attempts")) is list, "RECOVERY_ORIGINAL_CLEANUP_UNCONFIRMED")
    matching = [item for item in receipt["cleanup"]["attempts"] if item.get("container_id") == case["container"]["container_id"]]
    require(len(matching) == 1 and matching[0].get("confirmed") is True and matching[0].get("observation") == final
        and matching[0].get("source") == "supervisor_os_observation", "RECOVERY_ORIGINAL_CLEANUP_RESOURCE_MISSING")
    aggregate = [item for item in receipt["cleanup"]["attempts"] if item.get("source") == "supervisor_aggregate"]
    require(len(aggregate) == 1 and aggregate[0].get("confirmed") is True
        and aggregate[0].get("resource") == "operation:" + manifest["operation_id"]
        and aggregate[0].get("observation") == {"os_and_original_namespace_checked": True, "owned_resources": 1},
        "RECOVERY_ORIGINAL_CLEANUP_AGGREGATE_MISSING")
    return deepcopy(resource)


# 从原manifest、journal nonce及原源码版本重建完整规格，不能用新版本参数替旧运行背书。
def rebuild_binding(case, manifest, resource):
    """Rebuild original frozen pytest arguments; the nonce is in original journal."""
    environment = validate_environment(manifest["environment"], historical=True)
    action = case["bindings"]["action_id"]
    require(environment["credential_env"]["pytest"] == {}, "RECOVERY_CREDENTIALS_FORBIDDEN")
    selected = manifest["project"]["startup"]["pytest"]
    output = "/run-work/actions/" + action
    command = [environment["python"], "-B", "-m", "pytest", "-o", "addopts=", "-o", "junit_family=xunit2",
        "-p", "no:cacheprovider", "--junitxml=" + output + "/junit.xml"]
    for plugin in selected["plugins"]:
        command.extend(["-p", "pytest_django.plugin" if plugin == "django" else plugin])
    command.extend(selected["paths"])
    argv = [environment["python"], "-I", "-S", "-B", "/platform/src/quality_platform/d4_worker.py", "exec", "--output", output,
        "--operation-id", manifest["operation_id"], "--action-id", action, "--nonce", resource["nonce"],
        "--seconds", str(selected["timeout_seconds"]), "--port", str(environment["port"]), "--command-json", canonical(command).decode(), "--parse-junit"]
    env = environment["base_env"] | environment["role_env"]["pytest"] | {"PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}
    source = case["original_supervisor"]["source_root"]
    require(source == manifest["source_root"], "RECOVERY_SOURCE_ROOT_MISMATCH")
    work = str(PurePosixPath(case["original_supervisor"]["runs_root"]) / manifest["run_id"] / manifest["operation_id"] / "workspace")
    require(resource["output"] == str(PurePosixPath(work) / "actions" / action), "RECOVERY_ORIGINAL_OUTPUT_BINDING_INVALID")
    mounts = sorted([{"source": source, "target": "/source", "readonly": True},
        {"source": case["source_release"]["platform_root"], "target": "/platform", "readonly": True},
        {"source": work, "target": "/run-work", "readonly": False}], key=lambda item: item["target"])
    limits = environment["limits"]; cwd = manifest["project"]["startup"]["cwd"]
    binding = {"profile": DOCKER_PROFILE, **{key: manifest[key] for key in ("workspace_id", "scope_id", "run_id", "operation_id")},
        "action_id": action, "role": "worker", "image_ref": environment["image_digest"], "image_id": case["container"]["image_id"],
        "command_sha256": digest(argv), "environment_sha256": digest(env), "cwd": "/source" + ("/" + cwd if cwd != "." else ""),
        "mounts": mounts, "memory_bytes": limits["memory_bytes"], "nano_cpus": int(Decimal(limits["cpus"]) * 1000000000),
        "pids_limit": limits["pids_limit"], "network": "none", "network_target": None}
    handle = resource["handle"]
    require(handle["schema"] == "d4-docker-handle/v1" and handle["binding"] == binding and handle["spec_sha256"] == digest(binding)
        and handle["name"] == DockerBackend._name(binding)
        and {key: handle[key] for key in ("container_id", "name", "created_at")} == {key: case["container"][key] for key in ("container_id", "name", "created_at")},
        "RECOVERY_ORIGINAL_FULL_BINDING_MISMATCH")
    return binding


class StoppedOS:
    """Original host view required by trusted launcher; reused PID is rejected."""
    def __init__(self, proc_root=Path("/proc"), cgroup_root=Path("/sys/fs/cgroup")):
        self.proc_root, self.cgroup_root = Path(proc_root), Path(cgroup_root)
        self.reader = LinuxProof(self.proc_root, self.cgroup_root)
        self.last_host_view = None

    # 核当前host PID／cgroup视图形状，但这些观察不能代替可信launcher的宿主命名空间启动契约。
    def host_view(self):
        """Reject obvious private views; the trusted launcher also checks Docker.

        These are current observations, not a substitute for the launcher's
        --pid=host/--cgroupns=host contract or original journal identities.
        The registered Kali profile uses systemd/init as its host PID 1.
        """
        def text(relative, maximum):
            with (self.proc_root / relative).open("rb") as stream:
                raw = stream.read(maximum + 1)
            require(len(raw) <= maximum, "RECOVERY_HOST_VIEW_LIMIT")
            return raw.decode("ascii")
        stat = text("1/stat", 8192)
        close = stat.rfind(")")
        tail = stat[close + 2:].split()
        require(stat.startswith("1 (") and close > 3 and stat[3:close] in {"systemd", "init"}
            and len(tail) >= 20 and tail[0] not in {"Z", "X", "x"}
            and tail[19].isdecimal() and int(tail[19]) > 0, "RECOVERY_HOST_PID_VIEW_REQUIRED")
        status = text("self/status", 32768)
        nspid = [line.split()[1:] for line in status.splitlines() if line.startswith("NSpid:")]
        require(os.getpid() > 1 and nspid == [[str(os.getpid())]], "RECOVERY_HOST_PID_VIEW_REQUIRED")
        mounts = []
        for line in text("self/mountinfo", 256 * 1024).splitlines():
            left, separator, right = line.partition(" - ")
            before, after = left.split(), right.split()
            if separator and len(before) >= 6 and before[4] == "/sys/fs/cgroup":
                mounts.append((before[3], after[0] if after else None))
        require(mounts == [("/", "cgroup2")], "RECOVERY_HOST_CGROUP_VIEW_REQUIRED")
        self.last_host_view = {"host_init": {"pid": 1, "comm": stat[3:close], "starttime": int(tail[19]), "state": tail[0]},
            "observer_pid": os.getpid(), "observer_nspid": [os.getpid()],
            "cgroup_mount": {"mountpoint": "/sys/fs/cgroup", "root": "/", "filesystem": "cgroup2"}}
        return self.last_host_view

    # 原PID复用直接拒绝；原进程均不活动、原cgroup不存在或空才可证明当前停止，pytest无监听明确不适用。
    def observe(self, resource):
        self.host_view()
        proof = resource["proof"]; ended = []
        for original in proof["processes"]:
            current = self.reader.identity(original["pid"])
            require(current is None or current["starttime"] == original["starttime"], "RECOVERY_ORIGINAL_PID_REUSED")
            end = "gone" if current is None else "zombie" if current["state"] == "Z" else "dead" if current["state"] in {"X", "x"} else None
            require(end is not None, "RECOVERY_ORIGINAL_PROCESS_ACTIVE")
            ended.append({**original, "end": end, "active": False})
        path = self.cgroup_root / PurePosixPath(proof["cgroup"]).relative_to("/sys/fs/cgroup")
        require(not any(part.is_symlink() for part in (path, *path.parents)), "RECOVERY_CGROUP_LINK_DENIED")
        require(path.parent.stat() is not None and path.parent.is_dir(), "RECOVERY_HOST_CGROUP_VIEW_UNAVAILABLE")
        try:
            path.stat();exists = True
        except FileNotFoundError:
            exists = False
        cgroup = {"path": proof["cgroup"], "exists": exists, "populated": None, "active_processes": []}
        if exists:
            directories = [path, *path.rglob("*")]
            require(len(directories) <= 4096, "RECOVERY_CGROUP_LIMIT")
            events = (path / "cgroup.events").read_text(encoding="ascii")
            require(len(events) <= 4096, "RECOVERY_CGROUP_LIMIT")
            pairs = {}
            for line in events.splitlines():
                key, value = line.split()
                require(key not in pairs and value.isdecimal(), "RECOVERY_CGROUP_EVENTS_INVALID")
                pairs[key] = int(value)
            require(pairs.get("populated") == 0, "RECOVERY_ORIGINAL_CGROUP_ACTIVE")
            for directory in directories:
                require(not directory.is_symlink(), "RECOVERY_CGROUP_LINK_DENIED")
                if not directory.is_dir():
                    continue
                text = (directory / "cgroup.procs").read_text(encoding="ascii")
                require(len(text) <= 32768, "RECOVERY_CGROUP_LIMIT")
                for pid in text.split():
                    require(pid.isdecimal(), "RECOVERY_CGROUP_PROCESS_INVALID")
                    current = self.reader.identity(int(pid))
                    require(current is None or current["state"] in {"Z", "X", "x"}, "RECOVERY_ORIGINAL_CGROUP_ACTIVE")
            cgroup["populated"] = 0
        listener = {"applicable": False, "original": None, "original_cleanup_listener_absent": True,
            "current_probe": "not_applicable_none_pytest"}
        return {"original_processes": ended, "cgroup": cgroup, "listener": listener, "observed_at": utcnow()}


class StoppedRemovedProof(RecoveryProof):
    # 绑定原RC4的具名unknown、批准、完整原资源和采集位置，管理发布必须另冻且不覆盖旧事实。
    def __init__(self, settings, *, runner=None, release_verifier=verify_release, os_observer=None):
        fields(settings, {"mode", "owned_root", "case_path", "case_sha256", "platform_root", "baseline_path", "proof_root", "docker_config_dir",
            "receipt_private_key", "receipt_public_key", "allowed_control_fingerprints", "host", "port", "cert", "key", "ca", "cli_timeout_seconds"})
        require(settings["mode"] == MODE and settings["host"] == "127.0.0.1" and settings["port"] == 18558
            and type(settings["port"]) is int and settings["cli_timeout_seconds"] == 10, "RECOVERY_PROFILE_INVALID")
        fingerprints = settings["allowed_control_fingerprints"]
        require(type(fingerprints) is list and 1 <= len(fingerprints) <= 2 and len(set(fingerprints)) == len(fingerprints)
            and all(type(value) is str and HEX.fullmatch(value) for value in fingerprints), "RECOVERY_PRINCIPALS_INVALID")
        self.settings, self.runner, self.release_verifier = deepcopy(settings), runner or run_cli, release_verifier
        self.os_observer = os_observer or StoppedOS()
        self.root = regular_path(Path(settings["owned_root"]), directory=True)
        require(self.root != Path(self.root.anchor), "RECOVERY_OWNED_ROOT_REQUIRED")
        for key in ("case_path", "platform_root", "baseline_path", "proof_root", "docker_config_dir", "receipt_private_key", "receipt_public_key", "cert", "key", "ca"):
            path = Path(settings[key])
            require(path.is_absolute() and path.is_relative_to(self.root) and ".." not in path.parts, "RECOVERY_PATH_OUTSIDE_ROOT")
            regular_path(path, directory=key in {"platform_root", "proof_root", "docker_config_dir"})
        raw_case = _read(Path(settings["case_path"]), limit=MAX_FILE_BYTES)
        require(raw_digest(raw_case) == settings["case_sha256"], "RECOVERY_CASE_BYTES_CHANGED")
        self.case = decode(raw_case)
        fields(self.case, {"schema", "proof_kind", "approval", "source_release", "original", "original_supervisor", "bindings", "container", "original_intake_root"})
        require(self.case["schema"] == CASE_SCHEMA and self.case["proof_kind"] == "stopped_removed", "RECOVERY_CASE_SCHEMA_INVALID")
        for key,names in (("approval", {"path", "sha256"}), ("source_release", {"platform_root", "baseline_path", "baseline_sha256", "version"}),
                ("original", {"manifest", "unknown", "journal"}), ("original_supervisor", {"runs_root", "source_root"}),
                ("bindings", {"workspace_id", "scope_id", "run_id", "operation_id", "action_id"}), ("container", {"container_id", "name", "created_at", "image_id"})):
            fields(self.case[key], names)
        for value in self.case["bindings"].values():
            require(type(value) is str and str(UUID(value)) == value, "RECOVERY_CASE_UUID_INVALID")
        target = self.case["container"]
        require(type(target["container_id"]) is str and HEX.fullmatch(target["container_id"]) and type(target["name"]) is str
            and re.fullmatch(r"d4-[0-9a-f]{40}", target["name"]) and type(target["image_id"]) is str
            and re.fullmatch(r"sha256:[0-9a-f]{64}", target["image_id"]), "RECOVERY_CASE_CONTAINER_INVALID")
        aware(target["created_at"])
        for key,names in (("manifest", {"path", "sha256", "digest"}), ("unknown", {"path", "sha256", "digest"}), ("journal", {"path", "sha256"})):
            fields(self.case["original"][key], names)
        source = self.case["source_release"]
        require(source["version"] == "0.4.0rc4" and __version__ != source["version"], "RECOVERY_MANAGEMENT_EXECUTION_VERSION_NOT_SEPARATE")
        self.original_bytes = {name + ".json": self.bound_file(value) for name,value in self.case["original"].items()}
        self.original_bytes["approval.json"] = self.bound_file(self.case["approval"])
        approval = decode(self.original_bytes["approval.json"])
        require(approval.get("schema") == "d4-unified-resolution-user-approval/v1" and approval.get("specification_section") == 9
            and type(approval.get("specification_section")) is int and type(approval.get("specification_original_sha256")) is str
            and HEX.fullmatch(approval["specification_original_sha256"])
            and all(approval.get(key) == self.case["bindings"][key] for key in ("run_id", "operation_id")), "RECOVERY_APPROVAL_BINDING_INVALID")
        self.manifest, self.unknown, self.journal = [decode(self.original_bytes[name + ".json"]) for name in ("manifest", "unknown", "journal")]
        require(digest(self.manifest) == self.case["original"]["manifest"]["digest"] and digest(self.unknown) == self.case["original"]["unknown"]["digest"], "RECOVERY_ORIGINAL_DIGEST_MISMATCH")
        body = verify(self.unknown, settings["receipt_public_key"])
        require(body["status"] == "unknown" and body["error"] == "DOCKER_STOP_UNCONFIRMED" and body["manifest_digest"] == digest(self.manifest)
            and all(body[key] == self.manifest[key] for key in (*BINDINGS, *FROZEN)), "RECOVERY_ORIGINAL_UNKNOWN_INVALID")
        require(all(self.manifest[key] == self.case["bindings"][key] for key in ("workspace_id", "scope_id", "run_id", "operation_id"))
            and self.manifest["execution_platform_version"] == source["version"] and self.manifest["execution_baseline_sha256"] == source["baseline_sha256"]
            and self.manifest["environment"]["image_digest"] == target["image_id"], "RECOVERY_SOURCE_BINDING_MISMATCH")
        self.original_body = body
        self.resource = original_resource(self.case, self.manifest, self.journal, body)
        self.binding = rebuild_binding(self.case, self.manifest, self.resource)
        self.intake_root = self.checked_path(self.case["original_intake_root"])
        require(self.intake_root.is_dir() and tuple(self.intake_root.parts[-3:]) == tuple(self.manifest[key] for key in ("scope_id", "run_id", "operation_id")), "RECOVERY_ORIGINAL_INTAKE_ROOT_INVALID")
        for path in (*self.case["original_supervisor"].values(), source["platform_root"], source["baseline_path"]):
            self.checked_path(path)
        challenge = {"schema": "d4-management-key-binding/v1", "case_sha256": settings["case_sha256"]}
        require(verify(sign(challenge, settings["receipt_private_key"]), settings["receipt_public_key"]) == challenge, "RECOVERY_SIGNING_KEY_PAIR_INVALID")
        self.source_baseline = self.check_release(source["platform_root"], source["baseline_path"], source["baseline_sha256"])
        require(self.source_baseline["platform_files_checked"] == 45, "RECOVERY_ORIGINAL_RELEASE_FILE_SET_CHANGED")
        self.management_baseline = self.check_release(settings["platform_root"], settings["baseline_path"])
        require(self.management_baseline["baseline_sha256"] != source["baseline_sha256"], "RECOVERY_MANAGEMENT_BASELINE_NOT_SEPARATE")
        self.folder = Path(settings["proof_root"]) / self.case["bindings"]["operation_id"]
        require(not any(Path(settings["proof_root"]).is_relative_to(Path(value)) or Path(value).is_relative_to(Path(settings["proof_root"]))
            for value in (source["platform_root"], settings["platform_root"], *self.case["original_supervisor"].values(), self.intake_root)), "RECOVERY_PROOF_ROOT_OVERLAP")
        self.lock = threading.Lock()

    def store(self, name, value, *, raw=False):
        require(name in PROOF_FILES, "RECOVERY_PROOF_PATH_INVALID")
        payload = value if raw else canonical(value) + b"\n"
        require(len(payload) + sum(item.stat().st_size for item in self.folder.iterdir() if item.is_file()) <= MAX_TOTAL_BYTES, "RECOVERY_PROOF_TOTAL_LIMIT")
        write_new(self.folder / name, payload)

    # 命令集合封闭为原ID／名称inspect及原operation列表；不继承父类任意管理动作入口。
    def cli(self, arguments, filename):
        target = self.case["container"]
        allowed = arguments in (["container", "inspect", target["container_id"]], ["container", "inspect", target["name"]])
        inventory = ["container", "ls", "--all", "--no-trunc"]
        for key in ("workspace_id", "scope_id", "run_id", "operation_id"):
            inventory.extend(["--filter", "label=quality-platform.d4." + key + "=" + self.manifest[key]])
        inventory.extend(["--format", "{{.ID}}"])
        require(allowed or arguments == inventory, "RECOVERY_READ_ONLY_DAEMON_COMMAND_REQUIRED")
        return super().cli(arguments, filename)

    def replay(self, request):
        require(decode(_read(self.folder / "request.json", limit=MAX_FILE_BYTES)) == request, "RECOVERY_COMMAND_CONFLICT")
        require((self.folder / "proof-envelope.json").exists(), "RECOVERY_ORIGINAL_MANAGEMENT_DISPATCH_UNRESOLVED")
        envelope = decode(_read(self.folder / "proof-envelope.json", limit=MAX_FILE_BYTES));body = verify(envelope, self.settings["receipt_public_key"])
        require(body["request_digest"] == digest(request) and body["case_sha256"] == self.settings["case_sha256"]
            and body["proof_kind"] == "stopped_removed", "RECOVERY_REPLAY_BINDING_INVALID")
        for item in body["files"]:
            require(item["path"] in PROOF_FILES, "RECOVERY_PROOF_PATH_INVALID")
            value = _read(self.folder / item["path"], limit=MAX_FILE_BYTES)
            require(len(value) == item["size_bytes"] and raw_digest(value) == item["sha256"], "RECOVERY_REPLAY_BYTES_CHANGED")
        return {"envelope": envelope}

    # 核原五份采集字节与摘要，不解析XML补成绩，也不将缺原件改成新空产物。
    def verify_intake(self):
        items = self.original_body["intake"]["files"]
        expected = {self.manifest["task_id"] + suffix for suffix in ("/observation.json", "/pytest/execution.json", "/pytest/junit.xml", "/pytest/stdout.log", "/pytest/stderr.log")}
        require(type(items) is list and len(items) == 5 and {item.get("path") for item in items} == expected, "RECOVERY_ORIGINAL_INTAKE_SET_INVALID")
        for item in items:
            fields(item, {"path", "size_bytes", "sha256"})
            path = PurePosixPath(item["path"])
            require(not path.is_absolute() and ".." not in path.parts and type(item["size_bytes"]) is int and 0 <= item["size_bytes"] <= MAX_FILE_BYTES
                and type(item["sha256"]) is str and HEX.fullmatch(item["sha256"]), "RECOVERY_ORIGINAL_INTAKE_INVALID")
            value = _read(self.checked_path(self.intake_root.joinpath(*path.parts)), limit=MAX_FILE_BYTES)
            require(len(value) == item["size_bytes"] and raw_digest(value) == item["sha256"], "RECOVERY_ORIGINAL_INTAKE_CHANGED")
        return deepcopy(items)

    # 只读核原daemon与OS现状，再追加签名resolution；未知或证据缺口保留，不重新执行测试。
    def resolve(self, request):
        request = validate_request(request, self.case)
        with self.lock:
            if self.folder.exists():
                regular_path(self.folder, directory=True);return self.replay(request)
            self.folder.mkdir(mode=0o700, exist_ok=False);fsync_dir(self.folder.parent)
            self.store("request.json", request)
            source = self.case["source_release"];attempts = [];resolved = False;error = None;current = None
            try:
                for name,value in self.original_bytes.items():self.store(name, value, raw=True)
                self.check_release(source["platform_root"], source["baseline_path"], source["baseline_sha256"])
                self.check_release(self.settings["platform_root"], self.settings["baseline_path"], self.management_baseline["baseline_sha256"])
                require(all(self.bound_file(value) == self.original_bytes[name + ".json"] for name,value in self.case["original"].items()), "RECOVERY_ORIGINAL_BYTES_CHANGED")
                self.store("expected-binding.json", self.binding)
                self.store("original-resources.json", {"journal_resource": self.resource, "signed_resource": self.original_body["resources"][0],
                    "first_stop_diagnostics": "not_recorded_in_original"})
                items = self.verify_intake();self.store("intake-verification.json", {"root": str(self.intake_root), "files": items, "original_bytes_unchanged": True, "xml_parsed": False})
                target = self.case["container"]
                self.inspect(target["container_id"], "container-after-id.json", absent=True)
                self.inspect(target["name"], "container-after-name.json", absent=True)
                inventory = ["container", "ls", "--all", "--no-trunc"]
                for key in ("workspace_id", "scope_id", "run_id", "operation_id"):
                    inventory.extend(["--filter", "label=quality-platform.d4." + key + "=" + self.manifest[key]])
                inventory.extend(["--format", "{{.ID}}"])
                answer = self.cli(inventory, "operation-inventory.json")
                require(answer.returncode == 0 and not answer.stdout.strip(), "RECOVERY_OPERATION_RESOURCE_INVENTORY_MISMATCH")
                current = self.os_observer.observe(self.resource)
                current.update(container_id_absent=True, container_name_absent=True)
                self.store("os-current.json", {**current, "host_view": getattr(self.os_observer, "last_host_view", None)})
                attempts.append({"at": utcnow(), "resource": "container:" + target["container_id"], "action": "只读复核原已停止移除对象、初始PID/cgroup及原完整证据", "confirmed": True})
                resolved = True
            except Exception as exc:
                code = getattr(exc, "code", None)
                error = code if type(code) is str and re.fullmatch(r"[A-Z][A-Z0-9_]{0,127}", code) else "RECOVERY_PROOF_UNCONFIRMED"
                attempts.append({"at": utcnow(), "resource": "operation:" + self.manifest["operation_id"], "action": "只读追加核清；不确认则保留原未知责任", "confirmed": False, "error": error})
            files = [{"path": path.name, "size_bytes": path.stat().st_size, "sha256": raw_digest(_read(path, limit=MAX_FILE_BYTES))}
                for path in sorted(self.folder.iterdir()) if path.is_file()]
            require(all(item["path"] in PROOF_FILES for item in files), "RECOVERY_PROOF_PATH_INVALID")
            require(not resolved or {item["path"] for item in files} == PROOF_FILES, "RECOVERY_RESOLVED_PROOF_FILES_INCOMPLETE")
            resource = self.resource
            stopped = {"journal_sha256": self.case["original"]["journal"]["sha256"], "original_receipt_sha256": self.case["original"]["unknown"]["sha256"],
                "original_cleanup_confirmed": True, "initial_proof_sha256": digest(resource["proof"]), "first_stop_diagnostics": "not_recorded_in_original",
                "resources": [{"action_key": resource["action_key"], "action_id": resource["action_id"], **{key: self.case["container"][key] for key in ("container_id", "created_at", "image_id")},
                    "initial": deepcopy(resource["initial"]), "original_final": deepcopy(resource["final"]), "current": current}],
                "intake_files": deepcopy(self.original_body["intake"]["files"])}
            body = {"schema": PROOF_SCHEMA, "proof_kind": "stopped_removed", "subject": {key: self.manifest[key] for key in BINDINGS},
                "run_id": self.manifest["run_id"], "operation_id": self.manifest["operation_id"], "action_id": self.case["bindings"]["action_id"],
                "unknown_digest": self.case["original"]["unknown"]["digest"], "manifest_digest": digest(self.manifest), "request_digest": digest(request),
                "approval_sha256": self.case["approval"]["sha256"], "case_sha256": self.settings["case_sha256"],
                "source_execution_platform_version": source["version"], "source_execution_baseline_sha256": source["baseline_sha256"],
                "management_platform_version": __version__, "management_baseline_sha256": self.management_baseline["baseline_sha256"],
                "original_received_at": self.original_body["received_at"], "observed_at": utcnow(), "new_business_actions": 0,
                "container": deepcopy(self.case["container"]), "status": "resolved" if resolved else "unknown", "error": error,
                "stopped_removed": stopped, "cleanup": {"attempts": attempts, "confirmed": resolved}, "files": files}
            envelope = sign(body, self.settings["receipt_private_key"])
            require(len(canonical(envelope)) <= 256*1024, "RECOVERY_ENVELOPE_LIMIT")
            write_new(self.folder / "proof-envelope.json", canonical(envelope) + b"\n")
            return {"envelope": envelope}
