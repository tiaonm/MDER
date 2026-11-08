"""One-task operator for five approved locked sdists; default does nothing.

This is outside the platform and has no download/install/scan/VM capability. It
must not be executed until the human's five-package choice has been recorded in
the protected approval file. A failed build never expands the literal allowlist.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import time
from uuid import uuid4
import zipfile


ALLOWED_ROOT = "/srv/quality-platform-d4-6a76cca0b89a"
ALLOWLIST = {
    ("django-mailbox", "4.10.1"): "9060a4ddc81d16aa699e266649c12eaf4f29671b5266352e2fad3043a6832b52",
    ("django-xforwardedfor-middleware", "2.0"): "16fd1cb27f33a5541b6f3e0b43afb1b7334a76f27a1255b69e14ec5c440f0b24",
    ("django-allauth", "65.12.1"): "662666ff2d5c71766f66b1629ac7345c30796813221184e13e11ed7460940c6a",
    ("img2pdf", "0.6.1"): "306e279eb832bc159d7d6294b697a9fbd11b4be1f799b14b3b2174fb506af289",
    ("langdetect", "1.0.9"): "cbc1fef89f8d062739774bd51eda3da3274006b3661d199c2655f6b3f6d605a0",
}
TOOLS = {"setuptools": "80.9.0", "wheel": "0.45.1", "setuptools-scm": "8.3.1", "packaging": "24.2", "pip": "25.0.1"}
SOURCE_DATE_EPOCH = 1761091200
BUILD_SECONDS = 120
STOP_SECONDS = 10
MAX_ARCHIVE = 32 * 1024 * 1024
MAX_WHEEL = 32 * 1024 * 1024
MAX_EXPANDED = 64 * 1024 * 1024
IMAGE = re.compile(r"sha256:[0-9a-f]{64}\Z")
HEX = re.compile(r"[0-9a-f]{64}\Z")
CONTAINER_ID = re.compile(r"[0-9a-f]{64}\Z")

# Trusted fixed gate, never supplied by a package, manifest or project YAML.
# It validates actual preinstalled tools and source bytes before running pip.
GATE = r'''
import hashlib, importlib.metadata, json, os, sys
expected = {"setuptools":"80.9.0","wheel":"0.45.1","setuptools-scm":"8.3.1","packaging":"24.2","pip":"25.0.1"}
actual = {name:importlib.metadata.version(name) for name in expected}
source, digest = sys.argv[1:]
if sys.version_info[:2] != (3,12) or actual != expected:
    raise SystemExit("D4_BUILD_TOOLS_MISMATCH")
if not source.startswith("/inputs/sdist/") or source.count("/") != 3:
    raise SystemExit("D4_BUILD_SOURCE_BOUNDARY")
with open(source,"rb") as stream:
    observed = hashlib.sha256(stream.read(33554433)).hexdigest()
if observed != digest:
    raise SystemExit("D4_BUILD_SOURCE_CHANGED")
env = {"PATH":"/usr/local/bin:/usr/bin:/bin","HOME":"/run-work/home","TMPDIR":"/run-work/tmp",
       "XDG_CACHE_HOME":"/run-work/cache","SOURCE_DATE_EPOCH":"1761091200","PYTHONHASHSEED":"0",
       "TZ":"UTC","LANG":"C.UTF-8","LC_ALL":"C.UTF-8","PYTHONIOENCODING":"utf-8",
       "PYTHONDONTWRITEBYTECODE":"1","PYTHONUNBUFFERED":"1","PIP_CONFIG_FILE":"/dev/null"}
argv = ["/usr/local/bin/python3.12","-B","-m","pip","--isolated","--disable-pip-version-check",
        "wheel","--no-build-isolation","--no-deps","--no-index","--no-cache-dir",
        "--wheel-dir","/run-work/wheels",source]
print("D4_BUILD_GATE="+json.dumps({"tools":actual,"python":list(sys.version_info[:3]),
      "sdist_sha256":observed,"source_date_epoch":1761091200,"argv":argv},sort_keys=True),flush=True)
os.execve(argv[0],argv,env)
'''.strip()


class BuildError(RuntimeError):
    pass


def now():
    return datetime.now(timezone.utc).isoformat()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False, indent=2) + "\n").encode("utf-8")


def read_json(raw):
    if len(raw) > 8 * 1024 * 1024:
        raise BuildError("BUILD_JSON_SIZE_LIMIT")

    def pairs(values):
        result = {}
        for key, value in values:
            if key in result:
                raise BuildError("BUILD_JSON_DUPLICATE_KEY")
            result[key] = value
        return result

    def invalid(_value):
        raise BuildError("BUILD_JSON_NONFINITE")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=invalid)


def normalized(value):
    return re.sub(r"[-_.]+", "-", value).lower()


def exact_root(value):
    if value != ALLOWED_ROOT:
        raise BuildError("BUILD_ROOT_NOT_APPROVED")


def beneath(value, root=ALLOWED_ROOT):
    if (type(value) is not str or "\\" in value or ":" in value or "," in value
            or any(ord(character) < 32 or ord(character) == 127 for character in value)):
        raise BuildError("BUILD_INPUT_PATH_INVALID")
    path = PurePosixPath(value)
    if (not path.is_absolute() or path.as_posix() != value or ".." in path.parts
            or not path.is_relative_to(PurePosixPath(root)) or str(path) == root):
        raise BuildError("BUILD_INPUT_OUTSIDE_ROOT")
    return value


def validate_manifest(value):
    if type(value) is not dict or value.get("schema") != "d4-finite-dependency-preparation-candidate/v1":
        raise BuildError("BUILD_MANIFEST_SCHEMA_INVALID")
    records = value.get("finite_source_candidates")
    if type(records) is not list or len(records) != len(ALLOWLIST):
        raise BuildError("BUILD_EXACT_FIVE_REQUIRED")
    result, seen = [], set()
    for record in records:
        if type(record) is not dict:
            raise BuildError("BUILD_MANIFEST_RECORD_INVALID")
        if type(record.get("name")) is not str or type(record.get("version")) is not str:
            raise BuildError("BUILD_MANIFEST_RECORD_INVALID")
        key = record.get("name"), record.get("version")
        if key not in ALLOWLIST or key in seen or record.get("source_sha256") != ALLOWLIST[key]:
            raise BuildError("BUILD_PACKAGE_NOT_LITERAL_ALLOWLIST")
        source = beneath(record.get("source_archive"))
        if not re.fullmatch(r"[A-Za-z0-9_.+-]+\.(?:tar\.gz|zip)", PurePosixPath(source).name):
            raise BuildError("BUILD_ARCHIVE_NAME_INVALID")
        seen.add(key)
        result.append({"name": key[0], "version": key[1], "sdist_sha256": ALLOWLIST[key], "source_archive": source})
    return sorted(result, key=lambda item: (item["name"], item["version"]))


def validate_approval(value, manifest_sha256):
    if (type(value) is not dict or set(value) != {"schema", "confirmed", "choice_doc_sha256", "manifest_sha256", "packages"}
            or value["schema"] != "d4-locked-sdist-approval/v1" or value["confirmed"] is not True
            or type(value["choice_doc_sha256"]) is not str or not HEX.fullmatch(value["choice_doc_sha256"])
            or value["manifest_sha256"] != manifest_sha256
            or type(value["packages"]) is not list or len(value["packages"]) != len(ALLOWLIST)):
        raise BuildError("BUILD_USER_APPROVAL_REQUIRED")
    seen = set()
    for package in value["packages"]:
        if type(package) is not dict or set(package) != {"name", "version", "sdist_sha256"}:
            raise BuildError("BUILD_USER_APPROVAL_REQUIRED")
        key = package["name"], package["version"]
        if (type(key[0]) is not str or type(key[1]) is not str
                or key not in ALLOWLIST or key in seen or package["sdist_sha256"] != ALLOWLIST[key]):
            raise BuildError("BUILD_USER_APPROVAL_REQUIRED")
        seen.add(key)


def ordinary(path, *, directory=False, private=False):
    path = Path(path).absolute()
    for part in [*reversed(path.parents), path]:
        info = part.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise BuildError("BUILD_LINK_OR_REPARSE_DENIED")
    info = path.stat()
    if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)):
        raise BuildError("BUILD_ORDINARY_PATH_REQUIRED")
    if private and (info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o077):
        raise BuildError("BUILD_PROTECTED_ROOT_OWNED_FILE_REQUIRED")
    return path


def verify_frozen_platform(platform, baseline):
    platform, baseline = ordinary(platform, directory=True), ordinary(baseline)
    if baseline.is_relative_to(platform):
        raise BuildError("BUILD_BASELINE_INSIDE_RELEASE")
    fixed = read_json(baseline.read_bytes())
    if fixed.get("schema") != "project-portability-baseline/v1" or type(fixed.get("files")) is not dict:
        raise BuildError("BUILD_FROZEN_BASELINE_INVALID")
    actual = {}
    for path in sorted(platform.rglob("*")):
        ordinary(path, directory=path.is_dir())
        if path.is_file():
            actual[path.relative_to(platform).as_posix()] = sha(path.read_bytes())
    if actual != fixed["files"]:
        raise BuildError("BUILD_PLATFORM_CHANGED")
    return {"baseline_sha256": sha(baseline.read_bytes()), "platform_files": actual}


def inspect_wheel(path, expected_name, expected_version):
    path = ordinary(path)
    if path.stat().st_size > MAX_WHEEL or not path.name.endswith(".whl"):
        raise BuildError("BUILD_WHEEL_SIZE_OR_KIND_INVALID")
    total, names, metadata, file_names = 0, set(), [], set()
    with zipfile.ZipFile(path) as wheel:
        entries = wheel.infolist()
        if not entries or len(entries) > 4096:
            raise BuildError("BUILD_WHEEL_ENTRY_LIMIT")
        for item in entries:
            original = item.orig_filename
            name = original.rstrip("/")
            parts = PurePosixPath(name).parts
            if (not parts or original.startswith("/") or "\\" in original or ":" in original
                    or any(ord(character) < 32 or ord(character) == 127 for character in original)
                    or len(parts) > 16 or len(name) > 1024 or any(piece in {".", "..", ""} for piece in original.rstrip("/").split("/"))
                    or name.casefold() in names):
                raise BuildError("BUILD_WHEEL_PATH_INVALID")
            names.add(name.casefold())
            kind = stat.S_IFMT(item.external_attr >> 16)
            if (kind not in {0, stat.S_IFREG, stat.S_IFDIR} or (item.external_attr >> 16) & 0o7000
                    or kind == stat.S_IFDIR and not item.is_dir()):
                raise BuildError("BUILD_WHEEL_LINK_OR_SPECIAL_DENIED")
            if item.flag_bits & 1 or item.file_size > 4 * 1024 * 1024:
                raise BuildError("BUILD_WHEEL_ENTRY_INVALID")
            total += item.file_size
            if total > MAX_EXPANDED:
                raise BuildError("BUILD_WHEEL_EXPANDED_LIMIT")
            if not item.is_dir():
                file_names.add(name)
                payload = wheel.read(item)
                if len(payload) != item.file_size:
                    raise BuildError("BUILD_WHEEL_PAYLOAD_INVALID")
                if len(parts) == 2 and parts[0].endswith(".dist-info") and parts[1] == "METADATA":
                    metadata.append(payload)
        if any(str(parent) in file_names for name in file_names for parent in PurePosixPath(name).parents if str(parent) != "."):
            raise BuildError("BUILD_WHEEL_FILE_DIRECTORY_COLLISION")
    if len(metadata) != 1:
        raise BuildError("BUILD_WHEEL_METADATA_REQUIRED")
    parsed = BytesParser(policy=policy.default).parsebytes(metadata[0])
    if (len(parsed.get_all("Name", [])) != 1 or len(parsed.get_all("Version", [])) != 1
            or normalized(parsed["Name"]) != expected_name or parsed["Version"] != expected_version):
        raise BuildError("BUILD_WHEEL_IDENTITY_MISMATCH")
    return {"filename": path.name, "sha256": sha(path.read_bytes()), "bytes": path.stat().st_size,
            "metadata_name": parsed["Name"], "metadata_version": parsed["Version"], "expanded_bytes": total}


def proc_identity(pid):
    if type(pid) is not int or pid <= 0:
        return None
    try:
        raw = (Path("/proc") / str(pid) / "stat").read_text(encoding="utf-8")
        rest = raw.rsplit(")", 1)[1].split()
        return {"pid": pid, "start_ticks": int(rest[19]), "state": rest[0]}
    except FileNotFoundError:
        return None


def validate_container(value, *, identifier, name, image, labels, source_parent=None, output=None, argv=None):
    if (type(value) is not dict or value.get("Id") != identifier or not CONTAINER_ID.fullmatch(identifier)
            or value.get("Name") != "/" + name or value.get("Image") != image
            or any((value.get("Config", {}).get("Labels") or {}).get(key) != wanted for key, wanted in labels.items())):
        raise BuildError("BUILD_CONTAINER_OWNERSHIP_MISMATCH")
    config, host = value.get("Config", {}), value.get("HostConfig", {})
    if (config.get("User") != "10001:10001" or host.get("NetworkMode") != "none" or host.get("IpcMode") != "none"
            or host.get("ReadonlyRootfs") is not True or host.get("Privileged") is not False
            or host.get("PidsLimit") != 64 or host.get("Memory") != 512 * 1024 * 1024
            or host.get("MemorySwap") != 512 * 1024 * 1024 or host.get("NanoCpus") != 1000000000
            or host.get("PidMode", "") not in {"", "private"} or host.get("PortBindings") not in (None, {})
            or host.get("RestartPolicy", {}).get("Name") != "no" or value.get("RestartCount", 0) != 0
            or "ALL" not in {str(value).upper() for value in host.get("CapDrop", [])}
            or not any(value in {"no-new-privileges", "no-new-privileges:true"} for value in host.get("SecurityOpt", []))):
        raise BuildError("BUILD_CONTAINER_BOUNDARY_MISMATCH")
    if source_parent is not None:
        mounts = value.get("Mounts", [])
        expected = {"/inputs/sdist": (str(source_parent), False), "/run-work": (str(output), True)}
        actual = {item.get("Destination"): (item.get("Source"), item.get("RW")) for item in mounts}
        if (len(mounts) != 2 or actual != expected
                or any(item.get("Type") != "bind" or item.get("Propagation") != "rprivate" for item in mounts)):
            raise BuildError("BUILD_CONTAINER_MOUNT_BOUNDARY_MISMATCH")
    if argv is not None and (config.get("Entrypoint") != ["/usr/local/bin/python3.12"] or config.get("Cmd") != argv):
        raise BuildError("BUILD_CONTAINER_COMMAND_MISMATCH")
    return value


def stopped_fact(inspected, captured):
    state = inspected.get("State", {})
    current = proc_identity(captured["pid"]) if captured else None
    original_gone = captured is None or current is None or current["start_ticks"] != captured["start_ticks"] or current["state"] == "Z"
    confirmed = state.get("Running") is False and state.get("Pid") == 0 and original_gone
    return {"confirmed": confirmed, "state_running": state.get("Running"), "state_pid": state.get("Pid"),
            "original_identity": captured, "current_original_pid_observation": current,
            "original_pid_fact": "not captured before fast exit" if captured is None else "gone or stopped" if original_gone else "still same live identity"}


def host_environment(batch, docker_config):
    return {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "HOME": str(batch / "docker-home"),
            "DOCKER_CONFIG": str(docker_config)}


class Operator:
    def __init__(self, args):
        self.args, self.batch = args, None
        self.counter, self.trials, self.completed = 0, [], []

    def emit(self, name, value):
        path = self.batch / name
        with path.open("xb") as stream:
            stream.write(json_bytes(value))
            stream.flush(); os.fsync(stream.fileno())

    def command(self, arguments, *, seconds=15, label="docker"):
        if list(self.docker_config.iterdir()):
            raise BuildError("BUILD_DOCKER_CONFIG_MUST_STAY_EMPTY")
        self.counter += 1
        prefix = f"commands/{self.counter:04d}-{label}"
        argv = self.docker + arguments
        started, tick = now(), time.monotonic()
        try:
            result = subprocess.run(argv, env=self.host_env, stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=seconds)
            stdout, stderr, code, expired = result.stdout, result.stderr, result.returncode, False
        except subprocess.TimeoutExpired as error:
            stdout, stderr, code, expired = error.stdout or b"", error.stderr or b"", None, True
        (self.batch / (prefix + ".stdout.log")).write_bytes(stdout)
        (self.batch / (prefix + ".stderr.log")).write_bytes(stderr)
        self.emit(prefix + ".json", {"argv": argv, "started_at": started, "finished_at": now(),
                                   "elapsed_seconds": time.monotonic() - tick, "exit_code": code, "timed_out": expired})
        return {"stdout": stdout, "stderr": stderr, "exit_code": code, "timed_out": expired, "log_ref": prefix}

    def inspect(self, identifier, record):
        result = self.command(["container", "inspect", identifier], label="inspect")
        if result["exit_code"] != 0 or result["timed_out"]:
            raise BuildError("BUILD_CONTAINER_INSPECTION_UNAVAILABLE")
        values = read_json(result["stdout"])
        if type(values) is not list or len(values) != 1:
            raise BuildError("BUILD_CONTAINER_INSPECTION_INVALID")
        return validate_container(values[0], identifier=record["container_id"], name=record["container_name"],
                                  image=self.args.builder_image, labels=record["labels"], source_parent=record["source_parent"],
                                  output=record["output_absolute"], argv=record["entry_argv"])

    def prepare(self):
        exact_root(self.args.root)
        if sys.platform != "linux" or os.geteuid() != 0:
            raise BuildError("BUILD_DESIGNATED_LINUX_OPERATOR_REQUIRED")
        if not IMAGE.fullmatch(self.args.builder_image):
            raise BuildError("BUILD_IMMUTABLE_IMAGE_ID_REQUIRED")
        self.root = ordinary(self.args.root, directory=True)
        if self.root.stat().st_uid != 0 or stat.S_IMODE(self.root.stat().st_mode) & 0o022:
            raise BuildError("BUILD_OPERATOR_ROOT_MUST_NOT_BE_WORKER_WRITABLE")
        for value in (self.args.platform_root, self.args.baseline_path, self.args.manifest, self.args.approval_file):
            beneath(str(value))
        self.freeze = verify_frozen_platform(self.args.platform_root, self.args.baseline_path)
        manifest = ordinary(self.args.manifest, private=True)
        approval = ordinary(self.args.approval_file, private=True)
        self.manifest_raw = manifest.read_bytes()
        self.sources = validate_manifest(read_json(self.manifest_raw))
        self.approval_raw = approval.read_bytes()
        self.approval = read_json(self.approval_raw)
        validate_approval(self.approval, sha(self.manifest_raw))
        for record in self.sources:
            path = ordinary(record["source_archive"])
            if (path.stat().st_uid != 0 or stat.S_IMODE(path.stat().st_mode) & 0o022
                    or not stat.S_IMODE(path.stat().st_mode) & 0o004
                    or stat.S_IMODE(path.parent.stat().st_mode) & 0o005 != 0o005
                    or path.parent.stat().st_uid != 0 or stat.S_IMODE(path.parent.stat().st_mode) & 0o022
                    or path.stat().st_size > MAX_ARCHIVE or sha(path.read_bytes()) != record["sdist_sha256"]
                    or {item.name for item in ordinary(path.parent, directory=True).iterdir()} != {path.name}):
                raise BuildError("BUILD_SOURCE_NOT_FROZEN_SINGLE_FILE_DIRECTORY")
        batches = self.root / "sdist-builds"
        if batches.exists():
            ordinary(batches, directory=True, private=True)
        else:
            batches.mkdir(mode=0o700)
        self.batch = batches / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8])
        self.batch.mkdir(exist_ok=False, mode=0o700)
        (self.batch / "commands").mkdir(mode=0o700)
        self.docker_config = self.batch / "empty-docker-config"
        self.docker_config.mkdir(mode=0o700)
        (self.batch / "docker-home").mkdir(mode=0o700)
        self.host_env = host_environment(self.batch, self.docker_config)
        ordinary("/usr/bin/docker")
        if not stat.S_ISSOCK(Path("/run/docker.sock").stat().st_mode):
            raise BuildError("BUILD_LOCAL_DOCKER_SOCKET_REQUIRED")
        self.docker = ["/usr/bin/docker", "--host", "unix:///run/docker.sock", "--config", str(self.docker_config)]
        (self.batch / "approval.snapshot.json").write_bytes(self.approval_raw)
        (self.batch / "manifest.snapshot.json").write_bytes(self.manifest_raw)
        (self.batch / "operator.executed.py").write_bytes(Path(__file__).read_bytes())
        self.emit("plan.json", {"schema": "d4-locked-five-build-plan/v1", "sources": self.sources,
            "builder_image_digest": self.args.builder_image, "tools": TOOLS, "source_date_epoch": SOURCE_DATE_EPOCH,
            "gate_sha256": sha(GATE.encode("utf-8")), "frozen_platform": self.freeze,
            "builds_per_package": 2, "timeout_seconds": BUILD_SECONDS, "host_environment": self.host_env})
        result = self.command(["image", "inspect", self.args.builder_image], label="image-inspect")
        images = read_json(result["stdout"]) if result["exit_code"] == 0 else []
        if type(images) is not list or len(images) != 1 or images[0].get("Id") != self.args.builder_image:
            raise BuildError("BUILD_PREPARED_IMAGE_NOT_AVAILABLE_NO_PULL_ALLOWED")
        self.emit("builder-image.inspect.json", images[0])

    def trial(self, package, number):
        package_name = package["name"] + "-" + package["version"]
        folder = self.batch / package_name / ("trial-" + str(number))
        folder.mkdir(parents=True, exist_ok=False, mode=0o700)
        output = folder / "run-work"
        output.mkdir(mode=0o700)
        for directory in (output, *[output / name for name in ("tmp", "home", "cache", "wheels")]):
            if directory != output:
                directory.mkdir(mode=0o700)
            os.chown(directory, 10001, 10001)
        name = "d4-sdist-" + uuid4().hex
        labels = {"d4.operator.batch": self.batch.name, "d4.operator.trial": name,
                  "d4.operator.sdist": package["sdist_sha256"]}
        source = Path(package["source_archive"])
        record = {"name": package["name"], "version": package["version"], "trial": number,
                  "container_name": name, "container_id": None, "labels": labels, "started_at": now(),
                  "container_create_attempts": 0, "container_start_attempts": 0, "cleanup": {"confirmed": False},
                  "host_process_identity": None, "output": str(output.relative_to(self.batch))}
        record.update(source_parent=str(source.parent), output_absolute=str(output),
                      entry_argv=["-I", "-B", "-c", GATE, "/inputs/sdist/" + source.name, package["sdist_sha256"]])
        self.trials.append(record)
        create = ["container", "create", "--pull=never", "--restart=no", "--name", name, "--user", "10001:10001", "--read-only",
                  "--network", "none", "--ipc", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                  "--pids-limit", "64", "--memory", "512m", "--memory-swap", "512m", "--cpus", "1",
                  "--workdir", "/run-work", "--mount", "type=bind,src=" + str(source.parent) + ",dst=/inputs/sdist,readonly,bind-propagation=rprivate",
                  "--mount", "type=bind,src=" + str(output) + ",dst=/run-work,bind-propagation=rprivate"]
        for key, value in labels.items():
            create += ["--label", key + "=" + value]
        for key, value in {"HOME": "/run-work/home", "TMPDIR": "/run-work/tmp", "SOURCE_DATE_EPOCH": str(SOURCE_DATE_EPOCH),
                           "PYTHONHASHSEED": "0", "TZ": "UTC", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}.items():
            create += ["--env", key + "=" + value]
        create += ["--entrypoint", "/usr/local/bin/python3.12", self.args.builder_image, "-I", "-B", "-c", GATE,
                   "/inputs/sdist/" + source.name, package["sdist_sha256"]]
        record["create_argv"] = self.docker + create
        try:
            record["container_create_attempts"] = 1
            created = self.command(create, label="create")
            identifier = created["stdout"].decode("ascii", errors="strict").strip()
            if created["timed_out"] or created["exit_code"] != 0 or not CONTAINER_ID.fullmatch(identifier):
                raise BuildError("BUILD_CREATE_OUTCOME_UNRESOLVED_NO_RETRY")
            record["container_id"] = identifier
            initial = self.inspect(identifier, record)
            record["created"] = initial["Created"]
            record["initial_inspect"] = initial
            self.counter += 1
            prefix = f"commands/{self.counter:04d}-start"
            argv = self.docker + ["container", "start", "--attach", identifier]
            record["start_argv"], record["start_log_ref"] = argv, prefix
            record["container_start_attempts"] = 1
            began, tick = now(), time.monotonic()
            with (self.batch / (prefix + ".stdout.log")).open("xb") as stdout, (self.batch / (prefix + ".stderr.log")).open("xb") as stderr:
                process = subprocess.Popen(argv, env=self.host_env, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr)
                expired = False
                try:
                    while process.poll() is None:
                        inspected = self.inspect(identifier, record)
                        if inspected["State"].get("Running"):
                            identity = proc_identity(inspected["State"].get("Pid"))
                            if identity is not None:
                                previous = record["host_process_identity"]
                                if previous is not None and (identity["pid"], identity["start_ticks"]) != (previous["pid"], previous["start_ticks"]):
                                    raise BuildError("BUILD_ORIGINAL_PROCESS_IDENTITY_CHANGED")
                                record["host_process_identity"] = identity
                        if time.monotonic() - tick > BUILD_SECONDS:
                            expired = True
                            break
                        time.sleep(.1)
                finally:
                    if process.poll() is None:
                        process.kill()
                    process.wait(timeout=5)
                    self.emit(prefix + ".json", {"argv": argv, "started_at": began, "finished_at": now(),
                                               "elapsed_seconds": time.monotonic() - tick, "exit_code": process.returncode, "timed_out": expired})
            record["client_exit_code"], record["timed_out"] = process.returncode, expired
            inspected = self.inspect(identifier, record)
            record["container_exit_code"] = inspected["State"].get("ExitCode")
            if expired or inspected["State"].get("Running") or process.returncode != 0 or record["container_exit_code"] != 0:
                raise BuildError("BUILD_DID_NOT_EXIT_SUCCESSFULLY")
        finally:
            if record["container_id"] is not None:
                try:
                    inspected = self.inspect(record["container_id"], record)
                    if inspected["State"].get("Running"):
                        record["stop_request"] = self.command(["container", "stop", "--time", "5", record["container_id"]], seconds=STOP_SECONDS, label="stop")["log_ref"]
                        inspected = self.inspect(record["container_id"], record)
                    record["final_inspect"] = inspected
                    record["cleanup"] = stopped_fact(inspected, record["host_process_identity"])
                except Exception as error:
                    record["cleanup"] = {"confirmed": False, "error": str(error), "responsibility_retained": True}
            record["finished_at"] = now()
            self.emit(package_name + "/trial-" + str(number) + "/result.json", record)
        if record["cleanup"]["confirmed"] is not True:
            raise BuildError("BUILD_STOP_NOT_CONFIRMED")
        stdout = (self.batch / (record["start_log_ref"] + ".stdout.log")).read_bytes()
        first_line = stdout.splitlines()[0] if stdout.splitlines() else b""
        if not first_line.startswith(b"D4_BUILD_GATE="):
            raise BuildError("BUILD_TRUSTED_TOOLS_GATE_NOT_RECORDED")
        gate = read_json(first_line[len(b"D4_BUILD_GATE="):])
        if gate.get("tools") != TOOLS or gate.get("sdist_sha256") != package["sdist_sha256"] or gate.get("source_date_epoch") != SOURCE_DATE_EPOCH:
            raise BuildError("BUILD_TRUSTED_TOOLS_GATE_MISMATCH")
        wheels = list(ordinary(output / "wheels", directory=True).iterdir())
        if len(wheels) != 1:
            raise BuildError("BUILD_EXACTLY_ONE_WHEEL_REQUIRED")
        result = inspect_wheel(wheels[0], package["name"], package["version"])
        if sha(source.read_bytes()) != package["sdist_sha256"]:
            raise BuildError("BUILD_ORIGINAL_SDIST_CHANGED")
        result.update(path=str(wheels[0].relative_to(self.batch)), build_log_ref=record["start_log_ref"], gate=gate)
        self.emit(package_name + "/trial-" + str(number) + "/wheel-verification.json", result)
        return result

    def execute(self):
        error, successful = None, False
        began, tick = now(), time.monotonic()
        try:
            self.prepare()
            for package in self.sources:
                first, second = self.trial(package, 1), self.trial(package, 2)
                if first["filename"] != second["filename"] or first["sha256"] != second["sha256"]:
                    raise BuildError("BUILD_REPEAT_WHEEL_BYTES_DIFFER")
                self.completed.append({"name": package["name"], "version": package["version"], "source": "locally-built from sdist",
                    "builder_image_digest": self.args.builder_image, "sdist_sha256": package["sdist_sha256"],
                    "wheel_sha256": first["sha256"], "wheel_path": str(self.batch / first["path"]), "source_date_epoch": SOURCE_DATE_EPOCH,
                    "tools": TOOLS, "build_log_refs": [first["build_log_ref"], second["build_log_ref"]], "repeated_bytes_identical": True})
            if verify_frozen_platform(self.args.platform_root, self.args.baseline_path) != self.freeze:
                raise BuildError("BUILD_PLATFORM_OR_BASELINE_CHANGED")
            successful = len(self.completed) == len(ALLOWLIST) and all(item["cleanup"]["confirmed"] for item in self.trials)
            if not successful:
                raise BuildError("BUILD_FINITE_BATCH_INCOMPLETE")
        except Exception as caught:
            error = {"type": type(caught).__name__, "code": str(caught)}
        finally:
            if self.batch is not None:
                if hasattr(self, "freeze"):
                    try:
                        if verify_frozen_platform(self.args.platform_root, self.args.baseline_path) != self.freeze:
                            raise BuildError("BUILD_PLATFORM_OR_BASELINE_CHANGED")
                    except Exception as caught:
                        successful = False
                        error = error or {"type": type(caught).__name__, "code": str(caught)}
                if successful and error is None:
                    self.emit("environment-baseline.json", {"schema": "d4-locally-built-environment-baseline/v1", "generated_at": now(),
                        "platform_baseline_sha256": self.freeze["baseline_sha256"], "approval_sha256": sha(self.approval_raw),
                        "choice_doc_sha256": self.approval["choice_doc_sha256"], "manifest_sha256": sha(self.manifest_raw),
                        "locally_built": self.completed, "containers_retained_stopped": True,
                        "upstream_wheels": "registered separately; these are local products"})
                result = {"schema": "d4-locked-five-build-result/v1", "started_at": began, "finished_at": now(),
                    "elapsed_seconds": time.monotonic() - tick, "successful": successful and error is None,
                    "trials": self.trials, "verified_pairs": self.completed, "error": error,
                    "cleanup": {"confirmed": all(item["cleanup"].get("confirmed") is True for item in self.trials),
                                "containers_retained": True, "only_batch_owned_containers_may_be_stopped": True},
                    "project_executions": 0, "network_access_inside_builds": False}
                self.emit("result.json", result)
                print(json.dumps({"result": str(self.batch / "result.json"), "successful": result["successful"], "error": error}))
            else:
                print(json.dumps({"successful": False, "error": error, "container_create_attempts": 0}))
        return 0 if successful and error is None else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("root", "platform-root", "baseline-path", "builder-image", "manifest", "approval-file"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args(argv)
    if not args.execute:
        print(json.dumps({"action": "prepare-only", "read_files": False, "written_files": False, "network_requests": 0,
                          "container_create_attempts": 0, "source_builds": 0, "project_executions": 0,
                          "required": "Human confirmation of exact five sources, protected approval and manifest, frozen platform, preinstalled fixed builder image."}))
        return 0
    return Operator(args).execute()


if __name__ == "__main__":
    raise SystemExit(main())
