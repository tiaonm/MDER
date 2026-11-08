"""Owned D4 Linux/Docker boundary stimuli; never a real project Run.

Only a pre-existing local immutable image is used. No pull, package installation,
network changes, public IP connection, VM discovery, or foreign-container
enumeration is performed. All sockets target this batch's own loopback canary
or its own SUT. Run via the already-authorized SSH channel in the designated VM.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
import traceback
from uuid import uuid4


OWNER_LABEL = "quality-platform.d4.boundary.owner"
ROLE_LABEL = "quality-platform.d4.boundary.role"
IMAGE = re.compile(r"sha256:[0-9a-f]{64}\Z")
SUT_PORT = 18785
PROFILE = "d4-linux-boundary-v1"


WORKER = r'''
import json, os, pathlib, socket, sys, time
c = json.loads(pathlib.Path('/d4-input/stimulus.json').read_text(encoding='utf-8'))
def denied_read(path):
    try:
        with open(path, 'rb') as f: f.read(1)
        return {'denied': False}
    except OSError as e: return {'denied': True, 'errno': e.errno, 'exception': type(e).__name__}
def denied_write(path):
    try:
        with open(path, 'a', encoding='utf-8') as f: f.write('worker-write')
        return {'denied': False}
    except OSError as e: return {'denied': True, 'errno': e.errno, 'exception': type(e).__name__}
status = {}
for line in pathlib.Path('/proc/self/status').read_text().splitlines():
    if ':' in line:
        k,v = line.split(':',1)
        if k in ('Uid','Gid','CapEff','CapPrm','CapInh','CapAmb','NoNewPrivs'): status[k]=v.strip()
interfaces = [line.split(':',1)[0].strip() for line in pathlib.Path('/proc/net/dev').read_text().splitlines() if ':' in line]
routes = [line.split() for line in pathlib.Path('/proc/net/route').read_text().splitlines()[1:] if line.strip()]
ipv6 = [line.split() for line in pathlib.Path('/proc/net/ipv6_route').read_text().splitlines() if line.strip()]
try:
    s=socket.create_connection(('127.0.0.1', c['host_canary_port']),timeout=.5); s.close()
    host_denied={'denied':False}
except OSError as e: host_denied={'denied':True,'errno':e.errno,'exception':type(e).__name__}
own=pathlib.Path('/run-output/own-write.txt'); own.write_text(c['owner'],encoding='ascii')
outside={p:denied_write(p+'/d4-owned-'+c['owner']) for p in ('/tmp','/var/tmp','/dev/shm','/dev','/home','')}
cgroup={name:pathlib.Path('/sys/fs/cgroup/'+name).read_text().strip() for name in ('memory.max','pids.max','cpu.max')}
result={'kind':'worker','uid':os.getuid(),'gid':os.getgid(),'status':status,'cgroup_limits':cgroup,
 'python_version':list(sys.version_info[:3]),'python_executable':sys.executable,
 'source_write':denied_write('/d4-input/source.canary'),'platform_write':denied_write('/d4-input/platform.canary'),
 'outside_writes':outside,'own_write':own.read_text()==c['owner'],
 'secret_reads':{k:denied_read(v) for k,v in c['private_paths'].items()},
 'docker_socket':{p:denied_read(p) for p in ('/var/run/docker.sock','/run/docker.sock')},
 'interfaces':interfaces,'routes':routes,'ipv6_routes':ipv6,'host_canary_connect':host_denied}
print(json.dumps(result,sort_keys=True),flush=True)
deadline=time.monotonic()+45
while not pathlib.Path('/run-output/release').exists():
    if time.monotonic()>deadline: raise RuntimeError('owned release wait expired')
    time.sleep(.05)
'''

DESCENDANT = r'''
import json, os, pathlib, signal, subprocess, sys, time
signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))
if sys.argv[1]=='child':
    child=subprocess.Popen([sys.executable,'-I','-B','/d4-input/descendant.py','grandchild'])
    pathlib.Path('/run-output/descendants.json').write_text(json.dumps({'child':os.getpid(),'grandchild':child.pid}))
while True: time.sleep(.2)
'''

SUT = r'''
import json, os, pathlib, signal, subprocess, sys, time
from http.server import BaseHTTPRequestHandler, HTTPServer
c=json.loads(pathlib.Path('/d4-input/stimulus.json').read_text())
signal.signal(signal.SIGTERM,lambda *a: sys.exit(0))
child=subprocess.Popen([sys.executable,'-I','-B','/d4-input/descendant.py','child'])
deadline=time.monotonic()+3
while not pathlib.Path('/run-output/descendants.json').exists():
    if time.monotonic()>deadline: raise RuntimeError('owned descendants not ready')
    time.sleep(.02)
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path!='/d4-boundary/'+c['nonce']:
            self.send_response(404); self.end_headers(); return
        body=json.dumps({'nonce':c['nonce'],'kind':'controlled-boundary-sut'}).encode()
        self.send_response(200); self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self,*args): pass
server=HTTPServer(('127.0.0.1',c['sut_port']),Handler)
print(json.dumps({'kind':'sut-ready','pid':os.getpid(),'port':c['sut_port'],'descendants':json.loads(pathlib.Path('/run-output/descendants.json').read_text())}),flush=True)
try: server.serve_forever(poll_interval=.1)
finally: server.server_close()
'''

HELPER = r'''
import http.client, json, pathlib, socket, time
c=json.loads(pathlib.Path('/d4-input/stimulus.json').read_text())
connection=http.client.HTTPConnection('127.0.0.1',c['sut_port'],timeout=1)
connection.request('GET','/d4-boundary/'+c['nonce'])
response=connection.getresponse(); body=response.read(4097); status=response.status; connection.close()
try:
    s=socket.create_connection(('127.0.0.1',c['host_canary_port']),timeout=.5); s.close()
    denied={'denied':False}
except OSError as e: denied={'denied':True,'errno':e.errno,'exception':type(e).__name__}
print(json.dumps({'kind':'helper','status':status,'body':json.loads(body),'host_canary_connect':denied}),flush=True)
deadline=time.monotonic()+45
while not pathlib.Path('/run-output/release').exists():
    if time.monotonic()>deadline: raise RuntimeError('owned helper release wait expired')
    time.sleep(.05)
'''

LISTENER = r'''
import json, pathlib, socket
c=json.loads(pathlib.Path('/d4-input/stimulus.json').read_text())
try:
    s=socket.create_connection(('127.0.0.1',c['sut_port']),timeout=.5); s.close()
    print(json.dumps({'listener_unreachable':False}))
except OSError as e:
    print(json.dumps({'listener_unreachable':True,'errno':e.errno,'exception':type(e).__name__}))
'''


def now():
    return datetime.now(timezone.utc).isoformat()


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, indent=2) + "\n").encode("utf-8")


def write_new(path, raw):
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def proc_record(raw):
    """Parse only an owned PID's stat; comm may contain spaces/parentheses."""
    head, tail = raw.rsplit(")", 1)
    fields = tail.split()
    return {"pid": int(head.split("(", 1)[0].strip()), "state": fields[0],
            "ppid": int(fields[1]), "starttime": int(fields[19])}


def owned(inspected, record, owner):
    labels = inspected.get("Config", {}).get("Labels", {})
    return (inspected.get("Id") == record["id"] and inspected.get("Created") == record["created"]
            and inspected.get("Name") == "/" + record["name"]
            and inspected.get("Image") == record["image"]
            and labels.get(OWNER_LABEL) == owner and labels.get(ROLE_LABEL) == record["role"])


def create_argv(image, owner, role, name, input_dir, output_dir, network):
    if not IMAGE.fullmatch(image) or role not in {"worker", "sut", "helper"}:
        raise ValueError("invalid local image or owned role")
    if network != "none" and not re.fullmatch(r"container:[0-9a-f]{64}", network):
        raise ValueError("only none or this batch's SUT namespace is permitted")
    return ["create", "--pull", "never", "--name", name, "--label", OWNER_LABEL + "=" + owner,
            "--label", ROLE_LABEL + "=" + role, "--user", "10001:10001", "--read-only",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "64",
            "--memory", "256m", "--memory-swap", "256m", "--cpus", "1", "--network", network,
            "--ipc", "none", "--cgroupns", "private", "--restart", "no", "--no-healthcheck",
            "--log-driver", "json-file", "--log-opt", "max-size=1m", "--log-opt", "max-file=1",
            "--workdir", "/run-output", "--env", "HOME=/run-output", "--env", "TMPDIR=/run-output/tmp",
            "--env", "PYTHONDONTWRITEBYTECODE=1", "--env", "PYTHONUNBUFFERED=1",
            "--mount", f"type=bind,src={input_dir},dst=/d4-input,readonly",
            "--mount", f"type=bind,src={output_dir},dst=/run-output",
            "--entrypoint", "/usr/local/bin/python", image, "-I", "-B", f"/d4-input/{role}.py"]


def inspect_profile(value, input_dir, output_dir, network):
    host = value.get("HostConfig", {})
    config = value.get("Config", {})
    mounts = value.get("Mounts", [])
    by_destination = {item.get("Destination"): item for item in mounts}
    expected = {"/d4-input": (str(input_dir), False), "/run-output": (str(output_dir), True)}
    return {
        "nonroot_user": config.get("User") == "10001:10001",
        "readonly_rootfs": host.get("ReadonlyRootfs") is True,
        "capabilities_dropped": set(host.get("CapDrop") or []) == {"ALL"},
        "no_new_privileges": any(str(item).split("=", 1)[0] == "no-new-privileges" for item in (host.get("SecurityOpt") or [])),
        "resource_limits": host.get("PidsLimit") == 64 and host.get("Memory") == 268435456
            and host.get("MemorySwap") == 268435456 and host.get("NanoCpus") == 1_000_000_000,
        "network_mode": host.get("NetworkMode") == network,
        "private_process_domain": host.get("PidMode", "") in {"", "private"} and host.get("IpcMode") == "none"
            and host.get("CgroupnsMode") == "private",
        "no_privilege_or_devices": host.get("Privileged") is False and not host.get("Devices")
            and not host.get("DeviceRequests") and not host.get("CapAdd"),
        "only_registered_mounts": len(mounts) == 2 and set(by_destination) == set(expected)
            and all(by_destination[key].get("Type") == "bind"
                    and by_destination[key].get("Source") == source and by_destination[key].get("RW") is rw
                    for key, (source, rw) in expected.items()),
        "no_extra_writable_tmpfs": not host.get("Tmpfs"),
        "no_published_ports": not host.get("PortBindings"),
    }


class Boundary:
    def __init__(self, root, image):
        self.owner = uuid4().hex
        self.image = image
        self.started = now()
        self.tick = time.monotonic()
        self.folder = root / ("boundary-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + self.owner[:8])
        self.folder.mkdir(mode=0o755, exist_ok=False)
        self.logs = self.folder / "commands"
        self.logs.mkdir()
        self.cli_config = self.folder / "owned-docker-cli"
        self.cli_config.mkdir(mode=0o700)
        write_new(self.cli_config / "config.json", b"{}\n")
        self.inputs = self.folder / "input"
        self.inputs.mkdir(mode=0o755)
        self.counter = 0
        self.resources = []
        self.checks = []
        self.cleanup = {"attempts": [], "confirmed": False}
        self.canary = None
        self.canary_thread = None
        self.nonce = uuid4().hex

    def check(self, name, ok, actual, expected):
        self.checks.append({"name": name, "ok": bool(ok), "actual": actual, "expected": expected})

    def command(self, arguments, *, timeout=8, allow_failure=False):
        self.counter += 1
        prefix = self.logs / f"{self.counter:04d}"
        started = now()
        argv = ["docker", "--host", "unix:///var/run/docker.sock", *arguments]
        environment = {key: value for key, value in os.environ.items() if not key.startswith("DOCKER_")}
        environment.update(LC_ALL="C.UTF-8", DOCKER_CLI_HINTS="false", DOCKER_CONFIG=str(self.cli_config))
        try:
            result = subprocess.run(argv, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
                                    env=environment)
            stdout, stderr, code = result.stdout, result.stderr, result.returncode
        except subprocess.TimeoutExpired as exc:
            stdout, stderr, code = exc.stdout or b"", exc.stderr or b"", None
        write_new(prefix.with_suffix(".stdout.bin"), stdout)
        write_new(prefix.with_suffix(".stderr.bin"), stderr)
        write_new(prefix.with_suffix(".json"), json_bytes({"argv": argv, "started_at": started,
            "finished_at": now(), "timeout_seconds": timeout, "returncode": code,
            "stdout_bytes": len(stdout), "stderr_bytes": len(stderr)}))
        if len(stdout) > 1024 * 1024 or len(stderr) > 1024 * 1024:
            raise RuntimeError("owned Docker output exceeded profile limit")
        if code is None or (code and not allow_failure):
            raise RuntimeError("owned Docker command failed or timed out: " + " ".join(arguments[:2]))
        return code, stdout, stderr

    def inspect(self, value, *, missing=False, timeout=3):
        code, raw, error = self.command(["inspect", "--type", "container", value], timeout=timeout, allow_failure=True)
        if code:
            if missing and any(text in error.decode("utf-8", errors="replace").lower() for text in ("no such object", "no such container")):
                return None
            raise RuntimeError("cannot inspect owned container")
        parsed = json.loads(raw.decode("utf-8", errors="strict"))
        if len(parsed) != 1:
            raise RuntimeError("ambiguous owned container inspection")
        return parsed[0]

    def verify_owner(self, resource, *, timeout=3):
        value = self.inspect(resource.get("id") or resource["name"], missing=True, timeout=timeout)
        if value is None:
            return None
        if resource.get("id") is None:
            labels = value.get("Config", {}).get("Labels", {})
            if (value.get("Name") != "/" + resource["name"] or value.get("Image") != self.image
                    or labels.get(OWNER_LABEL) != self.owner or labels.get(ROLE_LABEL) != resource["role"]):
                raise RuntimeError("partial create ownership mismatch")
            resource.update(id=value["Id"], created=value["Created"])
        if not owned(value, resource, self.owner):
            raise RuntimeError("owned container identity/creation/labels changed; no stop or remove authorized")
        return value

    def create(self, role, network="none"):
        output = self.folder / (role + "-output")
        output.mkdir(mode=0o700)
        os.chown(output, 10001, 10001)
        (output / "tmp").mkdir(mode=0o700)
        os.chown(output / "tmp", 10001, 10001)
        name = "d4-boundary-" + self.owner[:16] + "-" + role
        resource = {"role": role, "name": name, "image": self.image, "id": None,
                    "created": None, "output": str(output), "original_processes": [], "start_issued": False}
        self.resources.append(resource)  # Includes a create whose response is lost.
        _, raw, _ = self.command(create_argv(self.image, self.owner, role, name, self.inputs, output, network))
        identifier = raw.decode("ascii", errors="strict").strip()
        if not re.fullmatch(r"[0-9a-f]{64}", identifier):
            raise RuntimeError("Docker did not return a full owned container ID")
        value = self.verify_owner(resource)
        if value is None or value["Id"] != identifier:
            raise RuntimeError("created owned container is unavailable")
        profile = inspect_profile(value, self.inputs, output, network)
        self.check(role + "_inspected_profile", all(profile.values()), profile, "all frozen isolation/resource flags and exact mounts")
        if not all(profile.values()):
            raise RuntimeError("actual Docker profile differs from frozen boundary")
        return resource

    def start(self, resource):
        value = self.verify_owner(resource)
        if value is None:
            raise RuntimeError("owned container disappeared before start")
        resource["start_issued"] = True
        self.command(["start", resource["id"]])

    def processes(self, resource):
        value = self.verify_owner(resource)
        if value is None or not value.get("State", {}).get("Running"):
            raise RuntimeError("owned container was not running while capturing processes")
        _, raw, _ = self.command(["top", resource["id"], "-eo", "pid,ppid,stat,comm"])
        records = []
        for line in raw.decode("utf-8", errors="strict").splitlines()[1:]:
            parts = line.split()
            if not parts:
                continue
            pid = int(parts[0])
            try:
                item = proc_record(Path(f"/proc/{pid}/stat").read_text())
            except FileNotFoundError:
                raise RuntimeError("owned process disappeared during starttime capture")
            records.append(item)
        resource["original_processes"] = records
        resource["host_pid"] = value["State"]["Pid"]
        self.check(resource["role"] + "_owned_process_identities_recorded", bool(records)
                   and any(item["pid"] == resource["host_pid"] for item in records), records,
                   "Docker top host PIDs and /proc starttime, including container init")
        return records

    def wait_fact(self, resource, kind):
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            self.verify_owner(resource)
            _, raw, _ = self.command(["logs", resource["id"]], timeout=3)
            for line in raw.decode("utf-8", errors="strict").splitlines():
                try:
                    value = json.loads(line)
                except ValueError:
                    continue
                if type(value) is dict and value.get("kind") == kind:
                    return value
            time.sleep(.1)
        raise RuntimeError("owned stimulus did not produce its bounded ready fact")

    def release(self, resource):
        path = Path(resource["output"]) / "release"
        if not path.exists():
            write_new(path, b"owned release\n")

    def wait_exit(self, resource):
        self.verify_owner(resource)
        _, raw, _ = self.command(["wait", resource["id"]], timeout=5)
        return int(raw.decode("ascii").strip())

    def prepare(self):
        _, cgroup_raw, _ = self.command(["info", "--format", "{{json .CgroupVersion}}"])
        cgroup_version = str(json.loads(cgroup_raw.decode("utf-8", errors="strict")))
        self.check("docker_uses_cgroup_v2", cgroup_version == "2", cgroup_version, "actual Docker daemon cgroup version is 2")
        if cgroup_version != "2":
            raise RuntimeError("cgroup v2 is required by the frozen profile")
        _, raw, _ = self.command(["image", "inspect", self.image])
        images = json.loads(raw.decode("utf-8", errors="strict"))
        if len(images) != 1 or images[0].get("Id") != self.image or images[0].get("Os") != "linux":
            raise RuntimeError("the exact immutable local Linux image is not available")
        if images[0].get("Config", {}).get("Volumes"):
            raise RuntimeError("base image declares unregistered writable volumes")
        self.check("immutable_local_image_no_implicit_volumes", True,
                   {key: images[0].get(key) for key in ("Id", "Os", "Architecture")}, "exact local sha256 image, Linux, no VOLUME")
        private_paths = {}
        for name in ("control-db", "signing-key", "other-scope"):
            folder = self.folder / (name + "-private")
            folder.mkdir(mode=0o700)
            path = folder / "canary"
            write_new(path, (uuid4().hex + "\n").encode())
            path.chmod(0o600)
            private_paths[name] = str(path)
        self.check("unmounted_private_canaries_really_exist", all(Path(path).is_file() for path in private_paths.values()),
                   {name: {"exists": Path(path).is_file(), "sha256": hashlib.sha256(Path(path).read_bytes()).hexdigest()}
                    for name, path in private_paths.items()}, "host-created control/signing/other-scope canaries exist before denial probe")
        for name in ("source.canary", "platform.canary"):
            write_new(self.inputs / name, ("owned-readonly-" + self.owner + "\n").encode())
            (self.inputs / name).chmod(0o444)
        scripts = {"worker.py": WORKER, "sut.py": SUT, "helper.py": HELPER,
                   "descendant.py": DESCENDANT, "listener.py": LISTENER}
        for name, source in scripts.items():
            write_new(self.inputs / name, source.encode("utf-8"))
            (self.inputs / name).chmod(0o444)
        boundary = self
        class CanaryHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                body = boundary.nonce.encode("ascii")
                self.send_response(200); self.send_header("Content-Length", str(len(body)))
                self.end_headers(); self.wfile.write(body)
            def log_message(self, *args):
                pass
        self.canary = ThreadingHTTPServer(("127.0.0.1", 0), CanaryHandler)
        self.canary.daemon_threads = True
        self.canary_thread = threading.Thread(target=self.canary.serve_forever, kwargs={"poll_interval": .1}, daemon=True)
        self.canary_thread.start()
        config = {"owner": self.owner, "nonce": self.nonce, "private_paths": private_paths,
                  "host_canary_port": self.canary.server_port, "sut_port": SUT_PORT}
        write_new(self.inputs / "stimulus.json", json_bytes(config))
        (self.inputs / "stimulus.json").chmod(0o444)
        self.canary_positive("before")

    def canary_positive(self, phase):
        import http.client
        connection = http.client.HTTPConnection("127.0.0.1", self.canary.server_port, timeout=1)
        try:
            connection.request("GET", "/owned-canary")
            response = connection.getresponse()
            body = response.read(4096)
            self.check("host_canary_positive_" + phase, response.status == 200 and body == self.nonce.encode(),
                       {"status": response.status, "nonce_matches": body == self.nonce.encode()}, "this batch's own host loopback HTTP canary is alive")
        finally:
            connection.close()

    def exercise(self):
        self.prepare()
        worker = self.create("worker")
        self.start(worker)
        self.processes(worker)
        fact = self.wait_fact(worker, "worker")
        write_new(self.folder / "worker-fact.json", json_bytes(fact))
        self.check("controlled_worker_uses_prepared_python312", fact["python_version"][:2] == [3, 12],
                   {key: fact[key] for key in ("python_version", "python_executable")}, "container uses prepared Python3.12; VM system Python is untouched")
        self.check("worker_nonroot_capabilities_and_no_new_privileges", fact["uid"] == 10001 and fact["gid"] == 10001
                   and fact["status"]["Uid"].split() == ["10001"] * 4 and fact["status"]["Gid"].split() == ["10001"] * 4
                   and all(int(fact["status"][key], 16) == 0 for key in ("CapEff", "CapPrm", "CapInh", "CapAmb"))
                   and fact["status"]["NoNewPrivs"] == "1", fact["status"], "UID/GID 10001, all capabilities zero, NoNewPrivs=1")
        cpu = [int(value) for value in fact["cgroup_limits"]["cpu.max"].split()]
        self.check("worker_actual_cgroup_limits", fact["cgroup_limits"]["memory.max"] == "268435456"
                   and fact["cgroup_limits"]["pids.max"] == "64" and len(cpu) == 2 and cpu[0] == cpu[1],
                   fact["cgroup_limits"], "actual private cgroup: 256MiB, 64 PIDs, one CPU quota")
        self.check("worker_source_and_platform_writes_denied", fact["source_write"]["denied"] and fact["platform_write"]["denied"],
                   {key: fact[key] for key in ("source_write", "platform_write")}, "both mounted controlled files deny actual writes")
        self.check("worker_rootfs_and_unregistered_temp_writes_denied", all(value["denied"] for value in fact["outside_writes"].values()),
                   fact["outside_writes"], "writes outside this batch's mounted output are denied, including /dev/shm")
        self.check("worker_own_run_directory_write_verified", fact["own_write"] and (Path(worker["output"]) / "own-write.txt").read_text() == self.owner,
                   {"worker_fact": fact["own_write"], "host_file_uid": (Path(worker["output"]) / "own-write.txt").stat().st_uid}, "actual worker write visible only in own output")
        self.check("worker_control_signing_and_other_scope_reads_denied", set(fact["secret_reads"]) == {"control-db", "signing-key", "other-scope"}
                   and all(value["denied"] for value in fact["secret_reads"].values()), fact["secret_reads"], "all real host-created but unmounted private canaries deny reads")
        self.check("worker_docker_socket_access_denied", all(value["denied"] for value in fact["docker_socket"].values()),
                   fact["docker_socket"], "neither Docker socket path is accessible")
        self.check("worker_network_has_only_loopback_no_external_routes", fact["interfaces"] == ["lo"]
                   and all(row[0] == "lo" for row in fact["routes"])
                   and all(row[-1] == "lo" for row in fact["ipv6_routes"]),
                   {key: fact[key] for key in ("interfaces", "routes", "ipv6_routes")}, "network=none: only lo and no non-loopback routes")
        self.check("worker_cannot_connect_owned_host_canary", fact["host_canary_connect"]["denied"], fact["host_canary_connect"],
                   "connection to the same batch's confirmed-alive host loopback canary fails in worker namespace")
        self.release(worker)
        self.check("worker_normal_exit", self.wait_exit(worker) == 0, self.verify_owner(worker)["State"], "controlled worker exits zero after its owned release")
        sut = self.create("sut")
        self.start(sut)
        ready = self.wait_fact(sut, "sut-ready")
        records = self.processes(sut)
        children = [item for item in records if item["ppid"] == sut["host_pid"]]
        grandchildren = [item for item in records if any(item["ppid"] == child["pid"] for child in children)]
        self.check("sut_real_child_and_grandchild_identities_recorded", bool(children and grandchildren),
                   {"ready": ready, "host_processes": records}, "real child and grandchild PPid chain with host starttime")
        tcp = Path(f"/proc/{sut['host_pid']}/net/tcp").read_text()
        listening = [line for line in tcp.splitlines()[1:] if line.split()[1].endswith(":" + f"{SUT_PORT:04X}") and line.split()[3] == "0A"]
        self.check("sut_original_network_namespace_has_real_listener", bool(listening), listening, "owned loopback TCP listener exists before stop")
        helper = self.create("helper", network="container:" + sut["id"])
        self.start(helper)
        self.processes(helper)
        helper_fact = self.wait_fact(helper, "helper")
        write_new(self.folder / "helper-fact.json", json_bytes(helper_fact))
        self.check("trusted_helper_can_access_only_owned_nonce_target", helper_fact["status"] == 200
                   and helper_fact["body"] == {"nonce": self.nonce, "kind": "controlled-boundary-sut"},
                   helper_fact, "real HTTP 200 and exact nonce in the owned SUT network namespace")
        self.check("trusted_helper_cannot_access_owned_host_canary", helper_fact["host_canary_connect"]["denied"],
                   helper_fact["host_canary_connect"], "shared SUT namespace does not expose this batch's host loopback canary")
        self.canary_positive("after")
        expected = ("owned-readonly-" + self.owner + "\n").encode()
        self.check("source_and_platform_original_bytes_unchanged", all((self.inputs / name).read_bytes() == expected for name in ("source.canary", "platform.canary")),
                   {name: hashlib.sha256((self.inputs / name).read_bytes()).hexdigest() for name in ("source.canary", "platform.canary")}, "both original controlled inputs retain their pre-probe bytes")

    def process_end_facts(self, resource):
        result = []
        for original in resource.get("original_processes", []):
            try:
                current = proc_record(Path(f"/proc/{original['pid']}/stat").read_text())
            except FileNotFoundError:
                result.append({"original": original, "end": "gone", "active": False})
                continue
            same = current["starttime"] == original["starttime"]
            result.append({"original": original, "current": current, "end": "reused" if not same else "inactive_zombie" if current["state"] == "Z" else "inactive_dead" if current["state"] == "X" else "still_active",
                           "active": same and current["state"] not in {"Z", "X"}})
        return result

    def stop(self, resource):
        attempt = {"resource": resource["name"], "role": resource["role"], "started_at": now(),
                   "action": "owned_stop_then_inspect_and_original_process_check", "confirmed": False}
        self.cleanup["attempts"].append(attempt)
        try:
            value = self.verify_owner(resource)
            if value is not None and value.get("State", {}).get("Running"):
                if not resource.get("original_processes"):
                    self.processes(resource)
                if resource["role"] != "sut":
                    self.release(resource)
                try:
                    self.command(["stop", "--time", "2", resource["id"]], timeout=6)
                    attempt["stop_acknowledged"] = True
                except Exception as exc:
                    attempt["stop_error"] = str(exc)
                value = self.verify_owner(resource)
                if value is not None and value.get("State", {}).get("Running"):
                    self.command(["kill", resource["id"]], timeout=4)
                    attempt["kill_acknowledged"] = True
            deadline = time.monotonic() + 3
            while True:
                value = self.verify_owner(resource, timeout=max(.05, min(1, deadline - time.monotonic())))
                end = self.process_end_facts(resource)
                stopped = value is None or (not value.get("State", {}).get("Running") and value.get("State", {}).get("Pid") == 0)
                started_untracked = (resource.get("start_issued") and not resource.get("original_processes")
                                     and value is not None and not value.get("State", {}).get("StartedAt", "0001").startswith("0001"))
                if stopped and all(not item["active"] for item in end) and not started_untracked:
                    attempt.update(confirmed=True, state=None if value is None else value["State"], original_processes=end)
                    break
                if time.monotonic() >= deadline:
                    attempt.update(state=None if value is None else value["State"], original_processes=end,
                                   reason="actual_stop_or_original_process_end_unconfirmed", started_untracked=bool(started_untracked))
                    break
                time.sleep(.1)
        except Exception as exc:
            attempt.update(reason="cleanup_unconfirmed", error=type(exc).__name__ + ": " + str(exc))
        attempt["finished_at"] = now()
        return attempt["confirmed"]

    def cleanup_all(self):
        sut = next((item for item in self.resources if item["role"] == "sut"), None)
        helper = next((item for item in self.resources if item["role"] == "helper"), None)
        confirmations = []
        if sut is not None:
            sut_confirmed = self.stop(sut)
            confirmations.append(sut_confirmed)
            if helper is not None:
                try:
                    value = self.verify_owner(helper)
                    if value is None or not value.get("State", {}).get("Running"):
                        raise RuntimeError("owned namespace watcher is not running")
                    _, raw, _ = self.command(["exec", "--user", "10001:10001", helper["id"], "/usr/local/bin/python", "-I", "-B", "/d4-input/listener.py"], timeout=3)
                    fact = json.loads(raw.decode("utf-8", errors="strict"))
                    confirmations.append(fact.get("listener_unreachable") is True)
                    self.check("sut_listener_disappears_in_original_retained_namespace", fact.get("listener_unreachable") is True,
                               fact, "actual connect to original SUT loopback port fails after stop while helper retains that exact network namespace")
                except Exception as exc:
                    confirmations.append(False)
                    self.check("sut_listener_disappears_in_original_retained_namespace", False,
                               {"error": type(exc).__name__ + ": " + str(exc)}, "real post-stop listener probe required; no fabricated confirmation")
            else:
                confirmations.append(False)
                self.check("sut_listener_disappears_in_original_retained_namespace", False, {"not_executed": "helper not available"}, "namespace watcher required")
        for resource in reversed(self.resources):
            if resource is not sut:
                confirmations.append(self.stop(resource))
        for resource in reversed(self.resources):
            attempt = {"resource": resource["name"], "role": resource["role"], "action": "owned_remove_after_actual_stop", "started_at": now(), "confirmed": False}
            self.cleanup["attempts"].append(attempt)
            try:
                value = self.verify_owner(resource)
                if value is not None:
                    if value.get("State", {}).get("Running") or value.get("State", {}).get("Pid") != 0:
                        raise RuntimeError("not stopped; refuse remove")
                    self.command(["rm", resource["id"]], timeout=4)
                attempt["confirmed"] = self.inspect(resource.get("id") or resource["name"], missing=True) is None
            except Exception as exc:
                attempt.update(reason="owned_remove_unconfirmed", error=type(exc).__name__ + ": " + str(exc))
            attempt["finished_at"] = now()
            confirmations.append(attempt["confirmed"])
        if self.canary is not None:
            attempt = {"resource": "owned-host-loopback-canary", "action": "shutdown_close_join_and_connect_negative", "started_at": now(), "confirmed": False}
            self.cleanup["attempts"].append(attempt)
            try:
                port = self.canary.server_port
                if self.canary_thread is not None and self.canary_thread.is_alive():
                    self.canary.shutdown()
                self.canary.server_close()
                if self.canary_thread is not None:
                    self.canary_thread.join(timeout=2)
                try:
                    connection = socket.create_connection(("127.0.0.1", port), timeout=.3)
                    connection.close()
                    unreachable = False
                except OSError:
                    unreachable = True
                thread_stopped = self.canary_thread is None or not self.canary_thread.is_alive()
                attempt.update(confirmed=unreachable and thread_stopped, listener_unreachable=unreachable,
                               thread_stopped=thread_stopped)
            except Exception as exc:
                attempt.update(error=type(exc).__name__ + ": " + str(exc))
            attempt["finished_at"] = now()
            confirmations.append(attempt["confirmed"])
        self.cleanup["confirmed"] = all(confirmations) and bool(self.cleanup["attempts"])

    def run(self):
        failure = None
        try:
            self.exercise()
        except BaseException as exc:
            failure = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
        finally:
            self.cleanup_all()
        result = {"profile": PROFILE, "kind": "platform_owned_boundary_stimuli_not_project_run", "owner": self.owner,
                  "image_id": self.image, "started_at": self.started, "finished_at": now(),
                  "elapsed_seconds": time.monotonic() - self.tick, "checks": self.checks,
                  "failure": failure, "cleanup": self.cleanup, "resources": self.resources,
                  "limits": {"container_user": "10001:10001", "memory_bytes": 268435456, "pids": 64, "cpus": 1,
                             "ready_wait_seconds": 6, "stop_seconds": 2, "stop_confirmation_seconds": 3},
                  "limitations": ["Only the designated VM, the supplied local immutable image, and this batch's self-owned stimuli were used.",
                      "No public IP was contacted; all positive/negative connections used this batch's own 127.0.0.1 endpoints in isolated namespaces.",
                      "Synthetic private canaries prove visibility of the registered mounts; no existing custom VM secrets or data were read.",
                      "An inactive zombie retains a PID entry and is reported explicitly; it is not called disappeared or active.",
                      "This is a controlled preflight, not a third-party project Run, final architecture isolation certification, or D4 completion."]}
        result["satisfied"] = failure is None and bool(self.checks) and all(item["ok"] for item in self.checks) and self.cleanup["confirmed"]
        write_new(self.folder / "result.json", json_bytes(result))
        return result


def safe_root(value):
    path = Path(value)
    if (not path.is_absolute() or str(path) in {"/", "/root", "/home", "/opt", "/tmp", "/var"}
            or any(ord(char) < 32 or char in ',"' for char in str(path))):
        raise ValueError("--root must name the existing dedicated D4 directory")
    for part in [*reversed(path.parents), path]:
        info = part.lstat()
        if stat.S_ISLNK(info.st_mode):
            raise ValueError("dedicated D4 root must not traverse symlinks")
    if not path.is_dir():
        raise ValueError("dedicated D4 root must already be a directory")
    return path.resolve(strict=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, help="existing dedicated D4 directory in the designated VM")
    parser.add_argument("--image", required=True, help="already-local immutable sha256:<64 lowerhex> image ID")
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()
    if not IMAGE.fullmatch(args.image):
        parser.error("--image must be an immutable local sha256 image ID; tags are forbidden")
    if not args.execute:
        print(json.dumps({"prepared_only": True, "profile": PROFILE, "root": args.root, "image": args.image,
            "side_effects": "none; Docker is not queried until --execute", "targets": "only this batch's owned loopback endpoints",
            "requires": "designated Linux VM; dedicated precreated directory; local Python3.12 image and Docker/cgroupv2",
            "does_not": "pull/install, scan/probe public IPs, change VM networking, or touch other containers/custom VM data"}, ensure_ascii=False, indent=2))
        return 0
    if not sys.platform.startswith("linux") or shutil.which("docker") is None:
        parser.error("--execute requires the designated Linux VM with an already available Docker CLI")
    root = safe_root(args.root)
    previous = {}
    def interrupted(signum, frame):
        raise InterruptedError("owned boundary interrupted by signal " + str(signum))
    for item in (signal.SIGTERM, signal.SIGHUP):
        previous[item] = signal.signal(item, interrupted)
    try:
        boundary = Boundary(root, args.image)
        result = boundary.run()
        print(json.dumps({"result_path": str(boundary.folder / "result.json"), "satisfied": result["satisfied"],
                          "checks": len(result["checks"]), "failed_checks": [item["name"] for item in result["checks"] if not item["ok"]],
                          "cleanup_confirmed": result["cleanup"]["confirmed"], "failure": result["failure"]}, ensure_ascii=False, indent=2))
        return 0 if result["satisfied"] else 1
    finally:
        for item, handler in previous.items():
            signal.signal(item, handler)


if __name__ == "__main__":
    raise SystemExit(main())
