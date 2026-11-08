"""Fixed RC7 gpg-v1 normal-environment operator; no task I/O without --execute.

Separate explicit phases prepare a fresh profile/DB and the two already chosen
ready environments. This file never runs project code, pytest or business HTTP,
does not stop any service, and does not grant the management recovery exception.
The human/operator must finish recovery and retire the old exact service handles
before starting normal services. No phase automatically invokes the next phase.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sys
from uuid import uuid4


ROOT = "/srv/quality-platform-d4-6a76cca0b89a"
SESSION = "6a76cca0b89a"
VERSION = "0.4.0rc7"
BASELINE = '8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53'
EXPECTED_FILES = 46
IMAGE = "sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea"
PHASES = ("prepare-ready", "publish-ready")
NEW_DIRS = ("control-secrets", "preparation-secrets", "client-secrets", "supervisor-secrets",
            "runs", "intake", "supervisor", "store", "docker-config")
PENDING_SHA = None  # Loaded from the real new input publication, never a guessed digest.
BUILDER = "sdist-builds/20261022T175439Z-64132f3c/environment-baseline.json"
BUILDER_SHA = "35d23067742f28d3024bea55595ebc68d69552caf90b252c52054b912a4bb231"
RECIPE_DIR = "dependency-wheelhouse/20261022T174852Z-3027cc09"
APPLICATIONS = {
    "inventree": {"image": "sha256:d853e2da72b65e6068e5f58562d93d377b451678e68def3b7e8bb1df3d8a0ce7",
        "inspect": "operator-jobs/application-images-20261022T182531Z-c9a59897-inventree/application-image-inspect.json",
        "inspect_sha": "e49f92a6e32cf0d86cf5484c48d383041ce12be2d87d37099be54e876bca9074",
        "recipe_sha": "038ae68184793bbc41842eb7df4c4baa14b4eb3ffc4071a0ab97e5c896487372"},
    "paperless": {"image": "sha256:364480d769f9b8eb1b0cd93d1429c085cdec3047a39215bcecc264054a30c5af",
        "inspect": "operator-jobs/application-images-20261022T182531Z-c9a59897-paperless/application-image-inspect.json",
        "inspect_sha": "49b71479f38f8aef6bb9ff6f6fd0ab826f332c20f948ecf9a57d7f4e7f13dbcb",
        "recipe_sha": "30c352aec9ac48931f9885e5b6398fe7e078094b6772d008c1b61528143e020e"},
}
WHEELS = {
    "django-allauth": ("0-django_allauth-65.12.1-py3-none-any.whl", "205a71ef9d139bfa2dffe9b4012d4db9b8d1f0d8e220a6beccaff08b1da83420"),
    "django-mailbox": ("1-django_mailbox-4.10.1-py3-none-any.whl", "5c6fbb653b6791cde12574de50b837fe917ea2c407310c4e74e7800475288f35"),
    "django-xforwardedfor-middleware": ("2-django_xforwardedfor_middleware-2.0-py3-none-any.whl", "27f60669feb1425d4c2a4c09cd7469bae3f2af65ff0b071fd0f154bb671594ae"),
    "img2pdf": ("3-img2pdf-0.6.1-py3-none-any.whl", "856a2eaa989d39c853ea187e65a2eb10e3ba27fb08f9fc60ad8e671ddf65543c"),
    "langdetect": ("4-langdetect-1.0.9-py3-none-any.whl", "96f4cbefbe3482cae14fdce08ba4f6e7a6ae7893fd4178cce7c1736347ff8a88"),
}


def require(value, code):
    if not value:
        raise RuntimeError(code)


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def fixed_binding(digest):
    require(type(digest) is str and re.fullmatch(r"[0-9a-f]{64}", digest) and digest == BASELINE
            and type(EXPECTED_FILES) is int and 1 <= EXPECTED_FILES <= 128, "EXPLICIT_ORIGINAL_RC7 gpg-v1_BASELINE_REQUIRED")
    return {"platform_version": VERSION, "baseline_sha256": digest, "platform_files": EXPECTED_FILES}


def require_frozen_inputs():
    fixed_binding(BASELINE)


def profile_files():
    """Exact new files from the fixed profile generator; no broad tree copy."""
    result = {"profile-preparation.rc7-gpg-v1.json"}
    result.update("control-secrets/rc7-gpg-v1/" + name for name in ("service.key.pem", "service.pem", "ca.pem",
        "grant-private.pem", "grant-public.pem", "receipt-public.pem", "db.json", "dispatch-client.json", "settings.json"))
    result.update("preparation-secrets/rc7-gpg-v1/" + name for name in ("ca.key.pem", "db-admin.json"))
    for ref in APPLICATIONS:
        result.update("supervisor-secrets/rc7-gpg-v1/" + ref + "/" + name for name in ("service.key.pem", "service.pem", "ca.pem",
            "receipt-private.pem", "grant-public.pem", "credentials.json", "settings.json"))
        result.update("client-secrets/rc7-gpg-v1/" + ref + "/" + name for name in ("service.key.pem", "service.pem", "ca.pem", "settings.json", "verifier.json"))
    result.update("client-secrets/rc7-gpg-v1/unauthorized/" + name for name in ("service.key.pem", "service.pem", "ca.pem", "settings.json"))
    return result


def validate_mount(source, destination, writable=False, *, stage=None):
    """Pure mount boundary: the actual ROOT is never an allowed source."""
    source, destination = PurePosixPath(str(source)), PurePosixPath(str(destination))
    root = PurePosixPath(ROOT)
    require(source.is_absolute() and destination.is_absolute() and ".." not in source.parts and ".." not in destination.parts,
            "ABSOLUTE_REGISTERED_MOUNT_REQUIRED")
    require(source != root, "WHOLE_ACTUAL_ROOT_MOUNT_DENIED")
    require(source.is_relative_to(root) or str(source) in {"/usr/bin/docker", "/var/run/docker.sock"}, "FOREIGN_MOUNT_DENIED")
    require(destination == root or destination.is_relative_to(root) or str(destination) in {"/usr/bin/docker", "/var/run/docker.sock"},
            "FOREIGN_MOUNT_DESTINATION_DENIED")
    if str(source) in {"/usr/bin/docker", "/var/run/docker.sock"}:
        require(source == destination, "EXACT_DAEMON_MOUNT_DESTINATION_REQUIRED")
    if destination == root:
        require(stage is not None and source == PurePosixPath(str(stage)) and source.parent.parent == root / "operator-jobs"
                and source.name == "profile-root" and writable is True, "ONLY_EMPTY_OWN_JOB_PROFILE_ROOT_ALIAS_ALLOWED")
    require(type(writable) is bool, "EXACT_MOUNT_WRITE_FLAG_REQUIRED")
    return {"source": str(source), "destination": str(destination), "writable": writable}


def named_job(value, phase):
    require(type(value) is str and re.fullmatch("normal-rc7-gpg-v1-" + re.escape(phase) + r"-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}", value),
            "EXACT_PRIOR_PHASE_JOB_REQUIRED")
    return value


def preflight_materials(control, clients, supervisors, unauthorized):
    """RO prerequisite closure; Supervisor certs are public, not its keys."""
    require(set(clients) == set(supervisors) == set(APPLICATIONS), "PREFLIGHT_TWO_PARTICIPANTS_REQUIRED")
    values = [control.get("db_file")]
    for profile in (control, *clients.values(), unauthorized):
        values.extend(profile.get(key) for key in ("cert", "key", "ca"))
    values.extend(profile.get("cert") for profile in supervisors.values())
    for value in values:
        require(type(value) is str and PurePosixPath(value).is_absolute() and ".." not in PurePosixPath(value).parts
                and PurePosixPath(value).is_relative_to(PurePosixPath(ROOT)), "PREFLIGHT_EXACT_OWN_MATERIAL_REFERENCE_REQUIRED")
    return tuple(sorted(set(values)))


def owned_operator_identity(handle, inspected, job_name):
    """Bind the captured immutable handle, independent of later loop variables."""
    labels = inspected.get("Config", {}).get("Labels") or {}
    require(handle.get("name") == "d4-" + job_name and handle.get("image") == IMAGE
            and inspected.get("Id") == handle.get("id") and inspected.get("Created") == handle.get("created")
            and inspected.get("Image") == handle.get("image") and inspected.get("Name") == "/" + handle["name"]
            and labels.get("quality-platform.preparation.d4.session") == SESSION
            and labels.get("quality-platform.preparation.d4.normal-job") == job_name, "OWN_OPERATOR_IDENTITY_CHANGED")
    return inspected


CREATE_DATABASE = r'''import json,pathlib,psycopg
from psycopg import sql
r=pathlib.Path('/srv/quality-platform-d4-6a76cca0b89a')
a=json.loads((r/'preparation-secrets/rc7-gpg-v1/db-admin.json').read_bytes())
old=json.loads((r/'preparation-secrets/db-admin.json').read_bytes())
c=json.loads((r/'control-secrets/rc7-gpg-v1/db.json').read_bytes())['control']
assert a=={**old,'dbname':'quality_d4_rc7_gpg_v1'}
assert {k:old.get(k) for k in ('host','port','dbname','user')}=={'host':'127.0.0.1','port':15442,'dbname':'quality_d4','user':'d4_admin'}
assert {k:c.get(k) for k in ('host','port','dbname','user')}=={'host':'127.0.0.1','port':15442,'dbname':'quality_d4_rc7_gpg_v1','user':'d2_control'}
with psycopg.connect(**old,autocommit=True,connect_timeout=5,options='-c lock_timeout=5000 -c statement_timeout=10000') as db:
 if db.execute('SELECT 1 FROM pg_database WHERE datname=%s',('quality_d4_rc7_gpg_v1',)).fetchone():raise RuntimeError('FRESH_DATABASE_ALREADY_EXISTS_NO_REPAIR')
 db.execute(sql.SQL('CREATE DATABASE {} OWNER {}').format(sql.Identifier('quality_d4_rc7_gpg_v1'),sql.Identifier('d4_admin')))
print(json.dumps({'created_database':'quality_d4_rc7_gpg_v1','original_databases_modified':False,'roles_modified':False}))
'''


WORKER = r'''import json,os,pathlib,subprocess,sys,time
out=pathlib.Path('/operator-runtime');nonce=sys.argv[1];commands=json.loads(sys.argv[2])
def wait(name):
 end=time.monotonic()+30
 while not (out/name).exists():
  if time.monotonic()>=end:raise RuntimeError('OPERATOR_GATE_EXPIRED')
  time.sleep(.05)
 if json.loads((out/name).read_bytes())!={'nonce':nonce}:raise RuntimeError('OPERATOR_GATE_NONCE_DIFFERS')
for name in ('home','tmp'):(out/name).mkdir(exist_ok=False)
wait('start.json');result={'steps':[],'successful':False}
try:
 for index,argv in enumerate(commands):
  tick=time.monotonic();step={'index':index,'argv':argv}
  try:
   completed=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=180)
   (out/('%02d.stdout'%index)).write_bytes(completed.stdout);(out/('%02d.stderr'%index)).write_bytes(completed.stderr)
   step.update(exit_code=completed.returncode,elapsed_seconds=time.monotonic()-tick)
  except subprocess.TimeoutExpired as error:
   (out/('%02d.stdout'%index)).write_bytes(error.stdout or b'');(out/('%02d.stderr'%index)).write_bytes(error.stderr or b'')
   step.update(exit_code=None,error='BOUNDED_STEP_EXPIRED')
  result['steps'].append(step)
  if step['exit_code']!=0:raise RuntimeError('STEP_FAILED_NO_NEXT_PHASE')
 result['successful']=True
except Exception as error:result['error_type']=type(error).__name__
(out/'worker-result.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
try:wait('exit.json')
except Exception:pass
raise SystemExit(0 if result['successful'] else 1)
'''


def guest_host(request_path):
    """Run only as the spawned host-side operator for one exact new job."""
    require_frozen_inputs()
    import os
    import stat
    import subprocess
    import time

    require(sys.platform == "linux", "GUEST_LINUX_ONLY")
    root = Path(ROOT)
    request_path = Path(request_path)
    job = request_path.parent
    require(job.parent == root / "operator-jobs" and request_path.name == "request.json", "EXACT_OWN_JOB_REQUIRED")

    def regular(path, directory=False):
        path = Path(path)
        require(path.is_absolute() and ".." not in path.parts, "ABSOLUTE_INPUT_REQUIRED")
        for part in (*reversed(path.parents), path):
            require(not stat.S_ISLNK(part.lstat().st_mode), "LINK_INPUT_DENIED")
        require(path.is_dir() if directory else path.is_file(), "INPUT_KIND_DIFFERS")
        return path

    def read(path):
        path = regular(path)
        require(path.stat().st_size <= 2 * 1024 * 1024, "BOUNDED_JSON_REQUIRED")
        return json.loads(path.read_bytes())

    def save(path, value):
        path = Path(path)
        with path.open("xb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(encoded(value)); stream.flush(); os.fsync(stream.fileno())

    def copy_new(source, target, expected=None):
        source, target = regular(source), Path(target)
        raw = source.read_bytes()
        require(len(raw) <= 2 * 1024 * 1024 and (expected is None or sha(raw) == expected), "COPY_INPUT_SHA_DIFFERS")
        require(not target.exists() and not target.is_symlink(), "EXISTING_OUTPUT_NEVER_OVERWRITTEN")
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        regular(target.parent, True)
        with target.open("xb") as stream:
            os.fchmod(stream.fileno(), 0o600); stream.write(raw); stream.flush(); os.fsync(stream.fileno())
        require(source.read_bytes() == raw and target.read_bytes() == raw, "COPY_BYTES_CHANGED")
        return {"source": str(source), "target": str(target), "sha256": sha(raw), "size_bytes": len(raw)}

    def check_release():
        require(sha(regular(baseline).read_bytes()) == BASELINE, "ORIGINAL_RC7 gpg-v1_BASELINE_CHANGED")
        expected = read(baseline).get("files")
        require(type(expected) is dict and len(expected) == EXPECTED_FILES, "COMPLETE_FROZEN_FILE_SET_REQUIRED")
        actual = {}
        for path in sorted(release.rglob("*")):
            regular(path, path.is_dir())
            if path.is_file(): actual[path.relative_to(release).as_posix()] = sha(path.read_bytes())
        require(actual == expected, "FROZEN_RELEASE_BYTES_CHANGED")
        return actual

    global PENDING_SHA
    request = read(request_path)
    phase = request.get("phase")
    require(phase in PHASES and named_job(job.name, phase), "PHASE_JOB_DIFFERS")
    require(request.get("binding") == fixed_binding(request.get("baseline_sha256")), "REQUEST_BINDING_DIFFERS")
    require(read(root / "owner.json").get("session") == SESSION, "OWNER_DIFFERS")
    release, baseline = root / ("releases/platform-" + VERSION), root / ("baselines/platform-" + VERSION + ".json")
    initial = check_release()
    tools = regular(root / "operator/normal-runtime-rc7-gpg-v1", True)
    sys.path.insert(0,str(tools))
    import gpg_binding as protected
    protected.approved()
    if phase == "prepare-inputs":
        from contextlib import redirect_stdout
        import io,prepare_inputs
        stream=io.StringIO()
        with redirect_stdout(stream):prepare_inputs.execute()
        published=protected.prepared_inputs()
        save(job/"result.json",{"phase":phase,"successful":True,"binding":fixed_binding(BASELINE),
            "artifact":{"inputs_result":str(tools/"inputs-result.json"),"pending_registry":published["pending_registry"]},
            "cleanup":{"attempts":[],"confirmed":True,"container_created":False},"project_executions":0})
        return
    published=protected.prepared_inputs()
    PENDING_SHA=published["pending_registry"]["sha256"]
    image_input=None
    if phase in {"prepare-ready","publish-ready"}:
        image_input=protected.validate_image_input(request.get("gpg_image_input"),request.get("gpg_image_input_sha256"))
        APPLICATIONS["paperless"]={**APPLICATIONS["paperless"],"image":image_input["image_digest"],
            "inspect":str(Path(image_input["image_inspect"]["path"]).relative_to(root)),"inspect_sha":image_input["image_inspect"]["sha256"]}

    control = root / "control-secrets/rc7-gpg-v1/settings.json"
    pending = protected.NEW_REGISTRY
    runtime = job / "runtime"; runtime.mkdir(mode=0o700)
    mounts, commands, metadata = [], [], {}
    network = "none" if phase in {"prepare-profile", "prepare-ready", "publish-ready"} else "host"
    stage = None

    def mount(source, destination=None, rw=False):
        if str(source) == "/var/run/docker.sock":
            # The already-approved daemon endpoint may traverse the standard
            # /var/run -> /run link. No caller-selected socket is accepted.
            source = Path(source)
            require(source.resolve() in {Path("/run/docker.sock"), source} and stat.S_ISSOCK(source.stat().st_mode), "FIXED_DAEMON_SOCKET_REQUIRED")
        else:source = regular(source, Path(source).is_dir())
        row = validate_mount(source, source if destination is None else destination, rw, stage=stage)
        require(not any(item["destination"] == row["destination"] for item in mounts), "DUPLICATE_MOUNT_DESTINATION")
        mounts.append(row)

    def settings_mounts(path):
        value = read(path); mount(path)
        require(value.get("profile_revision") == "rc7-gpg-v1" and value.get("platform_root") == str(release)
                and value.get("baseline_path") == str(baseline), "FRESH_RC7 gpg-v1_SETTINGS_REQUIRED")
        return value

    def inputs_from_registry(registry):
        require(set(registry.get("projects", {})) == set(APPLICATIONS), "EXACT_TWO_PROJECTS_REQUIRED")
        for item in registry["projects"].values():
            mount(item["source_root"]); mount(item["config_dir"])

    def setup(action, settings=control):
        return ["/usr/local/bin/python", "-B", str(tools / "setup_d4_linux.py"), action,
                "--root", str(root), "--settings", str(settings), "--platform-image", IMAGE, "--execute"]

    if phase == "prepare-profile":
        require(not (root / "profile-preparation.rc7-gpg-v1.json").exists(), "PROFILE_ALREADY_EXISTS")
        for name in NEW_DIRS:
            require(not (root / name / "rc7-gpg-v1").exists(), "FRESH_PROFILE_SUBTREE_ALREADY_EXISTS")
        # The approved RC7 gpg-v1 input preparer exclusively publishes this new file.
        # It contains changed startup digests and is not a copy of RC2 input.
        require(pending.is_file(), "APPROVED_RC7 gpg-v1_PENDING_MUST_ALREADY_BE_PREPARED")
        require(sha(regular(pending).read_bytes()) == PENDING_SHA, "PREPARED_PENDING_BYTES_CHANGED")
        metadata["pending_input"] = {"path": str(pending), "sha256": PENDING_SHA,
            "already_prepared_identical_bytes": True, "written": False}
        registry = read(pending)
        require(all(value.get("prepared") is False for value in registry["projects"].values()), "PENDING_REQUIRED")
        stage = job / "profile-root"; stage.mkdir(mode=0o700)
        mount(stage, root, True)
        for path in (root / "owner.json", release, baseline, tools, pending,
                     protected.APPROVAL,protected.SPECIFICATION,protected.INPUT_BASELINE,protected.READINESS_BASELINE,
                     root / "control-secrets/db.json", root / "preparation-secrets/db-admin.json"):
            mount(path)
        inputs_from_registry(registry)
        commands = [["/usr/local/bin/python", "-B", str(tools / "prepare_d4_profile.py"), "--root", str(root),
            "--profile-revision", "rc7-gpg-v1", "--platform-root", str(release), "--baseline-path", str(baseline),
            "--execution-baseline-sha256", BASELINE, "--registry-path", str(pending), "--execute"]]
    else:
        profile = read(root / "profile-preparation.rc7-gpg-v1.json")
        require(profile.get("profile_revision") == "rc7-gpg-v1" and profile.get("platform", {}).get("baseline_sha256") == BASELINE,
                "PUBLISHED_FINAL_PROFILE_REQUIRED")
        mount(root / "owner.json"); mount(release); mount(baseline); mount(tools)
        c = settings_mounts(control)
        require(c["db_file"] == str(root / "control-secrets/rc7-gpg-v1/db.json") and c["evidence_root"] == str(root / "store/rc7-gpg-v1")
                and c["intake_root"] == str(root / "intake/rc7-gpg-v1"), "OLD_RUNTIME_ROOT_DENIED")
        require(c.get("registry_path") == str(pending) and c.get("registry_sha256") == PENDING_SHA
                and sha(regular(pending).read_bytes()) == PENDING_SHA, "ORIGINAL_FRESH_PENDING_REQUIRED")
        registry = read(c["registry_path"]); mount(c["registry_path"])
        inputs_from_registry(registry)
        if phase in {"migrate", "bootstrap", "start-pending"}:
            events = job / "setup-events"; events.mkdir(mode=0o700)
            config = job / "setup-docker-config"; config.mkdir(mode=0o700)
            mount(events, root / "operator-events", True); mount(config, root / "docker-config/rc7-gpg-v1/operator", True)
        if phase == "create-fresh-db":
            for path in (root / "preparation-secrets/db-admin.json", root / "preparation-secrets/rc7-gpg-v1/db-admin.json", Path(c["db_file"])):mount(path)
            commands = [["/usr/local/bin/python", "-B", "-c", CREATE_DATABASE]]
        elif phase == "migrate":
            mount(c["db_file"]); mount(root / "preparation-secrets/rc7-gpg-v1/db-admin.json")
            commands = [setup("migrate") + ["--admin-settings", str(root / "preparation-secrets/rc7-gpg-v1/db-admin.json")]]
        elif phase in {"bootstrap", "start-pending"}:
            require(all(value.get("prepared") is False for value in registry["projects"].values()), "PENDING_SERVICES_ONLY")
            mount(control.parent)  # Trusted Control-only material; never a Worker mount.
            handles = root / "service-handles"; regular(handles, True); mount(handles, rw=True)
            mount(c["evidence_root"], rw=True); mount(c["intake_root"])
            mount("/usr/bin/docker"); mount("/var/run/docker.sock", rw=True)
            if phase == "bootstrap": commands = [setup("bootstrap")]
            else:
                s_path = root / "supervisor-secrets/rc7-gpg-v1/inventree/settings.json"
                s = read(s_path); mount(s_path.parent)
                for key in ("runs_root", "journal_root", "docker_config_dir"):
                    Path(s[key]).mkdir(parents=True, exist_ok=True, mode=0o700); mount(s[key], rw=True)
                scope_intake = Path(s["intake_root"]) / s["scope_id"]
                scope_intake.mkdir(parents=True, exist_ok=True, mode=0o700)
                # Parent intake is RO for Control; exact Scope child must be RW
                # to let trusted setup establish its Supervisor mount.
                mount(scope_intake, rw=True)
                commands = [setup("start"), setup("start", s_path)]
        elif phase == "preflight":
            clients, supervisors = {}, {}
            for ref in APPLICATIONS:
                client_path = root / "client-secrets/rc7-gpg-v1" / ref / "settings.json"
                clients[ref] = read(client_path); mount(client_path)
                supervisor_path = root / "supervisor-secrets/rc7-gpg-v1" / ref / "settings.json"
                supervisors[ref] = read(supervisor_path); mount(supervisor_path)
            unauthorized_path = root / "client-secrets/rc7-gpg-v1/unauthorized/settings.json"
            unauthorized = read(unauthorized_path); mount(unauthorized_path)
            for path in preflight_materials(c, clients, supervisors, unauthorized):mount(path)
            for path in (root / "runs/rc7-gpg-v1", root / "supervisor/rc7-gpg-v1", root / "store/rc7-gpg-v1", root / "intake/rc7-gpg-v1"): mount(path)
            output = root / "control-preflight/rc7-gpg-v1"; output.mkdir(mode=0o700, exist_ok=True); mount(output, rw=True)
            commands = [["/usr/local/bin/python", "-B", str(tools / "check_d4_control_preflight.py"), "--root", str(root),
                "--platform-version", VERSION, "--baseline-sha256", BASELINE, "--control-settings", str(control),
                "--supervisor-settings", str(root / "supervisor-secrets/rc7-gpg-v1/inventree/settings.json"), "--output-root", str(output), "--execute"]]
        elif phase == "prepare-ready":
            preflight_path = Path(request.get("preflight_result") or "")
            require(preflight_path.parent.parent == root / "control-preflight/rc7-gpg-v1" and preflight_path.name == "result.json", "EXACT_PREFLIGHT_RESULT_REQUIRED")
            preflight = read(preflight_path)
            require(preflight.get("platform_version") == VERSION and preflight.get("execution_baseline_sha256") == BASELINE
                    and preflight.get("control_preflight_passed") is True and preflight.get("all_listed_checks_executed") is True
                    and len(preflight.get("checks", [])) == 30 and all(item.get("status") == "passed" for item in preflight["checks"])
                    and preflight.get("settings_sha256") == sha(control.read_bytes()), "ACTUAL_30_CHECK_PREFLIGHT_REQUIRED")
            metadata["preflight_result"] = {"path": str(preflight_path), "sha256": sha(preflight_path.read_bytes())}
            builder_path = root / BUILDER; require(sha(regular(builder_path).read_bytes()) == BUILDER_SHA, "ORIGINAL_BUILDER_BASELINE_CHANGED")
            mount(builder_path)
            builder = read(builder_path)
            wheel_entries = {row["name"]: row for row in builder["locally_built"]}
            require(set(wheel_entries) == set(WHEELS), "ORIGINAL_FIVE_BUILD_RECORDS_REQUIRED")
            safe = root / "operator/prepare-rc2-environments-restricted-4b20e2e5/restricted-inputs"
            for name, (filename, digest) in WHEELS.items():
                source = regular(safe / filename)
                require(sha(source.read_bytes()) == digest == wheel_entries[name]["wheel_sha256"], "SAFE_WHEEL_BYTES_CHANGED")
                mount(source, wheel_entries[name]["wheel_path"])
            originals = [control, *(root / "supervisor-secrets/rc7-gpg-v1" / ref / "settings.json" for ref in APPLICATIONS)]
            copies = []
            for index, original in enumerate(originals):
                folder = job / ("only-settings-" + str(index)); folder.mkdir(mode=0o700)
                copies.append(copy_new(original, folder / "settings.json"))
                # Control's exact file mount was added earlier; retain it RO,
                # while its surrounding fresh synthetic parent is writable.
                mount(folder, original.parent, True)
            for public_path in (protected.APPROVAL,protected.SPECIFICATION,protected.INPUT_BASELINE,protected.READINESS_BASELINE,
                    root/"profile-preparation.rc7-gpg-v1.json",Path(request["gpg_image_input"])):mount(public_path)
            system_manifest=read(Path(request["gpg_image_input"]))
            for key in ("image_inspect","system_package_inputs","python_comparison","preparation_result"):
                path=Path(system_manifest[key]["path"])
                if not any(item["destination"]==str(path) for item in mounts):mount(path)
            output = root / "environment-preparations/rc7-gpg-v1"; output.mkdir(mode=0o700, parents=True, exist_ok=True); mount(output, rw=True)
            command = ["/usr/local/bin/python", "-B", str(tools / "prepare_d4_environments.py"), "--root", str(root),
                "--profile-revision", "rc7-gpg-v1", "--execution-baseline-sha256", BASELINE, "--control-settings", str(control),
                "--output-root", str(output), "--builder-baseline", str(builder_path), "--suffix", "ready-v1",
                "--gpg-image-input",request["gpg_image_input"],"--gpg-image-input-sha256",request["gpg_image_input_sha256"],"--execute"]
            for ref, item in APPLICATIONS.items():
                image_path, recipe = root / item["inspect"], root / RECIPE_DIR / (ref + ".expected-environment.json")
                require(sha(regular(image_path).read_bytes()) == item["inspect_sha"] and sha(regular(recipe).read_bytes()) == item["recipe_sha"], "ORIGINAL_ENVIRONMENT_INPUT_CHANGED")
                if not any(row["destination"]==str(image_path) for row in mounts):mount(image_path)
                mount(recipe)
                command += ["--" + ref + "-image", item["image"], "--" + ref + "-image-inspect", str(image_path), "--" + ref + "-recipe", str(recipe)]
            for name, (_, digest) in WHEELS.items():command += ["--wheel-sha", name + "=" + digest]
            commands = [command]
            metadata.update(only_settings_copies=copies, private_keys_mounted=False, database_credentials_mounted=False,
                            root_tree_mounted=False, added_capabilities=[])
        elif phase == "publish-ready":
            prior = root / "operator-jobs" / named_job(request.get("preparation_job"), "prepare-ready")
            prior_result = read(prior / "result.json")
            require(prior_result.get("successful") is True and prior_result.get("cleanup", {}).get("confirmed") is True,
                    "SUCCESSFUL_ENDED_PREPARATION_JOB_REQUIRED")
            artifact = prior_result.get("artifact", {})
            manifest_path = Path(artifact.get("manifest", ""))
            require(manifest_path.parent.parent == root / "environment-preparations/rc7-gpg-v1" and manifest_path.name == "manifest.json"
                    and sha(regular(manifest_path).read_bytes()) == artifact.get("manifest_sha256"), "EXACT_ENVIRONMENT_MANIFEST_REQUIRED")
            manifest = read(manifest_path)
            require(manifest.get("platform_binding") == {"execution_platform_version": VERSION, "execution_baseline_sha256": BASELINE}, "READY_EXECUTION_BINDING_DIFFERS")
            for row in manifest["original_inputs"]:require(sha(regular(row["path"]).read_bytes()) == row["sha256"], "PREPARATION_ORIGINAL_INPUT_CHANGED")
            outputs = {row["path"]: row["sha256"] for row in manifest["outputs"]}
            new_registry = manifest_path.parent / "registry.ready.json"
            require(sha(regular(new_registry).read_bytes()) == outputs[str(new_registry)], "READY_REGISTRY_BYTES_CHANGED")
            ready = read(new_registry)
            require(set(ready["projects"]) == set(APPLICATIONS) and all(ready["projects"][ref].get("prepared") is True
                    and ready["projects"][ref]["environment"]["image_digest"] == item["image"] for ref, item in APPLICATIONS.items()), "READY_IMAGE_SET_DIFFERS")
            publication = []
            originals = [control, *(root / "supervisor-secrets/rc7-gpg-v1" / ref / "settings.json" for ref in APPLICATIONS)]
            for index, original in enumerate(originals):
                source = prior / ("only-settings-" + str(index)) / "settings.ready-v1.json"
                target = original.with_name("settings.ready-v1.json")
                candidate = read(source)
                require(candidate == read(original) | {"registry_path": str(new_registry), "registry_sha256": outputs[str(new_registry)]}, "READY_SETTINGS_CHANGED_MORE_THAN_REGISTRY")
                publication.append(copy_new(source, target, outputs[str(target)]))
            binding_path=manifest_path.parent/"environment-binding.json"
            binding_sha=sha(regular(binding_path).read_bytes())
            protected.validate_environment_binding(binding_path,binding_sha)
            metadata.update(publication=publication, registry=str(new_registry), registry_sha256=outputs[str(new_registry)],
                environment_binding={"path":str(binding_path),"sha256":binding_sha},original_settings_changed=False)

    if phase == "publish-ready":
        require(check_release() == initial, "RELEASE_CHANGED_DURING_PUBLICATION")
        save(job / "result.json", {"phase": phase, "successful": True, "binding": fixed_binding(BASELINE), "metadata": metadata,
            "cleanup": {"attempts": [], "confirmed": True, "container_created": False, "scope": "this operator job only"}, "services_started": False, "project_executions": 0})
        return

    nonce = uuid4().hex
    plan = {"phase": phase, "binding": fixed_binding(BASELINE), "commands": commands, "mounts": mounts,
            "network": network, "image": IMAGE, "nonce": nonce, "metadata": metadata,
            "host_pid_view": phase in {"bootstrap", "start-pending"}, "whole_actual_root_mounted": False}
    save(job / "plan.json", plan)
    sequence = 0
    config = job / "docker-config"; config.mkdir(mode=0o700)
    environment = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "HOME": str(job), "DOCKER_CONFIG": str(config)}

    def docker(arguments, allowed=False):
        nonlocal sequence
        sequence += 1; argv = ["/usr/bin/docker", "--host", "unix:///var/run/docker.sock", *arguments]
        completed = subprocess.run(argv, env=environment, capture_output=True, timeout=20)
        require(len(completed.stdout) <= 2 * 1024 * 1024 and len(completed.stderr) <= 2 * 1024 * 1024, "BOUNDED_DAEMON_OUTPUT_REQUIRED")
        (job / (str(sequence) + ".stdout")).write_bytes(completed.stdout)
        (job / (str(sequence) + ".stderr")).write_bytes(completed.stderr)
        save(job / (str(sequence) + ".json"), {"argv": argv, "exit_code": completed.returncode})
        require(allowed or completed.returncode == 0, "OWN_OPERATOR_DAEMON_COMMAND_FAILED")
        return completed

    def inspect(identifier):
        records = json.loads(docker(["container", "inspect", identifier]).stdout)
        require(type(records) is list and len(records) == 1, "EXACT_OPERATOR_INSPECT_REQUIRED")
        return records[0]

    def process(pid):
        try:
            fields = Path("/proc", str(pid), "stat").read_text().rsplit(")", 1)[1].split()
            return {"pid": pid, "starttime": int(fields[19]), "state": fields[0]}
        except FileNotFoundError:return None

    result = {"phase": phase, "binding": fixed_binding(BASELINE), "metadata": metadata, "started_at": datetime.now(timezone.utc).isoformat(),
              "cleanup": {"attempts": [], "confirmed": False, "scope": "operator container only; managed services retain separate exact handles"}, "project_executions": 0}
    handle, original, creation_attempted = None, None, False
    tick = time.monotonic()
    try:
        name = "d4-" + job.name
        argv = ["create", "--pull", "never", "--name", name, "--label", "quality-platform.preparation.d4.session=" + SESSION,
            "--label", "quality-platform.preparation.d4.normal-job=" + job.name, "--network", network, "--ipc", "none", "--read-only",
            "--user", "0:0", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "192", "--memory", "512m", "--cpus", "1",
            "--env", "PYTHONDONTWRITEBYTECODE=1", "--env", "HOME=/operator-runtime/home", "--env", "TMPDIR=/operator-runtime/tmp",
            "--entrypoint", "/usr/local/bin/python"]
        if plan["host_pid_view"]:argv += ["--pid", "host", "--cgroupns", "host"]
        for row in sorted(mounts, key=lambda item: len(PurePosixPath(item["destination"]).parts)):
            argv += ["--mount", "type=bind,src=" + row["source"] + ",dst=" + row["destination"] + ("" if row["writable"] else ",readonly")]
        argv += ["--mount", "type=bind,src=" + str(runtime) + ",dst=/operator-runtime", IMAGE, "-B", "-c", WORKER, nonce, json.dumps(commands)]
        save(job / "create-dispatch.json", {"argv": argv}); creation_attempted = True
        identifier = docker(argv).stdout.decode("ascii").strip(); state = inspect(identifier)
        handle = {"id": identifier, "created": state["Created"], "image": IMAGE, "name": name}; save(job / "handle.json", handle)

        def owned():
            current = inspect(handle["id"])
            return owned_operator_identity(handle, current, job.name)

        owned(); docker(["start", identifier]); state = owned()["State"]
        original = process(state["Pid"]) if state["Running"] and state["Pid"] > 0 else None
        require(original is not None, "ORIGINAL_OPERATOR_PID_NOT_CAPTURED")
        save(job / "original-process.json", original); save(runtime / "start.json", {"nonce": nonce})
        end = time.monotonic() + 390
        while not (runtime / "worker-result.json").exists():
            require(time.monotonic() < end, "OPERATOR_RESULT_BOUND_EXPIRED"); time.sleep(.1)
        result["worker"] = read(runtime / "worker-result.json")
        save(runtime / "exit.json", {"nonce": nonce})
        require(result["worker"].get("successful") is True, "PHASE_COMMAND_FAILED")
        if phase in {"bootstrap", "start-pending"}:
            roles = ["bootstrap"] if phase == "bootstrap" else ["control", "supervisor-inventree"]
            service_facts = []
            for role in roles:
                service = read(root / "service-handles" / (role + ".json"))
                require(service.get("role") == role and service.get("image") == IMAGE
                        and service.get("name") == "quality-d4-" + SESSION + "-" + role, "NORMAL_SERVICE_HANDLE_DIFFERS")
                end = time.monotonic() + 20
                while True:
                    current = inspect(service["id"])
                    labels = current["Config"].get("Labels") or {}
                    require(current["Id"] == service["id"] and current["Created"] == service["created"] and current["Image"] == service["image"]
                            and current["Name"] == "/" + service["name"] and labels.get("quality-platform.d4.session") == SESSION
                            and labels.get("quality-platform.d4.service") == role, "NORMAL_SERVICE_IDENTITY_CHANGED")
                    state = current["State"]
                    if phase != "bootstrap" or state["Running"] is False:break
                    require(time.monotonic() < end, "BOOTSTRAP_STILL_ACTIVE_NOT_COMPLETED"); time.sleep(.1)
                if phase == "bootstrap":
                    require(state["Running"] is False and state["Pid"] == 0 and state["Status"] == "exited" and state["ExitCode"] == 0,
                            "BOOTSTRAP_ACTUAL_EXIT_NOT_SUCCESSFUL")
                    service_facts.append({"handle": service, "state": state, "actual_exit_code": state["ExitCode"], "original_process_observation": "See exact setup-events/bootstrap-started.json; no PID inferred from Docker ACK."})
                else:
                    require(state["Running"] is True and type(state["Pid"]) is int and state["Pid"] > 0, "NORMAL_SERVICE_NOT_RUNNING")
                    actual_process = process(state["Pid"])
                    require(actual_process is not None, "NORMAL_SERVICE_OS_PID_NOT_VISIBLE")
                    service_facts.append({"handle": service, "state": state, "observed_process": actual_process})
            result["normal_service_facts"] = service_facts
        if phase == "prepare-profile":
            expected = profile_files()
            actual = {"profile-preparation.rc7-gpg-v1.json"} if (stage / "profile-preparation.rc7-gpg-v1.json").is_file() else set()
            for name in NEW_DIRS:
                directory = stage / name / "rc7-gpg-v1"; regular(directory, True)
                for path in directory.rglob("*"):
                    regular(path, path.is_dir())
                    if path.is_file():actual.add(path.relative_to(stage).as_posix())
            require(actual == expected, "EXACT_40_PROFILE_FILES_REQUIRED")
            require(read(stage / "profile-preparation.rc7-gpg-v1.json")["platform"]["baseline_sha256"] == BASELINE, "STAGED_PROFILE_BASELINE_DIFFERS")
            for name in NEW_DIRS:
                destination = root / name / "rc7-gpg-v1"; require(not destination.exists(), "PROFILE_OUTPUT_APPEARED")
                destination.mkdir(mode=0o700, parents=True)
                for path in sorted((stage / name / "rc7-gpg-v1").rglob("*")):
                    if path.is_dir():(root / path.relative_to(stage)).mkdir(mode=0o700, parents=True, exist_ok=True)
            publication = [copy_new(stage / relative, root / relative) for relative in sorted(expected - {"profile-preparation.rc7-gpg-v1.json"})]
            publication.append(copy_new(stage / "profile-preparation.rc7-gpg-v1.json", root / "profile-preparation.rc7-gpg-v1.json"))
            result["artifact"] = {"profile_manifest": str(root / "profile-preparation.rc7-gpg-v1.json"), "publication": publication,
                                  "staging_contains_private_material": True, "do_not_publish_staging_tree": True}
        elif phase in {"preflight", "prepare-ready"}:
            response = json.loads((runtime / "00.stdout").read_bytes())
            artifact_path = Path(response["result" if phase == "preflight" else "manifest"])
            artifact = read(artifact_path)
            if phase == "preflight":
                require(artifact.get("control_preflight_passed") is True and artifact.get("all_listed_checks_executed") is True
                        and len(artifact.get("checks", [])) == 30 and all(row["status"] == "passed" for row in artifact["checks"]), "ACTUAL_PREFLIGHT_INCOMPLETE")
                result["artifact"] = {"preflight_result": str(artifact_path), "sha256": sha(artifact_path.read_bytes())}
            else:
                binding_ref=response.get("environment_binding")
                require(type(binding_ref) is dict and binding_ref.get("path")==str(artifact_path.parent/"environment-binding.json")
                    and sha(regular(binding_ref["path"]).read_bytes())==binding_ref.get("sha256"),"PREPARED_ENVIRONMENT_BINDING_CHANGED")
                result["artifact"] = {"manifest": str(artifact_path), "manifest_sha256": sha(artifact_path.read_bytes()),
                    "environment_binding":binding_ref,"only_settings_staging": True}
        require(check_release() == initial, "RELEASE_CHANGED_DURING_PHASE")
    except Exception as error:
        result.update(error_type=type(error).__name__, error_code=str(error) if re.fullmatch(r"[A-Z0-9_]{1,160}", str(error)) else "PHASE_FAILED_SEE_PRIVATE_JOB_LOGS")
    finally:
        try:
            if handle is None:
                result["cleanup"] = {"attempts": [{"creation_attempted": creation_attempted}], "confirmed": not creation_attempted,
                                     "scope": "operator container only; managed services retain separate exact handles"}
            else:
                if not (runtime / "exit.json").exists():save(runtime / "exit.json", {"nonce": nonce})
                end = time.monotonic() + 15
                while True:
                    state = owned()["State"]; current = process(original["pid"]) if original else None
                    ended = original is not None and (current is None or current["starttime"] != original["starttime"] or current["state"] in {"Z", "X"})
                    stopped = state["Running"] is False and state["Pid"] == 0 and ended
                    result["cleanup"]["attempts"].append({"state": state, "original": original, "current": current, "confirmed": stopped})
                    if stopped or time.monotonic() >= end:break
                    time.sleep(.1)
                require(stopped, "OPERATOR_NOT_ENDED_NO_SIGNAL_OR_FORCE_FALLBACK")
                docker(["rm", handle["id"]])
                for identifier in (handle["id"], handle["name"]):
                    missing = docker(["container", "inspect", identifier], True)
                    require(missing.returncode == 1 and missing.stdout.strip() == b"[]" and missing.stderr.decode().strip()
                            == "Error response from daemon: No such container: " + identifier, "EXACT_OPERATOR_ABSENCE_UNCONFIRMED")
                result["cleanup"].update(confirmed=True, signal_sent=False, force=False, volumes_removed=False)
        except Exception as error:result["cleanup"]["attempts"].append({"confirmed": False, "error_type": type(error).__name__})
        result.update(finished_at=datetime.now(timezone.utc).isoformat(), machine_elapsed_seconds=time.monotonic() - tick)
        result["successful"] = result.get("worker", {}).get("successful") is True and "error_type" not in result and result["cleanup"]["confirmed"]
        save(job / "result.json", result)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=PHASES, nargs="?")
    parser.add_argument("--baseline-sha256")
    parser.add_argument("--preflight-result")
    parser.add_argument("--preparation-job")
    parser.add_argument("--gpg-image-input")
    parser.add_argument("--gpg-image-input-sha256")
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--guest-host", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.execute:
        require_frozen_inputs()
    if args.guest_host is not None:
        if not args.execute:
            print(json.dumps({"prepared_only": True, "task_reads": 0, "task_writes": 0, "network_requests": 0,
                              "internal_host_phase_not_executed": True})); return 0
        try:
            guest_host(args.guest_host); return 0
        except Exception as error:
            import traceback
            traceback.print_exc(file=sys.stderr)  # Original private driver.stderr only; never a public projection.
            # Plan/validation may fail before a container exists. Preserve that
            # failure without inventing cleanup after a create dispatch.
            path = args.guest_host
            if sys.platform == "linux" and path.parent.parent == Path(ROOT) / "operator-jobs" and path.name == "request.json":
                target = path.parent / "result.json"
                if not target.exists():
                    code = str(error)
                    value = {"successful": False, "error_type": type(error).__name__,
                        "error_code": code if re.fullmatch(r"[A-Z0-9_]{1,160}", code) else "HOST_PHASE_FAILED_SEE_PRIVATE_LOGS",
                        "cleanup": {"attempts": [], "confirmed": not (path.parent / "create-dispatch.json").exists()},
                        "publication_may_be_partial": True, "automatic_repair": False}
                    with target.open("xb") as stream:stream.write(encoded(value))
            return 1
    require(args.phase in PHASES, "EXPLICIT_PHASE_REQUIRED")
    if not args.execute:
        print(json.dumps({"prepared_only": True, "phase": args.phase, "task_reads": 0, "task_writes": 0, "network_requests": 0,
            "not_executed": "profile/PG/mTLS/Docker/services/projects", "separate_phases": True})); return 0
    binding = fixed_binding(args.baseline_sha256)
    if args.phase in {"prepare-ready","publish-ready"}:
        require(type(args.gpg_image_input_sha256) is str and re.fullmatch(r"[0-9a-f]{64}",args.gpg_image_input_sha256)
            and type(args.gpg_image_input) is str and re.fullmatch(re.escape(ROOT)+r"/system-dependencies/paperless-gpg-v1/[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}/environment.json",args.gpg_image_input),"EXPLICIT_REAL_GPG_IMAGE_REFERENCE_REQUIRED_BEFORE_IO")
    if args.phase == "prepare-ready":require(args.preflight_result is not None, "EXPLICIT_PREFLIGHT_RESULT_REQUIRED")
    if args.phase == "publish-ready":named_job(args.preparation_job, "prepare-ready")
    name = "normal-rc7-gpg-v1-" + args.phase + "-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8]
    request = {"schema": "d4-normal-operator-request/v1", "phase": args.phase, "binding": binding, "baseline_sha256": args.baseline_sha256,
               "preflight_result": args.preflight_result, "preparation_job": args.preparation_job,
               "gpg_image_input":args.gpg_image_input,"gpg_image_input_sha256":args.gpg_image_input_sha256}
    own_raw = Path(__file__).read_bytes()
    bootstrap = r'''import base64,hashlib,json,os,pathlib,subprocess
root=pathlib.Path(ROOT_VALUE)
assert not root.is_symlink() and json.loads((root/'owner.json').read_bytes())['session']=='6a76cca0b89a'
job=root/'operator-jobs'/JOB_VALUE;job.mkdir(mode=0o700,exist_ok=False)
raw=base64.b64decode(SCRIPT_VALUE);assert hashlib.sha256(raw).hexdigest()==SCRIPT_SHA_VALUE
for name,content in [('operator.py',raw),('request.json',base64.b64decode(REQUEST_VALUE))]:
 with (job/name).open('xb') as stream:os.fchmod(stream.fileno(),0o600);stream.write(content);stream.flush();os.fsync(stream.fileno())
argv=['/usr/bin/python3','-I','-S','-B',str(job/'operator.py'),'--guest-host',str(job/'request.json'),'--execute']
with (job/'driver.stdout').open('xb') as out,(job/'driver.stderr').open('xb') as err:
 process=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=out,stderr=err,start_new_session=True,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C.UTF-8'})
print(json.dumps({'launched':True,'job':str(job),'driver_pid':process.pid,'operator_sha256':SCRIPT_SHA_VALUE,'phase':PHASE_VALUE,'baseline_sha256':BASELINE_VALUE,'whole_actual_root_mounted':False}))
'''
    for token, value in {"ROOT_VALUE": ROOT, "JOB_VALUE": name, "SCRIPT_VALUE": base64.b64encode(own_raw).decode(),
        "SCRIPT_SHA_VALUE": sha(own_raw), "REQUEST_VALUE": base64.b64encode(encoded(request)).decode(),
        "PHASE_VALUE": args.phase, "BASELINE_VALUE": BASELINE}.items():bootstrap = bootstrap.replace(token, repr(value))
    try:from .transport import run_python
    except ImportError:from transport import run_python
    result = run_python(bootstrap, label="normal-rc7-gpg-v1-" + args.phase, timeout_seconds=30)
    # Transport metadata is already saved; never print private settings/logs.
    print(json.dumps({"dispatch_only": True, "phase_completed": False, "exit_code": result["exit_code"], "timed_out": result["timed_out"], "diagnostics": result["diagnostics"],
                      "dispatch": json.loads(result["stdout"]) if result["exit_code"] == 0 and not result["timed_out"] else None}, ensure_ascii=False))
    return 0 if result["exit_code"] == 0 and not result["timed_out"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
