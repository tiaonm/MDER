"""Prepare only the two approved D4 dependency images; inert by default.

No network client, arbitrary package installer, source input, project import,
management command, pytest collection or schema generation is offered here.
Inputs are original wheel bytes and the verified two-build local wheel chain.
This operator script is outside the frozen 42-file platform.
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
import signal
import stat
import sys
import time
from uuid import uuid4
import zipfile

from build_d4_builder_image import Job, ROOT, SESSION, canonical, process_identity, save, write


BASE = "sha256:4d946bac018fe2f58de138133ba5ee7b0f9689fc8a4ea0ea9ac13583cda249a0"
BATCH = "20261022T174852Z-3027cc09"
WHEELHOUSE = ROOT / "dependency-wheelhouse" / BATCH
PLATFORM_SHA = "6baf79b42a9cfa47a8b9fc34b3cb02da73c57aedffcd45f17e0a48bd3d5d44d1"
CHOICE_SHA = "34e94794590bbf1af2ed1260e64ffa8b5d8e6b183fd6f70687df682603e8920e"
FINITE_MANIFEST_SHA = "5a1e7e40527e3d8ba2120a310943301f65a42db8f5229162c24d93aecd13b6b3"
DOWNLOAD_SHA = "031cab823382fc14c5cc8cacf6db9dbab5319053457af335c9d2328a3fd17065"
LOCAL_BASELINE_SHA = "35d23067742f28d3024bea55595ebc68d69552caf90b252c52054b912a4bb231"
RECIPES = {
    "inventree": {"count": 170, "upstream_count": 168,
        "expected_sha": "038ae68184793bbc41842eb7df4c4baa14b4eb3ffc4071a0ab97e5c896487372",
        "upstream_sha": "e78af0380e9b46bb18df4a0b2bb603008f94d2daaaf16e7b7bcd43acbcd49c06"},
    "paperless": {"count": 133, "upstream_count": 130,
        "expected_sha": "30c352aec9ac48931f9885e5b6398fe7e078094b6772d008c1b61528143e020e",
        "upstream_sha": "3ac9dd60f53f124778d99837400f54be361a869607b226d8d00cd9347ea5eff0"}}
SOURCE_BINDINGS_SHA = "4b764d837c1abeae0e1d62d9d4b8be0bee04be03448eefe580e13f4965481dab"
ALLOWED_LOCAL = {
    ("django-mailbox", "4.10.1"): "9060a4ddc81d16aa699e266649c12eaf4f29671b5266352e2fad3043a6832b52",
    ("django-xforwardedfor-middleware", "2.0"): "16fd1cb27f33a5541b6f3e0b43afb1b7334a76f27a1255b69e14ec5c440f0b24",
    ("django-allauth", "65.12.1"): "662666ff2d5c71766f66b1629ac7345c30796813221184e13e11ed7460940c6a",
    ("img2pdf", "0.6.1"): "306e279eb832bc159d7d6294b697a9fbd11b4be1f799b14b3b2174fb506af289",
    ("langdetect", "1.0.9"): "cbc1fef89f8d062739774bd51eda3da3274006b3661d199c2655f6b3f6d605a0"}
PREPARATION_LABEL_PREFIX = "quality-platform.preparation.d4."
EXECUTION_LABEL_PREFIX = "quality-platform.d4."


def preparation_labels(job_name, project):
    return {PREPARATION_LABEL_PREFIX + "session": SESSION,
            PREPARATION_LABEL_PREFIX + "application-image-job": job_name,
            PREPARATION_LABEL_PREFIX + "application-project": project}


def require_clean_execution_labels(inspected):
    """Prepared images never claim labels reserved to a future operation.

    Docker inherits image labels into containers. The frozen Backend's exact
    execution-prefix check remains unchanged, including for the old unknown.
    """
    labels = inspected["Config"].get("Labels") or {}
    if type(labels) is not dict or any(type(key) is not str for key in labels):
        raise ValueError("image label metadata malformed")
    reserved = {key: value for key, value in labels.items() if key.startswith(EXECUTION_LABEL_PREFIX)}
    if reserved:
        raise ValueError("prepared image contains labels reserved to the execution owner")
    return reserved


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def normalized(value):
    return re.sub(r"[-_.]+", "-", value).lower()


def ordinary(path, *, directory=False):
    path = Path(path).absolute()
    for part in (*reversed(path.parents), path):
        info = part.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("application input traverses a link/reparse point")
    if not (path.is_dir() if directory else path.is_file()):
        raise ValueError("ordinary application input required")
    if not path.is_relative_to(ROOT):
        raise ValueError("application input outside the designated D4 root")
    return path


def json_input(path, *, expected_sha=None, maximum=64 * 1024 * 1024):
    path = ordinary(path)
    raw = path.read_bytes()
    if len(raw) > maximum or expected_sha and sha(raw) != expected_sha:
        raise ValueError("registered input SHA or size differs")
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise ValueError("duplicate metadata key")
            value[key] = item
        return value
    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
        parse_constant=lambda value: (_ for _ in ()).throw(ValueError("nonfinite metadata"))), raw


def wheel_metadata(path, name, version):
    """Read only bounded archive metadata; never extract/import package code."""
    path = ordinary(path)
    if not re.fullmatch(r"[A-Za-z0-9_.+-]+\.whl", path.name) or path.stat().st_size > 128 * 1024 * 1024:
        raise ValueError("wheel name/size is not registered")
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        if not entries or len(entries) > 32768:
            raise ValueError("wheel entry bound")
        candidates, seen = [], set()
        for entry in entries:
            parts = PurePosixPath(entry.filename.rstrip("/")).parts
            if (not parts or entry.filename.startswith("/") or "\\" in entry.filename or ":" in entry.filename
                    or any(part in {".", "..", ""} for part in entry.filename.rstrip("/").split("/"))
                    or entry.filename.casefold() in seen or stat.S_IFMT(entry.external_attr >> 16) not in {0, stat.S_IFREG, stat.S_IFDIR}):
                raise ValueError("unsafe wheel member")
            seen.add(entry.filename.casefold())
            if len(parts) == 2 and parts[0].endswith(".dist-info") and parts[1] == "METADATA":
                if entry.file_size > 2 * 1024 * 1024:
                    raise ValueError("wheel METADATA bound")
                candidates.append(archive.read(entry))
        if len(candidates) != 1:
            raise ValueError("one wheel METADATA required")
    parsed = BytesParser(policy=policy.default).parsebytes(candidates[0])
    if (len(parsed.get_all("Name", [])) != 1 or len(parsed.get_all("Version", [])) != 1
            or normalized(parsed["Name"]) != name or parsed["Version"] != version):
        raise ValueError("wheel METADATA identity differs")
    return {"metadata_sha256": sha(candidates[0]), "metadata_name": parsed["Name"], "metadata_version": parsed["Version"],
            "requires_python": parsed.get("Requires-Python"), "requires_dist": parsed.get_all("Requires-Dist", [])}


def requirements_projection(records):
    names, lines = set(), []
    for item in sorted(records, key=lambda item: item["name"]):
        name, version, digest = item["name"], item["version"], item["wheel_sha256"]
        if (not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name) or name in names
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+!-]{0,100}", version)
                or not re.fullmatch(r"[0-9a-f]{64}", digest)):
            raise ValueError("one exact hashed wheel per registered distribution is required")
        names.add(name)
        lines.append(name + "==" + version + " --hash=sha256:" + digest)
    return ("\n".join(lines) + "\n").encode("ascii")


INVENTORY = r'''
import hashlib,importlib.metadata,json,os,pathlib,stat,sys,sysconfig,time
def files(root):
    root=pathlib.Path(root)
    if not root.is_dir() or root.is_symlink(): raise RuntimeError('parser directory required')
    result={}
    for path in sorted(root.rglob('*')):
        info=path.lstat()
        if stat.S_ISLNK(info.st_mode): raise RuntimeError('parser symlink denied')
        if path.is_file(): result[path.relative_to(root).as_posix()]=hashlib.sha256(path.read_bytes()).hexdigest()
    if not result: raise RuntimeError('parser files empty')
    return result
records=[]
for dist in importlib.metadata.distributions(path=[sysconfig.get_paths()['purelib']]):
    metadata=pathlib.Path(dist._path)/'METADATA'
    if not metadata.is_file() or metadata.is_symlink(): raise RuntimeError('installed distribution metadata missing')
    records.append({'name':dist.metadata['Name'],'version':dist.version,'metadata_sha256':hashlib.sha256(metadata.read_bytes()).hexdigest()})
value={'python_version':sys.version,'installed_distributions':sorted(records,key=lambda v:v['name'].lower()),'parser_files':files('/opt/d4-parser')}
report=pathlib.Path('/opt/d4-install/install-report.json')
if report.exists(): value['pip_install_report']=json.loads(report.read_text())
pending=pathlib.Path('/out/inventory.pending')
with pending.open('x') as stream:
    json.dump(value,stream,sort_keys=True);stream.flush();os.fsync(stream.fileno())
if pathlib.Path('/out/inventory.json').exists(): raise RuntimeError('original inventory already exists')
pending.rename('/out/inventory.json')
time.sleep(60)
'''.strip()


class ApplicationJob(Job):
    def __init__(self, args):
        super().__init__(args.job)
        self.args, self.inventory_cleanups = args, []
        self.labels = preparation_labels(self.directory.name, args.project)

    def frozen(self):
        platform = ordinary(self.args.platform_root, directory=True)
        fixed, raw = json_input(self.args.baseline_path, expected_sha=PLATFORM_SHA)
        if fixed.get("schema") != "project-portability-baseline/v1":
            raise ValueError("original frozen release required")
        files = {}
        for path in sorted(platform.rglob("*")):
            ordinary(path, directory=path.is_dir())
            if path.is_file():
                files[path.relative_to(platform).as_posix()] = sha(path.read_bytes())
        if fixed["files"] != files or len(files) != 42:
            raise ValueError("frozen platform bytes or collection changed")
        return {"baseline_sha256": sha(raw), "files": files}

    def sources(self):
        selected = RECIPES[self.args.project]
        recipe, expected_raw = json_input(Path(self.args.recipe_root) / (self.args.project + ".expected-environment.json"), expected_sha=selected["expected_sha"])
        upstream, upstream_raw = json_input(WHEELHOUSE / (self.args.project + ".upstream-wheel-files.json"), expected_sha=selected["upstream_sha"])
        bindings, bindings_raw = json_input(WHEELHOUSE / "source-bindings.json", expected_sha=SOURCE_BINDINGS_SHA)
        downloads, download_raw = json_input(WHEELHOUSE / "download-reconciled-result.json", expected_sha=DOWNLOAD_SHA)
        if (recipe.get("schema") != "d4-static-environment-selection/v1" or recipe["project"] != self.args.project
                or len(recipe["packages"]) != selected["count"] or len(upstream["files"]) != selected["upstream_count"]
                or downloads.get("schema") != "d4-fixed-upstream-wheel-reconciled/v1" or downloads.get("successful") is not True
                or downloads.get("counts") != {"inventree": 168, "paperless": 130}):
            raise ValueError("complete fixed two-project recipe and upstream acquisition required")
        baseline_path = ordinary(self.args.environment_baseline)
        baseline, baseline_raw = json_input(baseline_path, expected_sha=LOCAL_BASELINE_SHA)
        approval, approval_raw = json_input(self.args.approval_file)
        result, result_raw = json_input(baseline_path.parent / "result.json")
        local = baseline.get("locally_built", [])
        if (baseline.get("schema") != "d4-locally-built-environment-baseline/v1" or baseline.get("platform_baseline_sha256") != PLATFORM_SHA
                or baseline.get("choice_doc_sha256") != CHOICE_SHA or baseline.get("manifest_sha256") != FINITE_MANIFEST_SHA
                or baseline.get("approval_sha256") != sha(approval_raw) or approval.get("confirmed") is not True
                or approval.get("choice_doc_sha256") != CHOICE_SHA or approval.get("manifest_sha256") != FINITE_MANIFEST_SHA
                or {(p["name"], p["version"]): p["sdist_sha256"] for p in approval.get("packages", [])} != ALLOWED_LOCAL
                or len(local) != 5 or {(p["name"], p["version"]): p["sdist_sha256"] for p in local} != ALLOWED_LOCAL
                or result.get("successful") is not True or len(result.get("trials", [])) != 10
                or result.get("cleanup", {}).get("confirmed") is not True or result.get("verified_pairs") != local):
            raise ValueError("approved five-package successful double-build source chain required")
        local_map = {(item["name"], item["version"]): item for item in local}
        trials = result["trials"]
        if any(item.get("cleanup", {}).get("confirmed") is not True for item in trials):
            raise ValueError("original source build cleanup remains unresolved")
        for key, item in local_map.items():
            pair = [trial for trial in trials if (trial["name"], trial["version"]) == key]
            if ({trial["trial"] for trial in pair} != {1, 2} or len(pair) != 2 or item.get("source") != "locally-built from sdist"
                    or item.get("repeated_bytes_identical") is not True or item.get("source_date_epoch") != 1761091200):
                raise ValueError("two actual reproducible wheel trials required")
            for trial in pair:
                output = ordinary(Path(trial["output_absolute"]) / "wheels", directory=True)
                if not output.is_relative_to(baseline_path.parent):
                    raise ValueError("local wheel trial escaped its original build batch")
                files = list(output.iterdir())
                if len(files) != 1 or sha(ordinary(files[0]).read_bytes()) != item["wheel_sha256"]:
                    raise ValueError("original two trial wheel bytes no longer match")
        audit, audit_raw = json_input(self.args.metadata_audit, expected_sha=self.args.metadata_audit_sha256)
        if (audit.get("schema") != "d4-complete-wheel-metadata-audit/v1" or audit.get("successful") is not True
                or audit.get("counts") != {"inventree": 170, "paperless": 133} or audit.get("issues") != []):
            raise ValueError("actual complete wheel METADATA closure audit is required")
        audit_map = {(item["project"], item["filename"]): item for item in audit["files"]}
        if len(audit_map) != 303:
            raise ValueError("all 303 selected actual wheel records required")
        downloaded = {(item["project"], item["filename"]): item for item in downloads["files"]}
        originals = {(item["name"], item["version"]): item for item in upstream["files"]}
        sources, seen = [], set()
        for item in recipe["packages"]:
            key = item["name"], item["version"]
            if key[0] != normalized(key[0]) or key[0] in seen:
                raise ValueError("duplicate or noncanonical selected distribution")
            seen.add(key[0])
            if key in local_map:
                origin = local_map[key]
                if item.get("source_sha256") != origin["sdist_sha256"] or item.get("wheel_sha256") is not None:
                    raise ValueError("pending recipe differs from its approved locked sdist")
                path, digest = ordinary(origin["wheel_path"]), origin["wheel_sha256"]
                if not path.is_relative_to(baseline_path.parent):
                    raise ValueError("local product path escaped its frozen build batch")
                chain = {"source": "locally-built from sdist", **origin, "original_recipe_record": item}
            else:
                origin = originals.get(key)
                if origin != item:
                    raise ValueError("original upstream record differs from pinned recipe")
                acquisition = downloaded.get((self.args.project, item["filename"]))
                path, digest = ordinary(WHEELHOUSE / self.args.project / item["filename"]), item["sha256"]
                if (not acquisition or acquisition.get("verified") is not True or acquisition.get("sha256") != digest
                        or acquisition.get("url") != item["url"] or Path(acquisition["path"]) != path):
                    raise ValueError("original upstream acquisition chain differs")
                chain = {"source": item["source"], "original_recipe_record": item, "download_record": acquisition}
            raw = path.read_bytes()
            if sha(raw) != digest:
                raise ValueError("selected original wheel bytes changed")
            metadata = wheel_metadata(path, *key)
            reviewed = audit_map.get((self.args.project, path.name))
            if (not reviewed or normalized(reviewed["name"]) != key[0] or reviewed["version"] != key[1]
                    or reviewed["wheel_sha256"] != digest or reviewed["metadata_sha256"] != metadata["metadata_sha256"]):
                raise ValueError("actual wheel metadata differs from completed closure audit")
            sources.append({"name": key[0], "version": key[1], "filename": path.name, "wheel_sha256": digest,
                "size_bytes": len(raw), "original_path": str(path), **metadata, "provenance": chain})
        self.inputs = {"project": self.args.project, "packages": sources, "original_input_sha256": {
            "expected_recipe": sha(expected_raw), "upstream_recipe": sha(upstream_raw), "source_bindings": sha(bindings_raw),
            "download_reconciliation": sha(download_raw), "local_environment_baseline": sha(baseline_raw),
            "source_build_result": sha(result_raw), "user_approval": sha(approval_raw), "complete_metadata_audit": sha(audit_raw)},
            "source_bindings": bindings, "locally_built": [local_map[key] for key in local_map if key[0] in seen]}
        return sources

    def inventory(self, image, label):
        out = self.directory / (label + "-inventory-output"); out.mkdir(mode=0o777); os.chmod(out, 0o777)
        name = "d4-app-inventory-" + uuid4().hex
        argv = ["create", "--pull", "never", "--name", name, "--network", "none", "--ipc", "none", "--read-only", "--user", "10001:10001",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "64", "--memory", "256m", "--cpus", "1",
            "--mount", "type=bind,src=" + str(out) + ",dst=/out", "--entrypoint", "/usr/local/bin/python"]
        for key, value in self.labels.items():
            argv.extend(["--label", key + "=" + value])
        argv.extend([image, "-I", "-S", "-B", "-c", INVENTORY])
        self.creation_attempted = True
        save(self.directory / (label + "-inventory-create-intended.json"), {"argv": argv, "name": name, "image": image})
        identifier = self.docker(argv).stdout.decode().strip()
        inspected = json.loads(self.docker(["inspect", identifier]).stdout)
        if len(inspected) != 1:
            raise ValueError("one exact inventory container required")
        self.handle = {"id": inspected[0]["Id"], "created": inspected[0]["Created"], "image": image, "name": name}
        save(self.directory / (label + "-inventory-handle.json"), self.handle)
        try:
            self.owned()
            self.docker(["start", identifier])
            state = self.owned()["State"]
            self.original = process_identity(state["Pid"]) if state["Running"] and state["Pid"] > 0 else None
            if self.original is None:
                raise RuntimeError("original inventory host PID was not captured")
            end = time.monotonic() + 15
            while not (out / "inventory.json").exists() and time.monotonic() < end:
                time.sleep(.05)
            value, _ = json_input(out / "inventory.json")
            save(self.directory / (label + "-inventory.json"), value)
        finally:
            super().close()
            closed = {**self.cleanup, "attempts": list(self.cleanup["attempts"])}
            self.inventory_cleanups.append({"label": label, **closed})
            save(self.directory / (label + "-inventory-cleanup.json"), closed)
            if closed["confirmed"] is True:
                # An unrelated metadata error must not cause a second close of
                # an already removed original resource and erase the stop fact.
                self.handle, self.creation_attempted = None, False
                self.cleanup = {"attempts": [], "confirmed": False}
        if closed["confirmed"] is not True:
            raise RuntimeError("inventory runtime cleanup remains unconfirmed")
        return value

    def prepare(self):
        frozen = self.frozen()
        sources = self.sources()
        base_inspect = json.loads(self.docker(["image", "inspect", BASE]).stdout)
        if len(base_inspect) != 1 or base_inspect[0]["Id"] != BASE:
            raise ValueError("original immutable parserbase image missing")
        require_clean_execution_labels(base_inspect[0])
        save(self.directory / "base-image-inspect.json", base_inspect)
        base_inventory = self.inventory(BASE, "base")
        if not base_inventory["python_version"].startswith("3.12.15 "):
            raise ValueError("actual prepared interpreter differs")
        context = self.directory / "context"; context.mkdir(mode=0o700)
        wheels = context / "wheels"; wheels.mkdir(mode=0o700)
        for item in sources:
            raw = ordinary(item["original_path"]).read_bytes()
            if sha(raw) != item["wheel_sha256"]:
                raise ValueError("original wheel changed before context copy")
            write(wheels / item["filename"], raw)
        projection = requirements_projection(sources)
        write(context / "installation-projection.txt", projection)
        save(self.directory / "installation-provenance.json", {**self.inputs, "installation_projection_sha256": sha(projection),
            "original_locks_modified": False, "base_image_id": BASE, "parser_files_before": base_inventory["parser_files"]})
        argv = ["/usr/local/bin/python", "-I", "-B", "-m", "pip", "install", "--disable-pip-version-check", "--force-reinstall",
            "--require-hashes", "--no-deps", "--no-index", "--only-binary=:all:", "--no-cache-dir", "--no-compile",
            "--find-links=/opt/d4-install/wheels", "--report=/opt/d4-install/install-report.json", "-r", "/opt/d4-install/installation-projection.txt"]
        save(self.directory / "pip-install-argv.json", {"argv": argv, "network": "none", "project_execution": False})
        dockerfile = "FROM " + BASE + "\nCOPY wheels/ /opt/d4-install/wheels/\nCOPY installation-projection.txt /opt/d4-install/installation-projection.txt\nRUN " + json.dumps(argv) + "\n"
        write(context / "Dockerfile", dockerfile.encode("utf-8"))
        self.build_pending = True
        build = ["build", "--network", "none", "--pull=false", "--rm", "--force-rm", "--iidfile", str(self.directory / "image-id")]
        for key, value in self.labels.items():
            build.extend(["--label", key + "=" + value])
        build.extend(["--file", str(context / "Dockerfile"), str(context)])
        self.docker(build, timeout=300)
        self.build_pending = False
        image = (self.directory / "image-id").read_text().strip()
        inspected = json.loads(self.docker(["image", "inspect", image]).stdout)
        if len(inspected) != 1 or inspected[0]["Id"] != image or any(inspected[0]["Config"]["Labels"].get(k) != v for k, v in self.labels.items()):
            raise ValueError("built application image identity differs")
        reserved_image_labels = require_clean_execution_labels(inspected[0])
        save(self.directory / "application-image-inspect.json", inspected)
        actual = self.inventory(image, "application")
        if actual["parser_files"] != base_inventory["parser_files"]:
            raise ValueError("frozen isolated /opt/d4-parser bytes changed")
        installed = {normalized(item["name"]): item for item in actual["installed_distributions"]}
        if len(installed) != len(actual["installed_distributions"]):
            raise ValueError("duplicate installed distribution identity")
        for item in sources:
            observed = installed.get(item["name"])
            if (not observed or observed["version"] != item["version"] or observed["metadata_sha256"] != item["metadata_sha256"]):
                raise ValueError("actual installed distribution metadata differs from original wheel")
        report = actual.get("pip_install_report")
        if not report or len(report.get("install", [])) != len(sources):
            raise ValueError("every selected wheel must really be installed from its exact hash")
        report_map = {normalized(item["metadata"]["name"]): item for item in report["install"]}
        for item in sources:
            recorded = report_map.get(item["name"])
            if (not recorded or recorded["metadata"]["version"] != item["version"]
                    or recorded["download_info"]["archive_info"]["hashes"].get("sha256") != item["wheel_sha256"]
                    or recorded["download_info"]["url"] != "file:///opt/d4-install/wheels/" + item["filename"]):
                raise ValueError("pip installation provenance differs from exact selected wheel bytes")
        if self.frozen() != frozen:
            raise ValueError("original platform changed during dependency image preparation")
        save(self.directory / "pip-install-report.json", report)
        return {"project": self.args.project, "image_id": image, "base_image_id": BASE, "platform_baseline_sha256": PLATFORM_SHA,
            "preparation_label_namespace": PREPARATION_LABEL_PREFIX, "execution_reserved_image_labels": reserved_image_labels,
            "selected_installed_count": len(sources), "all_installed_distributions": actual["installed_distributions"],
            "base_distributions": base_inventory["installed_distributions"], "parser_files_unchanged": True,
            "parser_files_sha256": sha(canonical(actual["parser_files"])), "input_provenance": self.inputs,
            "original_locks_modified": False, "project_executions": 0, "source_builds": 0, "network_inside_build": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", choices=tuple(RECIPES), required=True)
    parser.add_argument("--job", type=Path)
    parser.add_argument("--recipe-root", type=Path, default=WHEELHOUSE)
    parser.add_argument("--environment-baseline", type=Path)
    parser.add_argument("--approval-file", type=Path)
    parser.add_argument("--metadata-audit", type=Path)
    parser.add_argument("--metadata-audit-sha256")
    parser.add_argument("--platform-root", type=Path)
    parser.add_argument("--baseline-path", type=Path)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args(argv)
    if not args.execute:
        print(json.dumps({"action": "prepare-only", "project": args.project, "read_files": False, "written_files": False,
            "network_requests": 0, "installs": 0, "project_executions": 0, "source_builds": 0, "fixed_count": RECIPES[args.project]["count"]}))
        return 0
    if any(getattr(args, name) is None for name in ("job", "environment_baseline", "approval_file", "metadata_audit", "metadata_audit_sha256", "platform_root", "baseline_path")):
        parser.error("execute requires complete original evidence paths and frozen platform")
    signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(TimeoutError("bounded application-image preparation expired")))
    signal.alarm(600)
    job = ApplicationJob(args)
    started, begin = datetime.now(timezone.utc).isoformat(), time.monotonic()
    result = {"schema": "d4-application-image-preparation/v1", "project": args.project, "started_at": started,
        "project_executions": 0, "source_builds": 0, "limitations": ["Dependency environment preparation only, no project import/test/schema/management execution.",
            "No source locks are changed; local wheel SHA installation projection is distinct from original upstream hashes."]}
    try:
        result.update(job.prepare())
    except Exception as exc:
        result.update(error_type=type(exc).__name__, error_message=str(exc)[:512])
    finally:
        signal.alarm(0)
        job.close()
        result["cleanup"] = {"inventories": job.inventory_cleanups, "final": job.cleanup,
            "confirmed": job.cleanup["confirmed"] and all(item["confirmed"] for item in job.inventory_cleanups)}
        result["finished_at"] = datetime.now(timezone.utc).isoformat()
        result["machine_elapsed_seconds"] = round(time.monotonic() - begin, 6)
        result["successful"] = "image_id" in result and "error_type" not in result and result["cleanup"]["confirmed"]
        save(args.job / "result.json", result)
    print(json.dumps({"successful": result["successful"], "project": args.project, "image_id": result.get("image_id"),
        "cleanup_confirmed": result["cleanup"]["confirmed"], "error_type": result.get("error_type"), "result": str(args.job / "result.json")}))
    return 0 if result["successful"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
