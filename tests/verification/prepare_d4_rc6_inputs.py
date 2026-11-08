# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Publish only the approved six RC6 readiness inputs; inert without --execute.

This external operator uses the existing pinned Kali SSH transport. It neither
imports project code nor starts containers, services, tests or database work.
Every destination is new; an incomplete attempt is retained and never resumed
by overwriting it. The old registry and its original six files are read only.
"""
from __future__ import annotations
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

import argparse
import base64
import copy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from uuid import uuid4


SESSION = "6a76cca0b89a"
GUEST_ROOT = Path("/srv/quality-platform-d4-" + SESSION)
OLD_REGISTRY = "registries/pending-rc2-v1.json"
OLD_REGISTRY_SHA = "528ae07d10f3b09560c94b12389f4a2fce173c2eb1723b99f611ef0938128b9a"
NEW_REGISTRY = "registries/pending-rc6-v1.json"
BASELINE = "input-baselines/readiness15-v1.json"
BASELINE_SHA = "fe901e0fcaaf2c7ce866912478e6c1140f2996eb59985ba5ea7fdab02306c532"
APPROVAL = "approvals/readiness-v2/confirmation.json"
APPROVAL_SHA = "391a55e8f3b1862a81e76dc25569a173076ca3d36c5f8214741d30bc8b61fa5c"
SPECIFICATION = "approvals/readiness-v2/specification-original.md"
SPECIFICATION_SHA = "c2db70356f1d465cee9700801dc442f448173bb2c39e3fa0aaba3bf54c8f70ef"
CONFIG_ROOT = "project-configs/readiness15-v1"
TOOL_ROOT = "operator/prepare-rc6-inputs-v1"
NAMES = ("startup.yaml", "identity_data.yaml", "business_rules.yaml")
PROJECTS = {
    "inventree": {
        "tree": "3c170b5f91bec5fe519a7d473da68c192568422500a62636859ea37683f73c7c",
        "revision": "b9793b0a1fb803f2d2833d58ac77e6020acc5381",
        "source": "runtime/d4/projects/inventree-b9793b0a1fb8/source"},
    "paperless": {
        "tree": "3df4981acd89332c721e372f0fc0fe1a305749f7e922ddfb1795b4a7937c5f56",
        "revision": "c5bb5b237baffa6cf2d9077265ba0d2a413a4bcc",
        "source": "runtime/d4/projects/paperless-c5bb5b237baf/source"},
}


def require(condition, code):
    if not condition:
        raise ValueError(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2,
                       allow_nan=False) + "\n").encode("utf-8")


def json_value(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("NONFINITE_JSON")))


def nonlink(path, *, must_exist=False, directory=False):
    path = Path(path).absolute()
    require(".." not in path.parts, "PATH_TRAVERSAL_DENIED")
    for component in (*reversed(path.parents), path):
        try:
            info = component.lstat()
        except FileNotFoundError:
            if must_exist:
                raise ValueError("REQUIRED_INPUT_MISSING") from None
            continue
        require(not stat.S_ISLNK(info.st_mode) and
                not getattr(info, "st_file_attributes", 0) & 0x400, "LINK_PATH_DENIED")
        if component != path:
            require(stat.S_ISDIR(info.st_mode), "PARENT_NOT_DIRECTORY")
    if must_exist:
        info = path.lstat()
        require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode),
                "INPUT_KIND_INVALID")
    return path


def read_file(path, *, maximum=2 * 1024 * 1024):
    path = nonlink(path, must_exist=True)
    require(path.stat().st_size <= maximum, "INPUT_SIZE_LIMIT")
    with path.open("rb") as stream:
        raw = stream.read(maximum + 1)
    require(len(raw) <= maximum, "INPUT_SIZE_LIMIT")
    return raw


def validate_diff(project, name, original, revised, baseline):
    record = baseline["files"][project + "/" + name]
    require(sha(original) == record["original_sha256"], "ORIGINAL_CONFIG_SHA_MISMATCH")
    require(sha(revised) == record["sha256"], "REVISED_CONFIG_SHA_MISMATCH")
    if name == "startup.yaml":
        expected, replacements = re.subn(rb"(?m)^  interval_seconds: 2(?=\r?$)",
                                          b"  interval_seconds: 15", original)
        require(replacements == 1 and revised == expected and record["changed"] is True,
                "ONLY_APPROVED_INTERVAL_CHANGE_ALLOWED")
        binding = PROJECTS[project]
        require(("  tree_sha256: " + binding["tree"]).encode() in original and
                ("  revision: " + binding["revision"]).encode() in original,
                "ORIGINAL_STARTUP_SOURCE_BINDING_MISMATCH")
    else:
        require(original == revised and record["changed"] is False, "UNCHANGED_CONFIG_BYTES_REQUIRED")


def validate_inputs(files):
    expected = {f"{CONFIG_ROOT}/{project}/{name}" for project in PROJECTS for name in NAMES}
    require(set(files) == expected | {BASELINE, APPROVAL, SPECIFICATION}, "EXACT_NINE_INPUTS_REQUIRED")
    require(sha(files[BASELINE]) == BASELINE_SHA, "APPROVED_BASELINE_SHA_MISMATCH")
    require(sha(files[APPROVAL]) == APPROVAL_SHA, "APPROVAL_SHA_MISMATCH")
    require(sha(files[SPECIFICATION]) == SPECIFICATION_SHA, "SPECIFICATION_SHA_MISMATCH")
    baseline, approval = json_value(files[BASELINE]), json_value(files[APPROVAL])
    require(baseline.get("schema") == "d4-approved-input-revision/v1" and
            set(baseline.get("files", {})) == {f"{p}/{n}" for p in PROJECTS for n in NAMES},
            "BASELINE_SHAPE_INVALID")
    require(approval.get("schema") == "d4-readiness-user-approval/v1" and
            approval.get("specification_section") == 8 and
            approval.get("specification_original_sha256") == SPECIFICATION_SHA and
            approval.get("proposed_platform_version") == "0.4.0rc6" and
            approval.get("readiness") == {"attempts": 5, "timeout_seconds": 5, "interval_seconds": 15} and
            approval.get("source_locks_images_oracles_unchanged") is True, "APPROVAL_BINDING_INVALID")
    for project in PROJECTS:
        for name in NAMES:
            require(sha(files[f"{CONFIG_ROOT}/{project}/{name}"]) == baseline["files"][f"{project}/{name}"]["sha256"],
                    "NEW_INPUT_SHA_MISMATCH")
    return baseline


def revise_registry(root, registry, originals, revised, baseline):
    require(registry.get("schema") == "d4-registry/v1" and registry.get("generation") == 1 and
            set(registry.get("projects", {})) == set(PROJECTS), "ORIGINAL_REGISTRY_SHAPE_INVALID")
    result = copy.deepcopy(registry)
    for project, source in PROJECTS.items():
        entry = registry["projects"][project]
        require(entry.get("prepared") is False and type(entry.get("environment")) is dict,
                "ORIGINAL_PENDING_REQUIRED")
        require(entry.get("config_dir") == str(root / "project-configs" / project) and
                entry.get("source_root") == str(root / source["source"]) and
                entry.get("source_tree_sha256") == source["tree"], "ORIGINAL_SOURCE_PATH_BINDING_INVALID")
        require(type(entry.get("config_sha256")) is dict and set(entry["config_sha256"]) == set(NAMES),
                "ORIGINAL_CONFIG_HASH_MAP_INVALID")
        for name in NAMES:
            record = baseline["files"][project + "/" + name]
            require(entry["config_sha256"][name] == record["original_sha256"], "ORIGINAL_REGISTRY_CONFIG_SHA_MISMATCH")
            validate_diff(project, name, originals[project + "/" + name],
                          revised[f"{CONFIG_ROOT}/{project}/{name}"], baseline)
        result["projects"][project]["config_dir"] = str(root / CONFIG_ROOT / project)
        result["projects"][project]["config_sha256"]["startup.yaml"] = baseline["files"][project + "/startup.yaml"]["sha256"]
    # The projection changes exactly two paths and two startup hashes. Every
    # original environment/source/prepared/snapshot field remains an equal value.
    reconstructed = copy.deepcopy(result)
    for project in PROJECTS:
        for field in ("config_dir", "config_sha256"):
            reconstructed["projects"][project][field] = copy.deepcopy(registry["projects"][project][field])
    require(reconstructed == registry, "UNAPPROVED_REGISTRY_CHANGE")
    return result


def fresh(path):
    path = nonlink(path)
    try:
        path.lstat()
    except FileNotFoundError:
        return path
    raise ValueError("OUTPUT_ALREADY_EXISTS")


def write_new(path, raw):
    path = fresh(path)
    missing = []
    parent = path.parent
    while not parent.exists():
        missing.append(parent)
        parent = parent.parent
    nonlink(parent, must_exist=True, directory=True)
    for directory in reversed(missing):
        directory.mkdir(mode=0o700)
        nonlink(directory, must_exist=True, directory=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
        if hasattr(os, "fchmod"):
            os.fchmod(stream.fileno(), 0o444)
        else:
            os.chmod(path, 0o444)
    if os.name == "posix":
        descriptor = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def publish_guest(payload, tool_raw):
    root = nonlink(GUEST_ROOT, must_exist=True, directory=True)
    require(json_value(read_file(root / "owner.json")).get("session") == SESSION, "OWNER_SESSION_MISMATCH")
    require(type(payload) is dict and set(payload) == {"files", "tool_sha256"} and
            sha(tool_raw) == payload["tool_sha256"], "OPERATOR_TOOL_BINDING_INVALID")
    files = {name: base64.b64decode(raw, validate=True) for name, raw in payload["files"].items()}
    baseline = validate_inputs(files)
    original_raw = read_file(root / OLD_REGISTRY)
    require(sha(original_raw) == OLD_REGISTRY_SHA, "ORIGINAL_PENDING_SHA_MISMATCH")
    registry = json_value(original_raw)
    originals = {f"{project}/{name}": read_file(root / "project-configs" / project / name)
                 for project in PROJECTS for name in NAMES}
    result_registry = revise_registry(root, registry, originals, files, baseline)
    files[NEW_REGISTRY] = encoded(result_registry)
    files[TOOL_ROOT + "/prepare_d4_rc6_inputs.py"] = tool_raw
    files[TOOL_ROOT + "/invocation.json"] = encoded({"schema": "d4-rc6-input-invocation/v1",
        "old_registry": OLD_REGISTRY, "old_registry_sha256": OLD_REGISTRY_SHA,
        "tool_sha256": sha(tool_raw), "input_sha256": {name: sha(raw) for name, raw in files.items()}})
    result_path = root / TOOL_ROOT / "result.json"
    # Validate every original and every output before the first mkdir/write.
    for directory in (root / CONFIG_ROOT, root / "approvals/readiness-v2", root / TOOL_ROOT):
        fresh(directory)
    for name in files:
        fresh(root / name)
    fresh(result_path)
    original_hashes = {OLD_REGISTRY: sha(original_raw), **{f"project-configs/{name}": sha(raw) for name, raw in originals.items()}}
    for name, raw in files.items():
        write_new(root / name, raw)
    require(all(sha(read_file(root / name)) == digest for name, digest in original_hashes.items()),
            "ORIGINAL_INPUT_CHANGED_DURING_PUBLICATION")
    require(all(read_file(root / name) == raw for name, raw in files.items()), "PUBLISHED_BYTES_MISMATCH")
    result = {"schema": "d4-rc6-input-preparation/v1", "prepared": True,
        "recorded_at": datetime.now(timezone.utc).isoformat(), "pending_registry": str(root / NEW_REGISTRY),
        "pending_registry_sha256": sha(files[NEW_REGISTRY]), "input_baseline_sha256": BASELINE_SHA,
        "files": {str(root / name): sha(raw) for name, raw in files.items()},
        "originals": original_hashes, "changed_yaml_files": 2, "unchanged_yaml_files": 4,
        "old_inputs_unchanged": True, "source_tree_fields_unchanged": True,
        "source_tree_sha256": {p: item["tree"] for p, item in PROJECTS.items()},
        "source_tree_rehashed": False, "container_actions": 0, "database_writes": 0}
    write_new(result_path, encoded(result))
    return {**result, "result_path": str(result_path), "result_sha256": sha(read_file(result_path))}


def local_payload(root):
    root = Path(root)
    files = {f"{CONFIG_ROOT}/{project}/{name}": read_file(working_path(root, 'verification/projects/d4-readiness15') / project / name)
             for project in PROJECTS for name in NAMES}
    for name in (BASELINE, APPROVAL, SPECIFICATION):
        files[name] = read_file(root / "runtime/d4" / name)
    baseline = validate_inputs(files)
    for project in PROJECTS:
        for name in NAMES:
            validate_diff(project, name, read_file(working_path(root, 'verification/projects/d4') / project / name),
                          files[f"{CONFIG_ROOT}/{project}/{name}"], baseline)
    tool_raw = read_file(Path(__file__))
    return {"files": {name: base64.b64encode(raw).decode("ascii") for name, raw in files.items()},
            "tool_sha256": sha(tool_raw)}, tool_raw


def guest_script(payload, tool_raw):
    return ("import base64,json,types\n"
            "source=base64.b64decode(" + repr(base64.b64encode(tool_raw).decode("ascii")) + ",validate=True)\n"
            "module=types.ModuleType('d4_rc6_approved_input_operator')\n"
            "exec(compile(source,'prepare_d4_rc6_inputs.py','exec'),module.__dict__)\n"
            "print(json.dumps(module.publish_guest(" + repr(payload) + ",source),ensure_ascii=False))\n")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args(argv)
    if not args.execute:
        print(json.dumps({"prepared_only": True, "task_io": 0, "container_actions": 0, "database_writes": 0}))
        return 0
    root = Path(__file__).resolve().parents[2]
    payload, tool_raw = local_payload(root)
    script = guest_script(payload, tool_raw)
    batch = root / "runtime/d4/input-preparations" / ("rc6-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8])
    batch.mkdir(parents=True, exist_ok=False)
    for name, raw in {"prepare_d4_rc6_inputs.py": tool_raw, "guest-script.py": script.encode("utf-8"),
                      "invocation.json": encoded({"tool_sha256": sha(tool_raw), "guest_script_sha256": sha(script.encode("utf-8")),
                                                   "input_sha256": {n: sha(base64.b64decode(v)) for n, v in payload["files"].items()}})}.items():
        write_new(batch / name, raw)
    from d4_remote import run_python
    response = run_python(script, label="prepare-exclusive-rc6-inputs", timeout_seconds=45)
    write_new(batch / "transport-result.json", encoded(response))
    print(json.dumps({**response, "local_originals": str(batch)}, ensure_ascii=False))
    return 0 if response["exit_code"] == 0 and not response["timed_out"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
