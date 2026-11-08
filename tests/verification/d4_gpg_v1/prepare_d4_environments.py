"""Prepare the two already-selected D4 environments, outside the platform.

Default: no task reads, writes, network, daemon or project execution. --execute
only validates local frozen inputs and writes NEW registry/settings/manifest
files. It never builds, installs, queries Docker, connects to PG, starts services
or imports an application. Both original three-YAML configurations are kept.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
from uuid import uuid4


ROOT = Path("/srv/quality-platform-d4-6a76cca0b89a")
PLATFORM_VERSION = "0.4.0rc2"
BASELINE = "e176b88268b6e1c62b1abb2c85d74c6b5409735fd89d3a646c4dc019b32b77de"
PROFILE_VERSIONS = {"rc2": PLATFORM_VERSION, "rc3": "0.4.0rc3", "rc4": "0.4.0rc4", "rc5": "0.4.0rc5", "rc6": "0.4.0rc6", "rc7": "0.4.0rc7", "rc7-gpg-v1": "0.4.0rc7"}
RC3_APPLICATION_IMAGES = {
    "inventree": "sha256:d853e2da72b65e6068e5f58562d93d377b451678e68def3b7e8bb1df3d8a0ce7",
    "paperless": "sha256:364480d769f9b8eb1b0cd93d1429c085cdec3047a39215bcecc264054a30c5af",
}
BUILD_PREPARATION_PLATFORM_BASELINE = "6baf79b42a9cfa47a8b9fc34b3cb02da73c57aedffcd45f17e0a48bd3d5d44d1"
IMAGE = re.compile(r"sha256:[0-9a-f]{64}\Z")
HEX = re.compile(r"[0-9a-f]{64}\Z")
REVISIONS = {"inventree": "b9793b0a1fb803f2d2833d58ac77e6020acc5381", "paperless": "c5bb5b237baffa6cf2d9077265ba0d2a413a4bcc"}
BUILT = {
    "inventree": {("django-mailbox", "4.10.1"): "9060a4ddc81d16aa699e266649c12eaf4f29671b5266352e2fad3043a6832b52",
        ("django-xforwardedfor-middleware", "2.0"): "16fd1cb27f33a5541b6f3e0b43afb1b7334a76f27a1255b69e14ec5c440f0b24"},
    "paperless": {("django-allauth", "65.12.1"): "662666ff2d5c71766f66b1629ac7345c30796813221184e13e11ed7460940c6a",
        ("img2pdf", "0.6.1"): "306e279eb832bc159d7d6294b697a9fbd11b4be1f799b14b3b2174fb506af289",
        ("langdetect", "1.0.9"): "cbc1fef89f8d062739774bd51eda3da3274006b3661d199c2655f6b3f6d605a0"}}
BUILT_FIELDS = {"name", "version", "source", "builder_image_digest", "sdist_sha256", "wheel_sha256", "source_date_epoch"}
COMMON = {"PATH": "/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TZ": "UTC",
    "TMPDIR": "/run-work/tmp", "HOME": "/run-work/home", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}
APPLICATION_ENV = {
    "inventree": {"DJANGO_SETTINGS_MODULE": "InvenTree.settings", "INVENTREE_CONFIG_FILE": "/run-work/config.yaml",
        "INVENTREE_DB_ENGINE": "sqlite3", "INVENTREE_DB_NAME": "/run-work/data/db.sqlite3",
        "INVENTREE_MEDIA_ROOT": "/run-work/media", "INVENTREE_STATIC_ROOT": "/run-work/static", "INVENTREE_BACKUP_DIR": "/run-work/backup",
        "INVENTREE_SECRET_KEY_FILE": "/run-work/secret_key.txt", "INVENTREE_OIDC_PRIVATE_KEY_FILE": "/run-work/oidc.pem",
        "INVENTREE_SITE_URL": "http://127.0.0.1:18786", "INVENTREE_ALLOWED_HOSTS": "127.0.0.1,localhost,testserver",
        "INVENTREE_PLUGINS_ENABLED": "False", "INVENTREE_PLUGIN_NOINSTALL": "True", "INVENTREE_SENTRY_ENABLED": "False",
        "INVENTREE_TRACING_ENABLED": "False", "INVENTREE_WRITE_LOG": "False", "INVENTREE_AUTO_UPDATE": "False"},
    "paperless": {"DJANGO_SETTINGS_MODULE": "paperless.settings", "PAPERLESS_DATA_DIR": "/run-work/data", "PAPERLESS_MEDIA_ROOT": "/run-work/media",
        "PAPERLESS_CONSUMPTION_DIR": "/run-work/consume", "PAPERLESS_LOGGING_DIR": "/run-work/log", "PAPERLESS_SCRATCH_DIR": "/run-work/tmp",
        "PAPERLESS_STATICDIR": "/run-work/static", "PAPERLESS_CACHE_BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        "PAPERLESS_DB_READ_CACHE_ENABLED": "no", "PAPERLESS_ENABLE_NLTK": "no", "PAPERLESS_DISABLE_DBHANDLER": "true",
        "PAPERLESS_ALLOWED_HOSTS": "127.0.0.1,localhost,testserver", "PAPERLESS_TIME_ZONE": "UTC", "PAPERLESS_OCR_LANGUAGE": "eng"}}
SOURCE_FILES = {"inventree": ("src/backend/InvenTree/manage.py", "src/backend/InvenTree/InvenTree/config.py",
    "src/backend/InvenTree/InvenTree/settings.py", "src/backend/InvenTree/InvenTree/setting/db_backend.py", "src/backend/InvenTree/config_template.yaml"),
    "paperless": ("src/manage.py", "src/paperless/settings.py", "pyproject.toml")}


class PreparationError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def require(condition, code):
    if not condition:
        raise PreparationError(code)


def execution_binding(revision, supplied_baseline):
    require(revision in PROFILE_VERSIONS, "ENVIRONMENT_PROFILE_REVISION_UNSUPPORTED")
    digest = supplied_baseline or (BASELINE if revision == "rc2" else None)
    require(type(digest) is str and HEX.fullmatch(digest), "ENVIRONMENT_EXPLICIT_FINAL_" + revision.upper() + "_BASELINE_REQUIRED")
    if revision == "rc2":
        require(digest == BASELINE, "ENVIRONMENT_ORIGINAL_RC2_BASELINE_REQUIRED")
    return PROFILE_VERSIONS[revision], digest


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def regular(path, *, directory=False):
    path = Path(path).absolute()
    require(".." not in path.parts and (path == ROOT or path.is_relative_to(ROOT)), "ENVIRONMENT_INPUT_OUTSIDE_OWNED_ROOT")
    for component in (*reversed(path.parents), path):
        info = component.lstat()
        require(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400, "ENVIRONMENT_LINK_DENIED")
    require(path.is_dir() if directory else path.is_file(), "ENVIRONMENT_INPUT_KIND_INVALID")
    return path


def read_json(path):
    path = regular(path)
    require(path.stat().st_size <= 8 * 1024 * 1024, "ENVIRONMENT_JSON_SIZE_LIMIT")
    raw = path.read_bytes()
    def pairs(values):
        result = {}
        for key, value in values:
            require(key not in result, "ENVIRONMENT_JSON_DUPLICATE_KEY")
            result[key] = value
        return result
    result = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
        parse_constant=lambda _: (_ for _ in ()).throw(PreparationError("ENVIRONMENT_JSON_NONFINITE")))
    encoded(result)
    return result


def file_sha(path, *, maximum=32 * 1024 * 1024):
    path = regular(path)
    require(path.stat().st_size <= maximum, "ENVIRONMENT_SOURCE_FILE_SIZE_LIMIT")
    value, size = hashlib.sha256(), 0
    with path.open("rb") as stream:
        while chunk := stream.read(65536):
            size += len(chunk)
            require(size <= maximum, "ENVIRONMENT_SOURCE_FILE_SIZE_LIMIT")
            value.update(chunk)
    return value.hexdigest()


def write_new(path, value):
    require(not path.exists(), "ENVIRONMENT_OUTPUT_ALREADY_EXISTS")
    with path.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False).encode("utf-8") + b"\n")
        stream.flush()
        os.fsync(stream.fileno())


def reviewed_image_environment(snapshot, image_id):
    require(type(image_id) is str and IMAGE.fullmatch(image_id), "ENVIRONMENT_IMMUTABLE_IMAGE_REQUIRED")
    require(type(snapshot) is list and len(snapshot) == 1 and type(snapshot[0]) is dict and snapshot[0].get("Id") == image_id, "ENVIRONMENT_IMAGE_INSPECT_BINDING_INVALID")
    config = snapshot[0].get("Config")
    require(type(config) is dict and not config.get("Volumes") and type(config.get("Env")) is list, "ENVIRONMENT_IMAGE_CONFIG_INVALID")
    labels = config.get("Labels") or {}
    require(type(labels) is dict and not any(key.startswith("quality-platform.d4.") for key in labels),
        "ENVIRONMENT_IMAGE_EXECUTION_RESERVED_LABELS_PRESENT")
    result = {}
    literal = {"PYTHONDONTWRITEBYTECODE": {"1"}, "PYTHONUNBUFFERED": {"1"}, "PYTHONUTF8": {"1"}, "PYTHONIOENCODING": {"utf-8"},
        "TZ": {"UTC"}, "LANG": {"C.UTF-8", "C.UTF8"}, "LC_ALL": {"C.UTF-8", "C.UTF8"}, "PIP_NO_INDEX": {"1"},
        "PIP_DISABLE_PIP_VERSION_CHECK": {"1"}, "PIP_NO_CACHE_DIR": {"1"}, "SOURCE_DATE_EPOCH": {"1761091200"}, "PYTHONHASHSEED": {"0"}}
    for entry in config["Env"]:
        require(type(entry) is str and "=" in entry and not any(ord(char) < 32 or ord(char) == 127 for char in entry), "ENVIRONMENT_IMAGE_ENV_INVALID")
        name, value = entry.split("=", 1)
        require(re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", name), "ENVIRONMENT_IMAGE_ENV_NAME_INVALID")
        require(name not in result, "ENVIRONMENT_IMAGE_ENV_DUPLICATE")
        if name == "PATH":
            require(value and set(value.split(":")) <= {"/usr/local/bin", "/usr/local/sbin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}, "ENVIRONMENT_IMAGE_PATH_UNREVIEWED")
        elif name == "PYTHON_VERSION":
            require(re.fullmatch(r"3\.12\.[0-9]{1,3}", value), "ENVIRONMENT_IMAGE_PYTHON_NOT_312")
        elif name in {"PYTHON_SHA256", "PYTHON_GET_PIP_SHA256"}:
            require(HEX.fullmatch(value), "ENVIRONMENT_IMAGE_PUBLIC_DIGEST_INVALID")
        elif name == "GPG_KEY":
            require(re.fullmatch(r"[0-9A-F]{40,64}", value), "ENVIRONMENT_IMAGE_PUBLIC_FINGERPRINT_INVALID")
        elif name in literal:
            require(value in literal[name], "ENVIRONMENT_IMAGE_ENV_VALUE_UNREVIEWED")
        else:
            raise PreparationError("ENVIRONMENT_IMAGE_ENV_NAME_UNREVIEWED:" + name[:64])
        result[name] = value
    require("PYTHON_VERSION" in result and "PATH" in result, "ENVIRONMENT_IMAGE_PYTHON_OR_PATH_UNRECORDED")
    return result | COMMON


def locally_built_records(baseline, supplied_hashes):
    require(type(baseline) is dict and baseline.get("schema") == "d4-locally-built-environment-baseline/v1"
        and baseline.get("platform_baseline_sha256") == BUILD_PREPARATION_PLATFORM_BASELINE and baseline.get("containers_retained_stopped") is True,
        "ENVIRONMENT_BUILDER_BASELINE_INVALID")
    required = {key: digest for group in BUILT.values() for key, digest in group.items()}
    records, seen = baseline.get("locally_built"), {}
    require(type(records) is list and len(records) == 5, "ENVIRONMENT_EXACT_FIVE_LOCAL_BUILDS_REQUIRED")
    require(set(supplied_hashes) == {key[0] for key in required}, "ENVIRONMENT_EXACT_FIVE_WHEEL_HASHES_REQUIRED")
    for item in records:
        require(type(item) is dict and BUILT_FIELDS | {"wheel_path", "repeated_bytes_identical"} <= set(item), "ENVIRONMENT_LOCAL_BUILD_RECORD_INVALID")
        key = item["name"], item["version"]
        require(key in required and key not in seen and item["sdist_sha256"] == required[key]
            and item["source"] == "locally-built from sdist" and item["repeated_bytes_identical"] is True
            and type(item["builder_image_digest"]) is str and IMAGE.fullmatch(item["builder_image_digest"]) and type(item["source_date_epoch"]) is int
            and item["source_date_epoch"] == 1761091200 and type(item["wheel_sha256"]) is str and HEX.fullmatch(item["wheel_sha256"]),
            "ENVIRONMENT_LOCAL_BUILD_PROVENANCE_INVALID")
        wheel = Path(item["wheel_path"])
        require(wheel.is_relative_to(ROOT / "sdist-builds") and wheel.suffix == ".whl", "ENVIRONMENT_LOCAL_WHEEL_PATH_INVALID")
        require(item["wheel_sha256"] == supplied_hashes[item["name"]] == file_sha(wheel), "ENVIRONMENT_LOCAL_WHEEL_BYTES_CHANGED")
        seen[key] = {name: item[name] for name in sorted(BUILT_FIELDS)}
    require(len({item["builder_image_digest"] for item in seen.values()}) == 1, "ENVIRONMENT_LOCAL_BUILDER_IMAGE_NOT_SINGLE")
    return {project: [seen[key] for key in sorted(packages)] for project, packages in BUILT.items()}


def environment(project, image_id, image_env, credential_ref, locally_built):
    base = image_env | APPLICATION_ENV[project]
    return {"schema": "d4-docker-environment/v1", "image_digest": image_id, "python": "/usr/local/bin/python", "port": 18786,
        "base_env": base, "role_env": {"initialize": {"DJANGO_SUPERUSER_EMAIL": "d4@local.invalid"}, "sut": {}, "helper": {}, "pytest": {}},
        "credential_env": {"initialize": {"DJANGO_SUPERUSER_USERNAME": {"credential_ref": credential_ref, "field": "username"},
            "DJANGO_SUPERUSER_PASSWORD": {"credential_ref": credential_ref, "field": "password"}}, "sut": {}, "helper": {}, "pytest": {}},
        "limits": {"memory_bytes": 1536 * 1024 ** 2, "cpus": "1", "pids_limit": 256},
        "poll_interval_seconds": .1, "cli_timeout_seconds": 10, "cleanup_timeout_seconds": 15, "cleanup_total_seconds": 180, "locally_built": locally_built}


def execute(args):
    require(args.profile_revision == "rc7-gpg-v1", "GPG_FIXED_PROFILE_REQUIRED")
    try:from .gpg_binding import validate_image_input, environment_binding
    except ImportError:from gpg_binding import validate_image_input, environment_binding
    gpg_image = validate_image_input(args.gpg_image_input, args.gpg_image_input_sha256)
    require(sys.platform == "linux" and args.root.absolute() == ROOT, "ENVIRONMENT_OWNED_LINUX_ROOT_ONLY")
    regular(ROOT, directory=True)
    require(read_json(ROOT / "owner.json").get("session") == "6a76cca0b89a", "ENVIRONMENT_OWNER_MISMATCH")
    require(re.fullmatch(r"ready-v[1-9][0-9]{0,2}", args.suffix or ""), "ENVIRONMENT_SUFFIX_INVALID")
    for name in ("builder_baseline", "inventree_image", "paperless_image", "inventree_image_inspect", "paperless_image_inspect", "inventree_recipe", "paperless_recipe"):
        require(getattr(args, name) is not None, "ENVIRONMENT_REQUIRED_EXECUTE_INPUT_MISSING:" + name)
    platform_version, execution_baseline = execution_binding(args.profile_revision, args.execution_baseline_sha256)
    control_path = regular(args.control_settings or ROOT / "control-secrets" / args.profile_revision / "settings.json")
    original_control = read_json(control_path)
    require(original_control.get("profile_revision") == args.profile_revision, "ENVIRONMENT_CONTROL_PROFILE_REVISION_MISMATCH")
    if args.profile_revision in {"rc3", "rc4", "rc5", "rc6", "rc7", "rc7-gpg-v1"}:
        revision = args.profile_revision
        require(all(Path(original_control[key]) == ROOT / relative for key, relative in {
            "platform_root": "releases/platform-" + platform_version, "baseline_path": "baselines/platform-" + platform_version + ".json",
            "db_file": "control-secrets/" + revision + "/db.json", "evidence_root": "store/" + revision, "intake_root": "intake/" + revision}.items()),
            "ENVIRONMENT_" + revision.upper() + "_REQUIRES_FRESH_DATABASE_AND_RUNTIME_ROOTS")
    platform, baseline_path = regular(original_control["platform_root"], directory=True), regular(original_control["baseline_path"])
    require(file_sha(baseline_path) == execution_baseline, "ENVIRONMENT_ORIGINAL_PLATFORM_BASELINE_REQUIRED")
    baseline_files = read_json(baseline_path).get("files")
    require(type(baseline_files) is dict and 1 <= len(baseline_files) <= 128, "ENVIRONMENT_FROZEN_FILE_COLLECTION_INVALID")
    sys.path.insert(0, str(platform / "src"))
    from quality_platform import __version__
    import quality_platform
    from quality_platform.d4_control import load_registry
    from quality_platform.d4_project import load_project_config, verify_source_files
    from quality_platform.d4_supervisor import validate_environment
    from quality_platform.release import release_files, verify_release
    require(__version__ == platform_version and Path(quality_platform.__file__).absolute().is_relative_to(platform)
        and verify_release(platform, baseline_path) == {"baseline_sha256": execution_baseline, "platform_files_checked": len(baseline_files)},
        "ENVIRONMENT_PLATFORM_NOT_SELECTED_FROZEN_RELEASE")
    old_registry = load_registry(original_control)
    require(len(old_registry["projects"]) == 2 and all(item["prepared"] is False for item in old_registry["projects"].values()),
        "ENVIRONMENT_REQUIRES_TWO_ORIGINAL_PENDING_PROJECTS")
    supplied = {}
    for value in args.wheel_sha:
        name, separator, digest = value.partition("=")
        require(separator and name not in supplied and HEX.fullmatch(digest), "ENVIRONMENT_WHEEL_SHA_ARGUMENT_INVALID")
        supplied[name] = digest
    builder_path = regular(args.builder_baseline)
    local = locally_built_records(read_json(builder_path), supplied)
    inputs = {str(control_path): file_sha(control_path), str(baseline_path): execution_baseline,
        original_control["registry_path"]: file_sha(original_control["registry_path"]), str(builder_path): file_sha(builder_path)}
    updated, projects, new_settings = deepcopy(old_registry), {}, []
    for ref, item in updated["projects"].items():
        project = load_project_config(item["config_dir"], platform_root=platform)
        names = [name for name, revision in REVISIONS.items() if project["startup"]["snapshot"]["revision"] == revision]
        require(len(names) == 1, "ENVIRONMENT_PROJECT_NOT_SELECTED_FIXED_REVISION")
        name = names[0]
        require(name not in projects and project["startup"]["snapshot"]["tree_sha256"] == item["source_tree_sha256"]
            and sha(encoded(release_files(regular(item["source_root"], directory=True)))) == item["source_tree_sha256"]
            and project["input_sha256"] == item["config_sha256"], "ENVIRONMENT_ORIGINAL_SOURCE_OR_THREE_YAML_CHANGED")
        require(project["startup"]["timeouts"] == {"run_seconds": 1800, "request_seconds": 60, "stop_seconds": 15}, "ENVIRONMENT_ORIGINAL_TIMEOUTS_CHANGED")
        verify_source_files(item["source_root"], project)
        identities = project["identities"]
        require(len(identities) == 1, "ENVIRONMENT_EXACT_ONE_REGISTERED_IDENTITY_REQUIRED")
        identity = next(iter(identities.values()))
        require(identity["scheme"] == "basic", "ENVIRONMENT_EXISTING_BASIC_IDENTITY_REQUIRED")
        recipe_path = regular(getattr(args, name + "_recipe"))
        recipe = read_json(recipe_path)
        require(recipe.get("schema") == "d4-static-environment-selection/v1" and recipe.get("project") == name
            and type(recipe.get("packages")) is list, "ENVIRONMENT_ORIGINAL_RECIPE_INVALID")
        pending_records = [entry for entry in recipe["packages"] if entry.get("source", "").startswith("locally-built")]
        pending = {(entry["name"], entry["version"]): entry for entry in pending_records}
        require(len(pending_records) == len(BUILT[name]) and set(pending) == set(BUILT[name]) and all(pending[key].get("source_sha256") == value for key, value in BUILT[name].items()),
            "ENVIRONMENT_RECIPE_LOCAL_SOURCE_MAPPING_CHANGED")
        image_id, image_path = getattr(args, name + "_image"), regular(getattr(args, name + "_image_inspect"))
        if args.profile_revision in {"rc3", "rc4", "rc5", "rc6", "rc7", "rc7-gpg-v1"}:
            require(image_id == (gpg_image["image_digest"] if name == "paperless" else RC3_APPLICATION_IMAGES[name]), "ENVIRONMENT_" + args.profile_revision.upper() + "_REQUIRES_VERIFIED_LABEL_REPAIR_IMAGE")
        if name == "paperless":
            require(str(image_path) == gpg_image["image_inspect"]["path"] and file_sha(image_path) == gpg_image["image_inspect"]["sha256"], "GPG_EXACT_NEW_IMAGE_INSPECT_REQUIRED")
        image_env = reviewed_image_environment(read_json(image_path), image_id)
        declared = environment(name, image_id, image_env, identity["credential_ref"], local[name])
        if args.profile_revision not in {"rc5", "rc6", "rc7", "rc7-gpg-v1"}:
            declared.pop("cleanup_total_seconds")  # Historical release validators retain their original exact shape.
        candidate = validate_environment(declared)
        item.update(prepared=True, environment=candidate)
        supervisor_map = original_control.get("supervisor_settings", {})
        require(not supervisor_map or set(supervisor_map) == set(updated["projects"]), "ENVIRONMENT_SUPERVISOR_SETTINGS_MAP_INVALID")
        private_suffix = control_path.parent.relative_to(ROOT / "control-secrets")
        supervisor_path = regular(supervisor_map.get(ref, ROOT / "supervisor-secrets" / private_suffix / ref / "settings.json"))
        supervisor = read_json(supervisor_path)
        require(supervisor["project_ref"] == ref and supervisor["source_root"] == item["source_root"]
            and supervisor["platform_root"] == str(platform) and supervisor["baseline_path"] == str(baseline_path), "ENVIRONMENT_SUPERVISOR_BINDING_INVALID")
        if args.profile_revision in {"rc3", "rc4", "rc5", "rc6", "rc7", "rc7-gpg-v1"}:
            revision = args.profile_revision
            require(supervisor.get("profile_revision") == revision and all(Path(supervisor[key]) == ROOT / relative for key, relative in {
                "runs_root": "runs/" + revision + "/" + ref, "journal_root": "supervisor/" + revision + "/" + ref,
                "runtime_root": "supervisor/" + revision + "/" + ref, "docker_config_dir": "docker-config/" + revision + "/" + ref,
                "intake_root": "intake/" + revision}.items()), "ENVIRONMENT_" + revision.upper() + "_REQUIRES_FRESH_SUPERVISOR_ROOTS")
        new_settings.append((supervisor_path, supervisor))
        inputs.update({str(recipe_path): file_sha(recipe_path), str(image_path): file_sha(image_path), str(supervisor_path): file_sha(supervisor_path)})
        inputs.update({str(Path(item["config_dir"]) / filename): value for filename, value in item["config_sha256"].items()})
        anchors = [{"path": relative, "sha256": file_sha(Path(item["source_root"]) / relative)} for relative in SOURCE_FILES[name]]
        projects[name] = {"project_ref": ref, "environment_ref": project["startup"]["environment_ref"], "environment_sha256": sha(encoded(candidate)),
            "image_digest": image_id, "image_inspect": str(image_path), "recipe": str(recipe_path), "source_tree_sha256": item["source_tree_sha256"],
            "config_sha256": item["config_sha256"], "static_setting_sources": anchors, "locally_built": local[name]}
    require(set(projects) == set(REVISIONS), "ENVIRONMENT_EXACT_TWO_SELECTED_PROJECTS_REQUIRED")
    output = Path(args.output_root or ROOT / "environment-preparations/rc7-gpg-v1").absolute()
    require(output == ROOT / "environment-preparations/rc7-gpg-v1" and ".." not in output.parts and output != ROOT and output.is_relative_to(ROOT), "ENVIRONMENT_OUTPUT_OUTSIDE_ROOT")
    forbidden = [platform, baseline_path, Path(original_control["registry_path"]), ROOT / "control-secrets", ROOT / "supervisor-secrets",
        ROOT / "client-secrets", ROOT / "preparation-secrets", ROOT / "runs", ROOT / "store", ROOT / "intake", ROOT / "supervisor"]
    forbidden += [Path(item[key]) for item in old_registry["projects"].values() for key in ("source_root", "config_dir")]
    require(not any(output == path or output.is_relative_to(path) or path.is_relative_to(output) for path in forbidden), "ENVIRONMENT_OUTPUT_BOUNDARY_INVALID")
    existing = output
    while not existing.exists():
        existing = existing.parent
    regular(existing, directory=True)
    output.mkdir(parents=True, exist_ok=True, mode=0o700)
    regular(output, directory=True)
    batch = output / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8])
    registry_path = batch / "registry.ready.json"
    registry_bytes = json.dumps(updated, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False).encode("utf-8") + b"\n"
    settings = [(control_path, original_control), *new_settings]
    plans = [(original.with_name("settings." + args.suffix + ".json"), content | {"registry_path": str(registry_path), "registry_sha256": sha(registry_bytes)})
        for original, content in settings]
    require(all(not path.exists() for path, _ in plans), "ENVIRONMENT_NEW_SETTINGS_SUFFIX_ALREADY_EXISTS")
    require(all(file_sha(path) == value for path, value in inputs.items()), "ENVIRONMENT_ORIGINAL_INPUT_CHANGED_DURING_PREPARATION")
    require(verify_release(platform, baseline_path)["baseline_sha256"] == execution_baseline, "ENVIRONMENT_FROZEN_PLATFORM_CHANGED")
    batch.mkdir(mode=0o700, exist_ok=False)
    write_new(registry_path, updated)
    generated = [{"path": str(registry_path), "sha256": file_sha(registry_path)}]
    for path, content in plans:
        write_new(path, content)
        generated.append({"path": str(path), "sha256": file_sha(path)})
    manifest = {"schema": "d4-environment-preparation/v1", "revision": {"rc2": 2, "rc3": 3, "rc4": 4, "rc5": 5, "rc6": 6, "rc7": 7, "rc7-gpg-v1": 7}[args.profile_revision], "batch_id": batch.name,
        "environment_revision": "rc7-gpg-v1", "gpg_image_input": {"path": str(args.gpg_image_input), "sha256": args.gpg_image_input_sha256},
        "generated_at": datetime.now(timezone.utc).isoformat(), "original_inputs": [{"path": path, "sha256": value} for path, value in sorted(inputs.items())],
        "platform_binding": {"execution_baseline_sha256": execution_baseline, "execution_platform_version": platform_version},
        "build_preparation_platform_baseline": {"platform_version": "0.4.0rc1", "baseline_sha256": BUILD_PREPARATION_PLATFORM_BASELINE,
            "builder_baseline_file": str(builder_path), "builder_baseline_file_sha256": file_sha(builder_path),
            "meaning": "Original RC1 dependency construction inputs/tools/output facts; separate from the selected execution release and not rewritten."},
        "control_generation": updated["generation"], "generation_reason": "Control/Grant/Lease generation is unchanged; this is new environment preparation before any project admission, not a control-generation rotation.",
        "projects": projects, "outputs": generated, "services_started": False, "project_executions": 0, "database_changes": 0,
        "limitations": ["Image inspect and dependency recipe records were supplied by the trusted operator; no daemon query or application import was performed.",
            "Only original fixed project environment variables and fixed per-Run paths were selected; no source, YAML oracle or original artifact was rewritten.",
            "Helper inherits the project setting module NAME as inert environment text; -I -S fixed Worker/parsers never import Django/project settings.",
            "PAPERLESS_DISABLE_DBHANDLER=true preserves the original pytest_env declaration; no consumption point was found in the fixed project src.",
            "New settings remain in each original private parent to retain access to its original key/certificate files; no service was switched."]}
    require(all(file_sha(path) == value for path, value in inputs.items()), "ENVIRONMENT_ORIGINAL_INPUT_CHANGED_AFTER_PREPARATION")
    write_new(batch / "manifest.json", manifest)
    binding = environment_binding(batch / "manifest.json", manifest, gpg_image)
    write_new(batch / "environment-binding.json", binding)
    print(json.dumps({"prepared_files": True, "manifest": str(batch / "manifest.json"), "outputs": generated,
        "environment_binding": {"path": str(batch / "environment-binding.json"), "sha256": file_sha(batch / "environment-binding.json")},
        "services_started": False, "project_executions": 0}, ensure_ascii=False))


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--profile-revision", choices=("rc7-gpg-v1",), default="rc7-gpg-v1")
    parser.add_argument("--execution-baseline-sha256", help="RC3/RC4 requires the operator-pinned final frozen original baseline SHA256")
    parser.add_argument("--control-settings", type=Path)
    parser.add_argument("--output-root", type=Path)
    parser.add_argument("--builder-baseline", type=Path)
    parser.add_argument("--gpg-image-input", type=Path)
    parser.add_argument("--gpg-image-input-sha256")
    for project in REVISIONS:
        parser.add_argument("--" + project + "-image")
        parser.add_argument("--" + project + "-image-inspect", type=Path)
        parser.add_argument("--" + project + "-recipe", type=Path)
    parser.add_argument("--wheel-sha", action="append", default=[], metavar="NAME=SHA256")
    parser.add_argument("--suffix", default="ready-v1")
    parser.add_argument("--execute", action="store_true")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    if not args.execute:
        print(json.dumps({"prepared_only": True, "task_reads": 0, "task_writes": 0, "network_requests": 0,
            "services_started": False, "project_executions": 0, "scope": "two fixed D4 environments; new registry/settings only"}))
        return 0
    try:
        execute(args)
        return 0
    except Exception as error:
        # Never echo private settings, PEM, credentials or exception values.
        print(json.dumps({"prepared_files": False, "error": getattr(error, "code", type(error).__name__),
            "services_started": False, "project_executions": 0}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
