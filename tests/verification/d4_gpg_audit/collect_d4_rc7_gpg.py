# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Read-only collection of explicitly named RC7 normal acceptance batches.

Default performs no task I/O. --execute reads only fixed public acceptance
files and their declared ZIP packages through the existing pinned transport.
No service, database, Docker, source tree, settings, key or workspace is read.
ZIPs are expanded in memory for byte/path/link QA, never rewritten. Collection
and offline hash checks do not establish database commit or verify signatures.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import io
import importlib.util
import json
from pathlib import Path, PurePosixPath
import re
import stat
import shlex
import subprocess
import sys
import tarfile
from urllib.parse import unquote, urlsplit
from uuid import UUID, uuid4
import zipfile

sys.path.insert(0,str(Path(__file__).resolve().parent))
import bindings as gpg
from retirement_guard import validate_audit

GUEST = "/srv/quality-platform-d4-6a76cca0b89a"
VERSION = "0.4.0rc7"
BASELINE = '8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53'
VERIFIER = "ce788650a80910b88ed08af96f1f71f0b9aacfc9c82ef069d08ae76d08624da8"
INSTALLED = GUEST + "/operator/gpg-audit-v1/collect_d4_rc7_gpg.py"
SCHEMA = "d4-final-public-acquisition/v1"
BATCH = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}\Z")
HEX = re.compile(r"[0-9a-f]{64}\Z")
MAX_SOURCE = 16 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
MAX_MEMBER = 2 * 1024 * 1024
MAX_SCHEMA_MEMBER = 4 * 1024 * 1024
MAX_ZIP_TOTAL = 16 * 1024 * 1024
MAX_FILES = 64
SUPPORT_HASHES={'bindings.py':'85e991e17b5d71fb0f73486dcc52a7bc43c97cbfcbf992e70075b6cec08f7616',
    'retirement_guard.py':'51326cf040111747474f68e2612ce3a0bf8cdceaf3f863fd4c8cf8acd1052422'}
RESERVED = {"con", "prn", "aux", "nul", *("com" + str(n) for n in range(1, 10)), *("lpt" + str(n) for n in range(1, 10))}
EMPTY = (None, "", {}, [])
REDACTED = {"[REDACTED]", "[redacted]", "<redacted>", "***"}
MANAGEMENT_FILES = {"request.json", "approval.json", "manifest.json", "unknown.json", "journal.json", "original-image.json",
    "container-before-id.json", "container-before-name.json", "expected-binding.json", "container-pre-remove-id.json",
    "container-pre-remove-name.json", "operation-inventory.json", "remove-dispatch.json", "remove-result.json",
    "container-after-id.json", "container-after-name.json"}


def require(value, message):
    if not value:
        raise ValueError(message)


def require_frozen():
    require(type(BASELINE) is str and HEX.fullmatch(BASELINE), "RC7 baseline not frozen")


def verify_supports():
    parent=Path(__file__).resolve().parent
    for name,expected in SUPPORT_HASHES.items():
        path=parent/name
        require(path.is_file() and not path.is_symlink() and sha(path.read_bytes())==expected,"fixed GPG collection support source changed")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def strict_json(raw, *, maximum=MAX_SOURCE):
    def pairs(items):
        result = {}
        for name, value in items:
            require(name not in result, "duplicate JSON key")
            result[name] = value
        return result
    require(type(raw) is bytes and len(raw) <= maximum, "bounded JSON required")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
        parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))


def portable_name(name):
    require(type(name) is str and name and "\\" not in name and ":" not in name
        and not any(ord(char) < 32 or ord(char) == 127 for char in name), "unsafe archive path")
    parts = name.split("/")
    require(all(part and part not in {".", ".."} and part == part.rstrip(" .")
        and part.split(".", 1)[0].casefold() not in RESERVED for part in parts), "unsafe archive component")
    require(not PurePosixPath(name).is_absolute(), "absolute archive path")
    return parts


_SCHEMA_META_KEYS = frozenset({"type", "format", "title", "description", "readOnly", "writeOnly", "nullable", "deprecated",
    "minLength", "maxLength", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum",
    "minItems", "maxItems", "minProperties", "maxProperties", "required", "properties", "items", "additionalProperties",
    "default", "example", "examples"})
_SCHEMA_TYPES = frozenset({"string", "integer", "number", "boolean", "array", "object"})
_SCHEMA_FORMATS = frozenset({"password", "byte", "binary", "date", "date-time", "email", "uuid", "uri", "hostname", "ipv4", "ipv6", "int32", "int64", "float", "double"})


def schema_metadata_only(value):
    if (type(value) is not dict or type(value.get("type")) is not str
            or value["type"] not in _SCHEMA_TYPES or set(value) - _SCHEMA_META_KEYS):
        return False
    for key, item in value.items():
        if key in {"default", "example", "examples"}:
            if item not in EMPTY and not (type(item) is str and item in REDACTED):return False
        elif key in {"title", "description"}:
            if type(item) is not str:return False
        elif key == "format":
            if type(item) is not str or item not in _SCHEMA_FORMATS:return False
        elif key in {"readOnly", "writeOnly", "nullable", "deprecated", "exclusiveMinimum", "exclusiveMaximum"}:
            if type(item) is not bool:return False
        elif key in {"minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties"}:
            if type(item) is not int or item < 0:return False
        elif key in {"minimum", "maximum"}:
            if type(item) not in {int, float}:return False
        elif key == "required":
            if type(item) is not list or any(type(v) is not str for v in item):return False
        elif key == "properties":
            if type(item) is not dict or not all(type(k) is str and schema_metadata_only(v) for k,v in item.items()):return False
        elif key == "items":
            if not schema_metadata_only(item):return False
        elif key == "additionalProperties":
            if type(item) is not bool and not schema_metadata_only(item):return False
    return True


def schema_property_containers(document):
    """Recognize schema locations, never data nested inside examples/defaults."""
    found = set()
    def schema(value):
        if type(value) is not dict:return
        properties = value.get("properties")
        if type(properties) is dict:
            found.add(id(properties))
            for child in properties.values():schema(child)
        for key in ("items", "additionalProperties"):schema(value.get(key))
        for key in ("allOf", "oneOf", "anyOf"):
            if type(value.get(key)) is list:
                for child in value[key]:schema(child)
    def content(value):
        if type(value) is dict:
            for media in value.values():
                if type(media) is dict:schema(media.get("schema"))
    if type(document) is not dict or document.get("openapi") != "3.0.3":return found
    components=document.get("components",{})
    if type(components) is dict and type(components.get("schemas")) is dict:
        for value in components["schemas"].values():schema(value)
    paths=document.get("paths",{})
    if type(paths) is dict:
        for path in paths.values():
            if type(path) is not dict:continue
            for method in ("get","post","put","patch","delete","head","options","trace"):
                operation=path.get(method)
                if type(operation) is not dict:continue
                for parameter in operation.get("parameters",[]) if type(operation.get("parameters")) is list else []:
                    if type(parameter) is dict:schema(parameter.get("schema"))
                request=operation.get("requestBody",{})
                if type(request) is dict:content(request.get("content"))
                responses=operation.get("responses",{})
                if type(responses) is dict:
                    for response in responses.values():
                        if type(response) is dict:content(response.get("content"))
    return found


def load_schema_yaml(raw):
    """Reuse the already frozen bounded parser, with no new YAML semantics."""
    require(sys.dont_write_bytecode, "frozen YAML parser import requires -B")
    if sys.platform == "linux":
        release=Path(GUEST)/"releases/platform-0.4.0rc7"
        baseline=Path(GUEST)/"baselines/platform-0.4.0rc7.json"
    else:
        root=Path(__file__).resolve().parents[3]
        release=root/"releases/platform-0.4.0rc7"
        baseline=root/"runtime/d4/baselines/platform-0.4.0rc7.json"
    require(not any(p.is_symlink() for p in (release,*release.parents,baseline)), "linked frozen YAML parser denied")
    original=baseline.read_bytes();require(sha(original)==BASELINE,"original frozen YAML parser baseline differs")
    expected=strict_json(original)["files"]
    paths=list(release.rglob("*"));require(not any(p.is_symlink() for p in paths),"linked frozen YAML parser member denied")
    require(all(p.stat().st_nlink==1 for p in paths if p.is_file()),"hardlinked frozen YAML parser member denied")
    actual={p.relative_to(release).as_posix():sha(p.read_bytes()) for p in paths if p.is_file()}
    require(actual==expected,"complete frozen YAML parser release differs")
    source=release/"src/quality_platform/d4_openapi.py"
    spec=importlib.util.spec_from_file_location("d4_export_frozen_yaml_parser",source)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module.load_openapi_document(raw,"application/yaml")


def public_issue(raw, name, *, schema_source=False):
    """Exclude a whole original, never redact or reserialize a signed byte."""
    if re.search(rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----", raw):
        return "private_key_material"
    if re.search(rb"(?i)\b(?:Bearer\s+[A-Za-z0-9_.-]{16,}|Basic\s+[A-Za-z0-9+/=]{12,})", raw):
        return "concrete_authorization"
    sensitive_keys = {"password", "passwd", "private_key", "private_key_pem", "private_key_bytes", "authorization",
        "token", "capability_token", "access_token", "refresh_token", "client_secret", "secret_key"}
    def concrete(value):
        if value in EMPTY or type(value) is str and value in REDACTED:
            return False
        # A declared credential field selector carries no credential value.
        if (type(value) is dict and set(value) == {"credential_ref", "field"}
                and type(value["credential_ref"]) is str and value["field"] in {"username", "password", "email"}):
            return False
        return True
    property_containers = set()
    def assignment(value):
        return any(match.group(1).rstrip(",;") not in REDACTED for match in re.finditer(
            r'''(?i)\b[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET_KEY|ACCESS_TOKEN|PRIVATE_KEY)\s*=\s*['"]?([^\s'"<]{4,})''', value))
    def visit(value):
        if type(value) is dict:
            for key, item in value.items():
                normalized = key.casefold().replace("-", "_")
                if (normalized in sensitive_keys or normalized.endswith(("_password", "_passwd", "_private_key"))) and concrete(item):
                    if not (schema_source and id(value) in property_containers and schema_metadata_only(item)):
                        return True
                if visit(item): return True
        elif type(value) is list:
            return any(visit(item) for item in value)
        elif type(value) is str:
            return bool(re.search(r"(?i)\b(?:Bearer\s+[A-Za-z0-9_.-]{16,}|Basic\s+[A-Za-z0-9+/=]{12,})", value)
                or schema_source and (assignment(value) or re.search(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----", value)))
        return False
    if name.endswith(".json") or schema_source and name.endswith((".yaml", ".yml")):
        try:
            value = strict_json(raw) if name.endswith(".json") else load_schema_yaml(raw)
        except (ValueError, UnicodeError, RecursionError):
            return "invalid_public_json"
        if schema_source:
            property_containers = schema_property_containers(value)
        if visit(value): return "concrete_credential_or_capability"
    elif name.endswith((".log", ".txt", ".xml", ".md")) and re.search(
            rb"(?i)\b[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET_KEY|ACCESS_TOKEN|PRIVATE_KEY)\s*=\s*['\"]?[^\s'\"<]{4,}", raw):
        return "concrete_credential_assignment"
    return None


def validate_result_path(value, phase):
    require(phase == "normal", "RC7 normal collection only; old management excluded")
    require(type(value) is str and "\\" not in value, "exact POSIX guest result path required")
    path, root = PurePosixPath(value), PurePosixPath(GUEST)
    require(path.is_absolute() and ".." not in value.split("/") and "//" not in value,
        "absolute result path without traversal required")
    if phase == "management":
        base = root / "acceptance/recovery-rc4"
        require(path.parent.parent == base and bool(BATCH.fullmatch(path.parent.name)) and path.name == "result.json",
            "only one explicit recovery-rc4 acceptance batch is allowed")
        alias = "management/" + path.parent.name
    else:
        require(phase == "normal", "fixed collection phase required")
        base = root / "acceptance/rc7-gpg-v1"
        require(path.parent.parent.parent == base and path.parent.parent.name in {"inventree", "paperless"}
            and bool(BATCH.fullmatch(path.parent.name)) and path.name == "result.json", "only an explicit RC7 real-project acceptance batch is allowed")
        alias = "normal/" + path.parent.parent.name + "/" + path.parent.name
    return path, alias


def chosen_files(result, phase):
    """The result may be a failure; only it declares completed package names."""
    require(phase == "normal" and type(result) is dict, "RC7 normal acceptance result object required")
    require(result.get("platform_version") == VERSION and result.get("baseline_sha256") == BASELINE
            and result.get("project_ref") in {"inventree", "paperless"}, "fixed RC7 original acceptance binding required")
    rows = [{"name": "result.json", "required": True, "sha256": None}]
    if phase == "management":
        require(result.get("schema") == "d4-management-acceptance/v1", "management result schema differs")
        for name in ("original-management-command.json", "report-before.json", "report-after.json"):
            rows.append({"name": name, "required": False, "sha256": None})
        nested = result.get("result", {})
        if nested.get("report_zip") is not None:
            require(nested["report_zip"] == "management-record.zip" and HEX.fullmatch(nested.get("report_zip_sha256", "")), "exact declared management ZIP required")
            rows.append({"name": "management-record.zip", "required": True, "sha256": nested["report_zip_sha256"]})
    else:
        require(result.get("schema") == "d4-real-project-acceptance/v1", "normal result schema differs")
        for name, expected in (("verifier.executed.py", VERIFIER), ("baseline.executed.json", BASELINE)):
            rows.append({"name": name, "required": True, "sha256": expected})
        runs = result.get("runs", [])
        require(type(runs) is list and len(runs) <= 3, "bounded original run list required")
        for row in runs:
            package = row.get("package")
            if package is None: continue
            run = row.get("run_id")
            require(type(run) is str and str(UUID(run)) == run and row.get("entry") in {"pytest", "openapi", "flow"}, "declared original run binding required")
            require(type(package) is dict and package.get("path") == row["entry"] + "-" + run + ".zip"
                and HEX.fullmatch(package.get("sha256", "")), "exact original run ZIP declaration required")
            rows.append({"name": package["path"], "required": True, "sha256": package["sha256"]})
    names = [row["name"].casefold() for row in rows]
    require(len(names) == len(set(names)), "duplicate declared acceptance original")
    return rows


def manifest_member_limit(name, manifest, manifest_path):
    """Only the original manifest's exact OpenAPI Task source gets 4 MiB."""
    subject = manifest.get("subject", {})
    task = subject.get("task_id") if type(subject) is dict else None
    try:
        canonical_task = type(task) is str and str(UUID(task)) == task
    except (ValueError, AttributeError):
        canonical_task = False
    prefix = manifest_path.removesuffix("manifest.json")
    if (manifest.get("kind") == "openapi" and canonical_task
            and name in {prefix + task + "/contract/source.json", prefix + task + "/contract/source.yaml"}):
        return MAX_SCHEMA_MEMBER
    return MAX_MEMBER


def inspect_package(raw, phase):
    require(phase == "normal", "RC7 normal packages only")
    require(len(raw) <= MAX_SOURCE, "bounded original report ZIP required")
    files, total = {}, 0
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        entries = archive.infolist()
        require(1 <= len(entries) <= 256, "bounded ZIP member count required")
        manifest_entries = [item for item in entries if re.fullmatch(r"evidence/[0-9a-f-]{36}/manifest\.json", item.filename)]
        require(len(manifest_entries) == 1 and 0 <= manifest_entries[0].file_size <= MAX_MEMBER,
                "exact one bounded original evidence manifest required")
        manifest_entry = manifest_entries[0]
        primary_manifest = strict_json(archive.read(manifest_entry), maximum=MAX_MEMBER)
        require(primary_manifest.get("schema") == "d4-evidence-manifest/v1"
                and primary_manifest.get("kind") in {"pytest", "openapi", "flow"}, "original manifest kind differs")
        folded = set()
        for item in entries:
            portable_name(item.filename)
            require(item.filename.casefold() not in folded and not item.is_dir() and not item.flag_bits & 1,
                "duplicate, directory or encrypted ZIP member denied")
            folded.add(item.filename.casefold())
            require(stat.S_IFMT(item.external_attr >> 16) in {0, stat.S_IFREG}
                and item.compress_type in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
                and 0 <= item.file_size <= manifest_member_limit(item.filename, primary_manifest, manifest_entry.filename), "ZIP member kind or size denied")
            total += item.file_size
            require(total <= MAX_ZIP_TOTAL, "ZIP expanded-byte limit")
            value = archive.read(item)
            require(len(value) == item.file_size, "ZIP original size differs")
            is_schema_source = manifest_member_limit(item.filename, primary_manifest, manifest_entry.filename) == MAX_SCHEMA_MEMBER
            issue = public_issue(value, item.filename, schema_source=is_schema_source)
            require(issue is None, "nonpublic_package_member:" + item.filename + ":" + str(issue))
            files[item.filename] = value
    require("report.md" in files, "customer report missing")
    manifests = [name for name in files if re.fullmatch(r"evidence/[0-9a-f-]{36}/manifest\.json", name)]
    require(len(manifests) == 1, "exact one original evidence manifest required")
    manifest_path = manifests[0]; evidence = strict_json(files[manifest_path])
    require(evidence.get("schema") == "d4-evidence-manifest/v1" and type(evidence.get("files")) is list,
        "original evidence manifest shape differs")
    run = manifest_path.split("/")[1]
    require(str(UUID(run)) == run and evidence.get("subject", {}).get("run_id") == run, "original evidence Run differs")
    for name, value in files.items():
        require(len(value) <= manifest_member_limit(name, evidence, manifest_path), "original manifest member byte limit")
    prefix = "evidence/" + run + "/"
    def verify_entries(entries, member_prefix):
        require(type(entries) is list and len(entries) <= 128, "bounded original manifest entries required")
        names = set()
        for row in entries:
            require(type(row) is dict and set(row) == {"path", "size_bytes", "sha256"}, "original file entry shape differs")
            portable_name(row["path"])
            target = member_prefix + row["path"]
            require(target not in names and target in files and type(row["size_bytes"]) is int
                and len(files[target]) == row["size_bytes"] and sha(files[target]) == row["sha256"], "original evidence byte digest differs")
            names.add(target)
        return names
    expected = verify_entries(evidence["files"], prefix) | {manifest_path, "report.md"}
    if phase == "normal":
        require("report_context.json" in files, "normal report context missing")
        context = strict_json(files["report_context.json"])
        require(context.get("run", {}).get("run_id") == run, "report context original Run differs")
        require(context.get("run", {}).get("execution_platform_version") == VERSION
                and evidence.get("subject", {}).get("run_id") == run, "RC7 report execution version differs")
        expected.add("report_context.json")
    else:
        required = {"original-unknown.json", "original-manifest.json", "original-journal.json", "resolution.json",
            "management-report.json", "source/renderer.py", "management/proof-manifest.json"}
        require(required <= set(files), "management original projections missing")
        proof_manifest = strict_json(files["management/proof-manifest.json"])
        envelope = strict_json(files["resolution.json"])
        require(proof_manifest.get("schema") == "d4-management-proof-manifest/v1"
            and envelope.get("body", {}).get("schema") == "d4-created-never-started-proof/v1"
            and envelope["body"].get("run_id") == run
            and proof_manifest.get("files") == envelope.get("body", {}).get("files")
            and proof_manifest.get("envelope_digest") == sha(canonical(envelope))
            and {item["path"] for item in proof_manifest["files"]} == MANAGEMENT_FILES,
            "management manifest is not bound to the original resolution envelope")
        expected |= required | verify_entries(proof_manifest["files"], "management/")
    require(set(files) == expected, "ZIP has an undeclared or missing original member")
    relative_links, external_links = [], []
    for value in re.findall(r"\]\(([^)]+)\)", files["report.md"].decode("utf-8")):
        require(value and not value.startswith("file:"), "absolute local report link denied")
        if value.startswith("#"): continue
        parsed = urlsplit(value)
        if parsed.scheme in {"http", "https"}:
            external_links.append(value); continue
        require(not parsed.scheme and not parsed.netloc and not parsed.query, "nonportable report link denied")
        name = unquote(parsed.path)
        if name.startswith("./"): name = name[2:]
        portable_name(name)
        require(name in files, "report relative link target missing")
        relative_links.append(name)
    return {"schema": "d4-public-report-zip-qa/v1", "run_id": run, "phase": phase,
        "zip_sha256": sha(raw), "members": [{"path": name, "size_bytes": len(value), "sha256": sha(value)} for name, value in sorted(files.items())],
        "relative_links_verified": relative_links, "external_links": external_links,
        "expanded_in_memory_only": True, "database_commit_verified_by_collector": False, "signatures_verified_by_collector": False}


def audit_reference(path,digest):
    require(type(path) is str and type(digest) is str and HEX.fullmatch(digest), "bound new-environment audit reference required")
    value=PurePosixPath(path);base=PurePosixPath(GUEST)/"database-audits/rc7-gpg-v1"
    require(str(value)==path and ".." not in value.parts and value.parent.parent.parent==base
        and value.parent.parent.name in {"first-project","both-projects"} and BATCH.fullmatch(value.parent.name)
        and value.name=="result.json", "only the fixed new-environment audit output allowed")
    return value


def collect_guest(paths, phase, collector_sha256, *, audit_path, audit_sha256):
    require_frozen()
    verify_supports()
    """Runs only after explicit dispatch; no guest files are created or changed."""
    require(type(paths) is list and 1 <= len(paths) <= 8 and len(paths) == len(set(paths))
        and HEX.fullmatch(collector_sha256), "bounded explicit batch list required")
    root = Path(GUEST)
    def read(path):
        require(path.is_absolute() and path.is_relative_to(root) and ".." not in path.parts, "outside fixed owned root")
        for part in (*reversed(path.parents), path):
            info = part.lstat()
            require(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400, "linked original denied")
        info = path.stat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= MAX_SOURCE, "bounded regular original required")
        value = path.read_bytes()
        require(len(value) == info.st_size, "original changed while reading")
        return value
    require(strict_json(read(root / "owner.json")).get("session") == "6a76cca0b89a", "designated owner required")
    audit_file=Path(str(audit_reference(audit_path,audit_sha256)));audit_raw=read(audit_file)
    require(sha(audit_raw)==audit_sha256,"original GPG final audit bytes differ")
    audit=validate_audit(strict_json(audit_raw));binding_ref=audit["environment_binding"]
    binding_path=Path(str(gpg.reference(binding_ref,parent=gpg.ROOT/"environment-preparations"/gpg.VARIANT,name="environment-binding.json")))
    binding_raw=read(binding_path);require(sha(binding_raw)==binding_ref["sha256"],"original GPG environment binding changed")
    binding=strict_json(binding_raw)
    require(binding.get("environment_revision")==gpg.VARIANT and binding.get("database")=="quality_d4_rc7_gpg_v1"
        and binding.get("platform_binding")=={"execution_platform_version":VERSION,"execution_baseline_sha256":BASELINE,"platform_files":46},
        "fixed GPG environment report supplement required")
    provenance_ref=binding["images"]["paperless"]["provenance"];provenance_raw=read(Path(str(gpg.reference(provenance_ref))))
    require(sha(provenance_raw)==provenance_ref["sha256"],"original system package environment bytes differ")
    provenance=strict_json(provenance_raw)
    require(audit["environment_provenance"]["provenance"]==provenance_ref
        and audit["environment_provenance"]["image_id"]==binding["images"]["paperless"]["image_digest"]==provenance["image_id"],
        "audit/package/new-image provenance mismatch")
    included, excluded, payload, qa = [], [], {}, []
    declared_runs=set()
    for value in paths:
        result_path, alias = validate_result_path(value, phase)
        result_path = Path(str(result_path)); original_result = read(result_path)
        result = strict_json(original_result)
        require(result.get("successful") is True,"failed batch is preserved separately and cannot satisfy the new final exit")
        declared_runs.update(row["run_id"] for row in result.get("runs",[]))
        for entry in chosen_files(result, phase):
            path = result_path.with_name(entry["name"])
            if not path.exists() and not path.is_symlink():
                require(not entry["required"], "required declared original missing"); continue
            raw = original_result if entry["name"] == "result.json" else read(path)
            require(entry["sha256"] is None or sha(raw) == entry["sha256"], "declared package bytes differ")
            archive_path = alias + "/" + entry["name"]; portable_name(archive_path)
            row = {"archive_path": archive_path, "guest_path": str(path), "size_bytes": len(raw), "sha256": sha(raw)}
            issue = public_issue(raw, entry["name"])
            package_qa = None
            if entry["name"].endswith(".zip"):
                try:
                    package_qa = inspect_package(raw, phase)
                except (ValueError, zipfile.BadZipFile, RuntimeError, UnicodeError, KeyError) as error:
                    issue = "package_qa_failed:" + str(error)
            if issue is not None:
                excluded.append({**row, "reason": issue}); continue
            included.append(row); payload[archive_path] = raw
            if package_qa is not None:
                qa.append({"archive_path": archive_path, **package_qa})
            require(len(included) <= MAX_FILES and sum(item["size_bytes"] for item in included) <= MAX_TOTAL, "acquisition count/byte limit")
        require(read(result_path) == original_result, "acceptance result changed during acquisition")
    require(declared_runs==set(audit["run_ids"]),"explicit new project batches must cover exactly the audited four/seven Runs")
    require(not excluded and len(qa)==len(audit["run_ids"]),"all audited report ZIPs must satisfy the unchanged public rules")
    # These are external delivery attachments. Original report.md/context and
    # each report ZIP stay byte-for-byte unchanged; Debian packages are never
    # passed to the frozen renderer's locally-built-wheel field.
    supplemental=[(audit_file,audit_sha256),(binding_path,binding_ref["sha256"])]
    public_refs=[binding["inputs"][key] for key in ("baseline","original_readiness_baseline","approval","specification")]
    public_refs += [provenance_ref,provenance["system_package_inputs"],provenance["python_comparison"],provenance["preparation_result"]]
    supplemental += [(Path(str(gpg.reference(ref))),ref["sha256"]) for ref in public_refs]
    for path,expected in supplemental:
        raw=read(path);require(sha(raw)==expected,"GPG source supplement original bytes differ")
        name="environment/"+path.relative_to(root).as_posix();portable_name(name)
        require(name not in payload and public_issue(raw,path.name) is None,"nonpublic or duplicate environment attachment denied")
        row={"archive_path":name,"guest_path":str(path),"size_bytes":len(raw),"sha256":sha(raw)}
        included.append(row);payload[name]=raw
    summary_raw=encoded({"schema":"d4-gpg-customer-environment-supplement/v1","environment_revision":gpg.VARIANT,
        "execution_binding":{"platform_version":VERSION,"baseline_sha256":BASELINE},"run_ids":audit["run_ids"],
        "environment_binding":binding_ref,"environment_sources":audit["environment_provenance"],
        "original_report_packages_unchanged":True,"source":"upstream Debian binary package",
        "limitations":["This is an external environment-source attachment, not part of the frozen report projection or a local PyPI wheel.",
            "It records preparation origins and the original audit; no new Run, independent signature verification or quality/security judgment is performed."]})
    payload["environment/environment-provenance.json"]=summary_raw
    included.append({"archive_path":"environment/environment-provenance.json","guest_path":None,"size_bytes":len(summary_raw),"sha256":sha(summary_raw),
        "lineage":"new external projection from the bound original environment preparation and final audit; not an original report"})
    require(len(included)<=MAX_FILES and sum(row["size_bytes"] for row in included)<=MAX_TOTAL,"GPG attachment count/total limit")
    for row in included:
        if row["guest_path"] is not None:require(sha(read(Path(row["guest_path"]))) == row["sha256"], "original changed during read-only collection")
    manifest = {"schema": SCHEMA, "phase": phase, "acquired_at": datetime.now(timezone.utc).isoformat(),
        "execution_binding": {"platform_version": VERSION, "baseline_sha256": BASELINE},
        "environment_revision":gpg.VARIANT,"final_audit":{"path":audit_path,"sha256":audit_sha256},
        "environment_binding":binding_ref,
        "collector_sha256": collector_sha256, "exact_result_paths": paths, "files": included, "excluded_hash_only": excluded,
        "zip_qa": qa, "guest_mutations": 0, "database_calls": 0, "docker_calls": 0, "business_actions": 0,
        "limitations": ["Only explicitly declared public acceptance originals were read; extra audit/journal/store sources require a later explicit allowlist.",
            "Collection is not a new Run, independent review, signature verification or proof of database commit.",
            "Unsafe/nonpublic originals are excluded whole with original SHA; original bytes are never redacted or rewritten."]}
    manifest_raw = encoded(manifest); payload["acquisition.json"] = manifest_raw
    memory = io.BytesIO()
    with tarfile.open(fileobj=memory, mode="w:gz") as archive:
        for name, value in sorted(payload.items()):
            member = tarfile.TarInfo(name); member.size = len(value); member.mode = 0o600
            archive.addfile(member, io.BytesIO(value))
    raw = memory.getvalue()
    require(len(raw) <= MAX_TOTAL + MAX_MEMBER, "bounded acquisition archive required")
    return {"schema": "d4-final-public-acquisition-transfer/v1", "archive_sha256": sha(raw), "archive_size_bytes": len(raw),
        "manifest_sha256": sha(manifest_raw), "archive_b64": base64.b64encode(raw).decode("ascii")}


def verify_transfer(reference, phase):
    require(reference.get("schema") == "d4-final-public-acquisition-transfer/v1", "fixed transfer schema required")
    raw = base64.b64decode(reference["archive_b64"], validate=True)
    require(len(raw) <= MAX_TOTAL + MAX_MEMBER and len(raw) == reference["archive_size_bytes"] and sha(raw) == reference["archive_sha256"], "acquisition archive byte mismatch")
    files, folded, total = {}, set(), 0
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        for member in archive:
            portable_name(member.name)
            require(member.isfile() and not member.issym() and not member.islnk() and member.name.casefold() not in folded
                and len(files) <= MAX_FILES and member.size <= MAX_SOURCE, "unsafe or duplicate TAR member")
            folded.add(member.name.casefold()); total += member.size
            require(total <= MAX_TOTAL + MAX_MEMBER, "TAR expanded-byte limit")
            value = archive.extractfile(member).read(MAX_SOURCE + 1)
            require(len(value) == member.size, "TAR original size mismatch")
            files[member.name] = value
    require("acquisition.json" in files and sha(files["acquisition.json"]) == reference["manifest_sha256"], "acquisition manifest byte mismatch")
    manifest = strict_json(files["acquisition.json"])
    require(manifest.get("schema") == SCHEMA and manifest.get("phase") == phase, "acquisition phase mismatch")
    require(manifest.get("execution_binding") == {"platform_version": VERSION, "baseline_sha256": BASELINE}, "RC7 acquisition binding mismatch")
    wanted = {row["archive_path"]: row for row in manifest["files"]}
    require(len(wanted) == len(manifest["files"]) and set(files) == set(wanted) | {"acquisition.json"}, "exact public acquisition set mismatch")
    qa = []
    for name, row in wanted.items():
        for other in wanted:
            require(other == name or not other.startswith(name + "/"), "archive file/directory prefix conflict")
        require(len(files[name]) == row["size_bytes"] and sha(files[name]) == row["sha256"], "public original byte mismatch")
        require(public_issue(files[name], name) is None, "nonpublic transferred original denied")
        if name.endswith(".zip"):
            qa.append({"archive_path": name, **inspect_package(files[name], phase)})
    require(qa == manifest["zip_qa"], "local ZIP QA differs from guest byte QA")
    return raw, files, manifest, qa


def run_installed_collector(paths, collector_sha256, *, audit_path, audit_sha256):
    """Call an installed fixed CLI; never send or exec Python source text."""
    require_frozen()
    local_root = Path(__file__).resolve().parents[3]
    access = local_root / "runtime/d4/access/session-6a76cca0b89a"
    config = strict_json((access / "access.json").read_bytes())
    require(config.get("host") == "192.168.199.130" and config.get("username") == "root"
            and config.get("server_host_key_source") == "user-confirmed guest console output", "fixed user-approved Kali access required")
    args = ["/usr/bin/python3", "-B", INSTALLED, "--phase", "normal", "--guest", "--collector-sha256", collector_sha256]
    audit_reference(audit_path,audit_sha256);args += ["--audit-result",audit_path,"--audit-sha256",audit_sha256]
    for path in paths:
        validate_result_path(path, "normal"); args += ["--result-path", path]
    args += ["--execute"]
    command = " ".join(shlex.quote(value) for value in args)
    argv = [r"C:\Windows\System32\OpenSSH\ssh.exe", "-T", "-F", "none", "-i", str(access / "id_ed25519"),
        "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "KexAlgorithms=curve25519-sha256",
        "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + str(access / "known_hosts"),
        "-o", "ConnectTimeout=5", "root@192.168.199.130", command]
    directory = local_root / "runtime/d4/environment" / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + "collect-rc7-public-" + uuid4().hex[:8])
    directory.mkdir(parents=True, exist_ok=False)
    try:
        result = subprocess.run(argv, capture_output=True, timeout=60)
        stdout, stderr, code, timed_out = result.stdout, result.stderr, result.returncode, False
    except subprocess.TimeoutExpired as error:
        stdout, stderr, code, timed_out = error.stdout or b"", error.stderr or b"", None, True
    (directory / "stdout.raw").write_bytes(stdout); (directory / "stderr.raw").write_bytes(stderr)
    (directory / "transport.json").write_bytes(encoded({"exit_code": code, "timed_out": timed_out,
        "collector_sha256": collector_sha256, "fixed_installed_cli": INSTALLED, "source_text_dispatched": False,
        "server_host_key_fingerprint": config["server_host_key_fingerprint"]}))
    return {"exit_code": code, "timed_out": timed_out, "stdout": stdout.decode("utf-8"), "diagnostics": str(directory)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", default="normal", choices=("normal",))
    parser.add_argument("--result-path", action="append", default=[])
    parser.add_argument("--audit-result")
    parser.add_argument("--audit-sha256")
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--guest", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--collector-sha256", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if not args.execute:
        print(json.dumps({"prepared_only": True, "phase": args.phase, "task_reads": 0, "task_writes": 0,
            "network_requests": 0, "database_calls": 0, "docker_calls": 0})); return 0
    require_frozen()
    verify_supports()
    require(1 <= len(args.result_path) <= 8 and len(args.result_path) == len(set(args.result_path)), "explicit unique result paths required")
    for value in args.result_path: validate_result_path(value, args.phase)
    own = Path(__file__).read_bytes()
    if args.guest:
        require(Path(__file__) == Path(INSTALLED) and args.collector_sha256 == sha(own), "installed collector original SHA differs")
        print(json.dumps(collect_guest(args.result_path, "normal", sha(own),audit_path=args.audit_result,audit_sha256=args.audit_sha256)));return 0
    remote = run_installed_collector(args.result_path, sha(own),audit_path=args.audit_result,audit_sha256=args.audit_sha256)
    require(remote["exit_code"] == 0 and not remote["timed_out"], "read-only collection failed; see pinned transport diagnostics")
    reference = strict_json(remote["stdout"].encode("utf-8"), maximum=2 * (MAX_TOTAL + MAX_MEMBER))
    archive_raw, files, manifest, qa = verify_transfer(reference, args.phase)
    require(manifest.get("environment_revision")==gpg.VARIANT and manifest.get("final_audit")=={"path":args.audit_result,"sha256":args.audit_sha256},
        "new environment acquisition binding mismatch")
    root = Path(__file__).resolve().parents[3]
    output = root / "runtime/d4/rc7-gpg-final-public" / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + args.phase + "-" + uuid4().hex[:8])
    for parent in (output, *output.parents):
        try:
            info = parent.lstat()
        except FileNotFoundError:
            continue
        require(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400,
            "local acquisition output traverses a link or reparse point")
    output.mkdir(parents=True, exist_ok=False)
    def write(path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream: stream.write(value)
    write(output / "public-originals.tar.gz", archive_raw)
    for name, value in files.items(): write(output / "originals" / Path(*portable_name(name)), value)
    local = {"schema": "d4-final-public-local-verification/v1", "phase": args.phase,
        "collector_sha256": sha(own), "archive_sha256": reference["archive_sha256"], "manifest_sha256": reference["manifest_sha256"],
        "files_verified": len(manifest["files"]), "excluded_hash_only": manifest["excluded_hash_only"], "zip_qa": qa,
        "transport_diagnostics": remote["diagnostics"], "originals_rewritten": False, "database_commit_verified_by_collector": False}
    write(output / "local-verification.json", encoded(local))
    print(json.dumps({"local_directory": str(output), "files_verified": local["files_verified"],
        "excluded_hash_only": len(local["excluded_hash_only"]), "zip_packages_verified": len(qa),
        "archive_sha256": reference["archive_sha256"], "originals_rewritten": False}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
