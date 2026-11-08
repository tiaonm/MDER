# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Fetch and inventory the two approved fixed source snapshots, never execute them.

No package installation, build backend, import, manage.py, collection or schema
generation occurs here. Project execution requires a separately frozen platform.
"""
from __future__ import annotations
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

import argparse
import ast
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import re
import tarfile
import tomllib
import urllib.request
import zipfile
from uuid import uuid4
from uuid import NAMESPACE_URL, uuid5

import yaml


ROOT = Path(__file__).resolve().parents[2]
PROJECTS = {
    "inventree": {"repository": "InvenTree/InvenTree", "revision": "b9793b0a1fb803f2d2833d58ac77e6020acc5381"},
    "paperless": {"repository": "paperless-ngx/paperless-ngx", "revision": "c5bb5b237baffa6cf2d9077265ba0d2a413a4bcc"},
}
MAX_ARCHIVE = 256 * 1024 * 1024
MAX_TREE = 1024 * 1024 * 1024
MAX_FILES = 65536


class _NoAliasDumper(yaml.SafeDumper):
    def ignore_aliases(self, data):
        return True


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def inventory(source_root):
    records = []
    for path in sorted(source_root.rglob("*"), key=lambda value: value.relative_to(source_root).as_posix()):
        if path.is_symlink():
            raise ValueError("source symlinks are not accepted in this prepared profile")
        if path.is_dir():
            continue
        if not path.is_file():
            raise ValueError("source includes a non-regular file")
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            while block := stream.read(1024 * 1024):
                digest.update(block)
        records.append({"path": path.relative_to(source_root).as_posix(),
                        "sha256": digest.hexdigest(), "bytes": path.stat().st_size})
    file_map = {item["path"]: item["sha256"] for item in records}
    return {"schema": "d4-source-tree/v2", "definition": "tree_sha256 = SHA256 of UTF-8 canonical JSON {POSIX relative-file-path:byte-SHA256} map; keys sorted; no final newline; all regular files; no links",
            "files": records, "file_count": len(records),
            "tree_sha256": hashlib.sha256(canonical(file_map)).hexdigest(),
            "inventory_records_sha256": hashlib.sha256(canonical(records)).hexdigest()}


def fetch(name):
    selected = PROJECTS[name]
    directory = ROOT / "runtime/d4/projects" / (name + "-" + selected["revision"][:12])
    source = directory / "source"
    manifest = directory / "source_inventory.json"
    if manifest.exists():
        stored = json.loads(manifest.read_text(encoding="utf-8"))
        current = inventory(source)
        stored_tree = current["inventory_records_sha256"] if stored.get("schema") == "d4-source-tree/v1" else current["tree_sha256"]
        if current["files"] != stored["files"] or stored_tree != stored["tree_sha256"]:
            raise ValueError("existing immutable source differs from its recorded inventory")
        binding = directory / "source_binding.json"
        expected = {"schema": "d4-source-binding/v1", "revision": selected["revision"],
                    "archive_sha256": stored["archive_sha256"], "source_inventory_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
                    "tree_sha256": current["tree_sha256"], "inventory_records_sha256": current["inventory_records_sha256"],
                    "file_count": current["file_count"], "definition": current["definition"]}
        if binding.exists():
            if json.loads(binding.read_text(encoding="utf-8")) != expected:
                raise ValueError("immutable source binding differs")
        else:
            binding.write_text(json.dumps(expected, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return {"project": name, "source": str(source), "inventory": str(manifest),
                "tree_sha256": current["tree_sha256"], "file_count": current["file_count"], "reused": True}
    if directory.exists():
        raise ValueError("partial destination retained; inspect before choosing a new explicit destination")
    directory.mkdir(parents=True, exist_ok=False)
    url = "https://codeload.github.com/" + selected["repository"] + "/tar.gz/" + selected["revision"]
    archive = directory / "original-source.tar.gz"
    request = urllib.request.Request(url, headers={"User-Agent": "D4-source-inventory/1"})
    size, digest = 0, hashlib.sha256()
    with urllib.request.urlopen(request, timeout=60) as response, archive.open("xb") as output:
        if not response.url.startswith("https://codeload.github.com/"):
            raise ValueError("unexpected archive endpoint")
        while block := response.read(1024 * 1024):
            size += len(block)
            if size > MAX_ARCHIVE:
                raise ValueError("source archive exceeds frozen acquisition bound")
            digest.update(block)
            output.write(block)
    source.mkdir()
    seen, total, top = set(), 0, None
    with tarfile.open(archive, "r:gz") as bundle:
        members = bundle.getmembers()
        if len(members) > MAX_FILES:
            raise ValueError("source archive entry limit exceeded")
        for member in members:
            parts = PurePosixPath(member.name).parts
            if not parts or member.name.startswith("/") or "\\" in member.name or any(piece in {".", ".."} or ":" in piece for piece in parts):
                raise ValueError("unsafe archive member path")
            top = parts[0] if top is None else top
            if parts[0] != top:
                raise ValueError("archive has multiple source roots")
            relative = PurePosixPath(*parts[1:])
            if len(parts) == 1:
                if not member.isdir():
                    raise ValueError("archive root is not a directory")
                continue
            key = relative.as_posix()
            if key in seen:
                raise ValueError("archive includes a duplicate path")
            seen.add(key)
            target = source.joinpath(*relative.parts)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if not member.isfile():
                raise ValueError("source archive includes symlink, hardlink or special file")
            total += member.size
            if total > MAX_TREE:
                raise ValueError("source tree acquisition limit exceeded")
            target.parent.mkdir(parents=True, exist_ok=True)
            contents = bundle.extractfile(member)
            if contents is None:
                raise ValueError("archive regular-file payload missing")
            with contents, target.open("xb") as output:
                shutil.copyfileobj(contents, output, 1024 * 1024)
            if target.stat().st_size != member.size:
                raise ValueError("archive member size differs from declaration")
    result = inventory(source)
    result.update(project=name, repository=selected["repository"], revision=selected["revision"],
                  archive_url=url, archive_sha256=digest.hexdigest(), archive_bytes=size,
                  acquired_at=datetime.now(timezone.utc).isoformat(), source_executions=0)
    manifest.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"project": name, "source": str(source), "inventory": str(manifest),
            "archive_sha256": digest.hexdigest(), "tree_sha256": result["tree_sha256"],
            "file_count": result["file_count"], "source_executions": 0, "reused": False}


def project_inputs(name):
    """Prepare only declarations derived from the already acquired original bytes."""
    selected = PROJECTS[name]
    source = ROOT / "runtime/d4/projects" / (name + "-" + selected["revision"][:12]) / "source"
    tree = inventory(source)
    if not tree["file_count"]:
        raise ValueError("the fixed source archive has not been acquired")

    def file_hash(relative):
        return hashlib.sha256((source / relative).read_bytes()).hexdigest()

    def oracle(relative, locator):
        return {"ref": "https://github.com/" + selected["repository"] + "/blob/" + selected["revision"] + "/" + relative,
                "sha256": file_hash(relative), "locator": locator}

    backend = "src/backend/InvenTree" if name == "inventree" else "src"
    manage = backend + "/manage.py"

    def command(argv):
        return {"script": "manage.py", "sha256": file_hash(manage), "argv": argv}

    startup = {"schema": "d4-startup/v1", "profile": "d4-linux-private-v1",
               "target_ref": "target:d4:" + name, "instance_ref": str(uuid5(NAMESPACE_URL, selected["repository"] + "@" + selected["revision"])),
               "snapshot": {"source_ref": "https://github.com/" + selected["repository"],
                            "revision": selected["revision"], "tree_sha256": tree["tree_sha256"]},
               "environment_ref": "environment:d4-" + name + "-py312-v1", "cwd": backend,
               "initialize": [command(["migrate", "--noinput"])],
               "serve": command(["runserver", "127.0.0.1:18786", "--noreload"]),
               "pytest": {"paths": [], "plugins": ["django"], "timeout_seconds": 600},
               "readiness": {"path": "/api/stock/1234/" if name == "inventree" else "/api/tags/",
                             "status": 200, "identity_ref": "operator", "attempts": 5,
                             "timeout_seconds": 5, "interval_seconds": 2},
               "timeouts": {"run_seconds": 1800, "request_seconds": 60, "stop_seconds": 15}}
    identity = {"schema": "d4-identity-data/v1", "identities": {
        "operator": {"scheme": "basic", "credential_ref": "credential:d4-" + name + "-operator", "roles": ["superuser"]}},
        "data": {}, "fixtures": []}
    rules = {"schema": "d4-business-rules/v1", "http_headers": {"Accept": "application/json"},
             "contract": {"schema_path": "/api/schema/", "document_media_type": "application/json",
                          "schema_query": {"format": "json"}, "operation": {}}, "flow": {"version": 1, "flow_id": name + "_critical_flow", "steps": []}}

    def step(step_id, method, path, status, source_ref, checks=None, body=None):
        value = {"step_id": step_id, "method": method, "path": path, "identity_ref": "operator",
                 "expect": {"status": status, "json": checks or []}, "source": source_ref}
        if body is not None:
            value["body"] = body
        return value

    if name == "inventree":
        tests = backend + "/stock/test_api.py"
        startup["pytest"]["paths"] = ["stock/test_api.py::StocktakeTest::test_action"]
        fixture_files = [("part", "category"), ("part", "part"), ("part", "test_templates"), ("part", "bom"),
                         ("company", "company"), ("stock", "location"), ("company", "supplier_part"),
                         ("stock", "stock"), ("stock", "stock_tests")]
        for app, fixture in fixture_files:
            relative = backend + "/" + app + "/fixtures/" + fixture + ".yaml"
            identity["fixtures"].append({"path": relative, "sha256": file_hash(relative),
                                          "source": oracle(relative, "entire original fixture; StockAPITestCase.fixtures")})
        startup["initialize"].append(command(["loaddata"] + [fixture for _app, fixture in fixture_files]))
        identity["data"] = {"stock_id": 1234, "initial_quantity": 1234, "counted_quantity": 10}

        def data_ref(key):
            return {"ref": "data", "key": key, "type": "integer", "minimum": 0, "maximum": 1000000}

        path = {"segments": ["/api/stock/", data_ref("stock_id"), "/"]}
        fixture_source = oracle(backend + "/stock/fixtures/stock.yaml", "stock.stockitem pk=1234; fields.part=3; fields.quantity=1234")
        action_source = oracle(tests, "StocktakeTest.test_action: POST api-stock-count items(pk=1234, quantity=10), expected_code=201")
        persistent_source = oracle(backend + "/stock/tests.py", "StockTest.test_stocktake: stocktake replaces quantity; refresh_from_db preserves replacement")
        rules["flow"]["steps"] = [
            step("initial", "GET", path, 200, fixture_source, [{"pointer": "/quantity", "equals": data_ref("initial_quantity")}]),
            step("count", "POST", "/api/stock/count/", 201, action_source,
                 body={"items": [{"pk": data_ref("stock_id"), "quantity": data_ref("counted_quantity") }]}),
            step("persistent", "GET", path, 200, persistent_source, [{"pointer": "/quantity", "equals": data_ref("counted_quantity")}]),
        ]
        rules["contract"]["operation"] = {"method": "GET", "path_template": "/api/part/{id}/serial-numbers/",
            "path": "/api/part/3/serial-numbers/", "identity_ref": "operator", "expected_status": 200,
            "source": oracle(backend + "/part/serializers.py", "PartSerialNumberSerializer.Meta.fields latest,next; latest allow_null; both read_only CharField")}
    else:
        tests = "src/documents/tests/test_api_documents.py"
        startup["pytest"]["paths"] = ["documents/tests/test_api_documents.py::TestDocumentApi::test_tag_color_default"]
        startup["serve"]["argv"].append("--nostatic")
        rules["http_headers"] = {"Accept": "application/json; version=9"}
        identity["data"] = {"color": "#a6cee3"}
        name_value = {"concat": ["d4-", {"ref": "run_id"}], "max_length": 64}
        renamed = {"concat": ["d4-renamed-", {"ref": "run_id"}], "max_length": 64}
        created_id = {"ref": "response", "step_id": "create", "pointer": "/id", "type": "integer", "minimum": 1, "maximum": 2147483647}
        path = {"segments": ["/api/tags/", created_id, "/"]}
        color = {"ref": "data", "key": "color", "type": "string", "min_length": 7, "max_length": 7}
        created = oracle(tests, "TestDocumentApi.test_tag_color_default: POST /api/tags/ 201, persisted default color #a6cee3; original modern serializer color field")
        native = oracle("src/documents/views.py", "TagViewSet(ModelViewSet): original retrieve/update/destroy methods; permission IsAuthenticated,PaperlessObjectPermissions")
        checks = [{"pointer": "/name", "equals": name_value}, {"pointer": "/color", "equals": color}]
        renamed_checks = [{"pointer": "/name", "equals": renamed}, {"pointer": "/color", "equals": color}]
        rules["flow"]["steps"] = [
            step("create", "POST", "/api/tags/", 201, created, checks,
                 body={"name": name_value, "color": color}),
            step("read", "GET", path, 200, native, checks),
            step("rename", "PATCH", path, 200, native, renamed_checks, body={"name": renamed}),
            step("persistent", "GET", path, 200, native, renamed_checks),
            step("delete", "DELETE", path, 204, native),
            step("absent", "GET", path, 404, native),
        ]
        rules["contract"]["operation"] = {"method": "GET", "path_template": "/api/statistics/", "path": "/api/statistics/",
            "identity_ref": "operator", "expected_status": 200,
            "source": oracle("src/documents/views.py", "StatisticsView @extend_schema_view get.responses[(200,application/json)]=OpenApiTypes.OBJECT")}
    startup["initialize"].append(command(["createsuperuser", "--noinput"]))
    return startup, rules, identity


def write_inputs(name):
    # Import only platform-owned pure configuration code; never import a target.
    import sys
    sys.path.insert(0, str(working_path(ROOT, 'platform/src')))
    from quality_platform.d4_project import load_project_config, validate_project, verify_source_files

    documents = project_inputs(name)
    validate_project(*documents)
    destination = working_path(ROOT, 'verification/projects/d4') / name
    destination.mkdir(parents=True, exist_ok=True)
    for filename, body in zip(("startup.yaml", "business_rules.yaml", "identity_data.yaml"), documents):
        path = destination / filename
        raw = yaml.dump(body, Dumper=_NoAliasDumper, allow_unicode=True, sort_keys=False).encode("utf-8")
        if path.exists() and path.read_bytes() != raw:
            raise ValueError("prepared input differs; preserve the original and review a new candidate")
        if not path.exists():
            path.write_bytes(raw)
    project = load_project_config(destination, platform_root=working_path(ROOT, 'platform'))
    source = ROOT / "runtime/d4/projects" / (name + "-" + PROJECTS[name]["revision"][:12]) / "source"
    checked = verify_source_files(source, project)
    return {"project": name, "config_dir": str(destination), "input_sha256": project["input_sha256"],
            "tree_sha256": project["startup"]["snapshot"]["tree_sha256"], "source_files_verified": len(checked["files"]),
            "project_executions": 0}


def dependency_audit():
    """Inspect exact lock records and public package metadata, without builds."""
    output = ROOT / "runtime/d4/dependencies" / (
        datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8])
    output.mkdir(parents=True)
    cache = ROOT / "runtime/d4/dependencies/pypi-metadata"
    cache.mkdir(parents=True, exist_ok=True)
    packages = {}
    base = ROOT / "runtime/d4/projects/inventree-b9793b0a1fb8/source"
    for relative in ("src/backend/requirements.txt", "src/backend/requirements-dev.txt"):
        current = None
        for line in (base / relative).read_text(encoding="utf-8").splitlines():
            match = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^]]+\])?==([^\s;\\]+)", line)
            if match:
                name, version = match.groups()
                key = re.sub(r"[-_.]+", "-", name).lower(), version
                current = packages.setdefault(key, {"name": key[0], "version": version, "projects": [], "hashes": set(), "lock_wheels": []})
                current["projects"].append("inventree:" + relative)
            if current is not None:
                current["hashes"].update(re.findall(r"--hash=sha256:([0-9a-f]{64})", line))
    base = ROOT / "runtime/d4/projects/paperless-c5bb5b237baf/source"
    lock = tomllib.loads((base / "uv.lock").read_text(encoding="utf-8"))
    for item in lock["package"]:
        if "registry" not in item["source"]:
            continue  # local application / explicitly URL-sourced wheels are distinct lock records.
        key = item["name"], item["version"]
        record = packages.setdefault(key, {"name": key[0], "version": key[1], "projects": [], "hashes": set(), "lock_wheels": []})
        record["projects"].append("paperless:uv.lock (entire lock, including unselected groups/markers)")
        record["lock_wheels"].extend(item.get("wheels", []))
        if "sdist" in item:
            record["hashes"].add(item["sdist"]["hash"].removeprefix("sha256:"))
        record["hashes"].update(wheel["hash"].removeprefix("sha256:") for wheel in item.get("wheels", []))

    def metadata(record):
        name, version = record["name"], record["version"]
        target = cache / (name + "-" + version + ".json")
        url = "https://pypi.org/pypi/" + name + "/" + version + "/json"
        try:
            if not target.exists():
                with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "D4-static-lock-audit/1"}), timeout=30) as response:
                    raw = response.read(4 * 1024 * 1024 + 1)
                if len(raw) > 4 * 1024 * 1024:
                    raise ValueError("package metadata size limit")
                json.loads(raw.decode("utf-8"))
                target.write_bytes(raw)
            raw = target.read_bytes()
            document = json.loads(raw)
            candidates = [item for item in document.get("urls", []) if item.get("digests", {}).get("sha256") in record["hashes"]]
            wheels = [item for item in candidates if item.get("packagetype") == "bdist_wheel"]
            return {"name": name, "version": version, "projects": sorted(set(record["projects"])),
                    "metadata_url": url, "metadata_sha256": hashlib.sha256(raw).hexdigest(),
                    "metadata_file": str(target.relative_to(ROOT)).replace("\\", "/"),
                    "locked_distributions_found": len(candidates), "locked_wheel_count": len(wheels),
                    "no_locked_wheel": not wheels,
                    "locked_wheel_filenames": [item["filename"] for item in wheels],
                    "locked_sdists": [{"filename": item["filename"], "url": item["url"], "sha256": item["digests"]["sha256"]}
                                      for item in candidates if item.get("packagetype") == "sdist"]}
        except Exception as error:
            return {"name": name, "version": version, "projects": sorted(set(record["projects"])),
                    "metadata_url": url, "error": type(error).__name__ + ":" + str(error), "no_locked_wheel": None}

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(metadata, [packages[key] for key in sorted(packages)]))
    for record in results:
        if record.get("no_locked_wheel") is not True:
            continue
        sources = record.get("locked_sdists", [])
        if len(sources) != 1:
            record["build_metadata_status"] = "blocked: expected one locked original sdist"
            continue
        original = sources[0]
        folder = output / "source-only" / (record["name"] + "-" + record["version"])
        folder.mkdir(parents=True)
        archive = folder / original["filename"]
        try:
            if not original["url"].startswith("https://files.pythonhosted.org/"):
                raise ValueError("unapproved package-file endpoint")
            with urllib.request.urlopen(original["url"], timeout=30) as response:
                raw = response.read(32 * 1024 * 1024 + 1)
            if len(raw) > 32 * 1024 * 1024 or hashlib.sha256(raw).hexdigest() != original["sha256"]:
                raise ValueError("original sdist bound/hash mismatch")
            archive.write_bytes(raw)
            selected = {}
            if zipfile.is_zipfile(archive):
                with zipfile.ZipFile(archive) as bundle:
                    for item in bundle.infolist():
                        parts = PurePosixPath(item.filename).parts
                        if len(parts) == 2 and parts[1] in {"pyproject.toml", "setup.cfg", "setup.py"}:
                            if item.file_size > 1024 * 1024:
                                raise ValueError("build metadata size limit")
                            selected[parts[1]] = bundle.read(item)
            else:
                with tarfile.open(archive, "r:*") as bundle:
                    for item in bundle:
                        parts = PurePosixPath(item.name).parts
                        if len(parts) == 2 and parts[1] in {"pyproject.toml", "setup.cfg", "setup.py"} and item.isfile():
                            if item.size > 1024 * 1024:
                                raise ValueError("build metadata size limit")
                            with bundle.extractfile(item) as stream:
                                selected[parts[1]] = stream.read()
            details = {"files": {}, "build_system": None, "setup_requires_literals": [],
                       "limitations": "Static declarations only; dynamic setup/build-hook requirements are not executed or inferred."}
            for filename, payload in selected.items():
                (folder / filename).write_bytes(payload)
                details["files"][filename] = hashlib.sha256(payload).hexdigest()
                text = payload.decode("utf-8-sig")
                if filename == "pyproject.toml":
                    details["build_system"] = tomllib.loads(text).get("build-system")
                elif filename == "setup.py":
                    tree = ast.parse(text)
                    if sum(1 for _ in ast.walk(tree)) > 10000:
                        raise ValueError("setup AST bound")
                    for node in ast.walk(tree):
                        if isinstance(node, ast.keyword) and node.arg == "setup_requires":
                            try:
                                details["setup_requires_literals"].append(ast.literal_eval(node.value))
                            except (ValueError, TypeError):
                                details["setup_requires_literals"].append("dynamic: not evaluated")
            if details["build_system"] is None:
                details["build_system"] = {"build-backend": "setuptools.build_meta:__legacy__", "requires": ["setuptools>=40.8.0"],
                                           "origin": "PEP 517 frontend fallback; source has no explicit build-system table"}
            record["static_build_metadata"] = details
            record["source_archive"] = str(archive.relative_to(ROOT)).replace("\\", "/")
            record["build_metadata_status"] = "read only; no source code executed"
        except Exception as error:
            record["build_metadata_status"] = "blocked:" + type(error).__name__ + ":" + str(error)
    result = {"schema": "d4-static-dependency-audit/v1", "generated_at": datetime.now(timezone.utc).isoformat(),
              "scope": "entire approved original locks, including groups/markers not selected for execution; no-wheel means no artifact hash matching these lock entries, not Python-tag compatibility",
              "packages": results, "package_count": len(results),
              "no_locked_wheel_count": sum(record.get("no_locked_wheel") is True for record in results),
              "metadata_error_count": sum("error" in record for record in results), "builds_executed": 0, "projects_executed": 0}
    target = output / "audit.json"
    target.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"audit": str(target), "package_count": len(results), "no_locked_wheel_count": result["no_locked_wheel_count"],
            "metadata_error_count": result["metadata_error_count"], "builds_executed": 0, "projects_executed": 0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fetch", action="store_true", help="download and inventory only; executes no project code")
    parser.add_argument("--project", choices=tuple(PROJECTS), action="append")
    parser.add_argument("--write-inputs", action="store_true", help="write the three static YAML declarations after source acquisition; no target execution")
    parser.add_argument("--dependency-audit", action="store_true", help="read original locks, exact PyPI metadata and source build declarations; never builds")
    args = parser.parse_args()
    if not args.fetch and not args.write_inputs and not args.dependency_audit:
        print(json.dumps({"action": "prepare-only", "projects": PROJECTS, "project_executions": 0}, ensure_ascii=False))
        return
    for name in args.project or PROJECTS:
        if args.fetch:
            print(json.dumps(fetch(name), ensure_ascii=False), flush=True)
        if args.write_inputs:
            print(json.dumps(write_inputs(name), ensure_ascii=False), flush=True)
    if args.dependency_audit:
        print(json.dumps(dependency_audit(), ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
