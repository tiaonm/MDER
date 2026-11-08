# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Read fixed dependency metadata and original build declarations; never build.

Queries only exact versions in the approved source locks. A PyPI wheel omitted
from a lock, an incompatible wheel, and a release with no wheel are different
facts. Only the last can enter the separately approved narrow source-build gate.
"""
from __future__ import annotations

import argparse
import ast
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import tarfile
import tomllib
import urllib.request
from uuid import uuid4
import zipfile
from urllib.parse import urlsplit, unquote


ROOT = Path(__file__).resolve().parents[2]
SOURCES = {
    "inventree": ROOT / "runtime/d4/projects/inventree-b9793b0a1fb8/source",
    "paperless": ROOT / "runtime/d4/projects/paperless-c5bb5b237baf/source",
}


def now():
    return datetime.now(timezone.utc).isoformat()


def normalized(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def candidates(projects):
    result = []
    if "paperless" in projects:
        original = SOURCES["paperless"] / "uv.lock"
        lock = tomllib.loads(original.read_text(encoding="utf-8"))
        for item in lock["package"]:
            if "registry" not in item["source"] or item.get("wheels"):
                continue
            result.append({"project": "paperless", "name": item["name"], "version": item["version"],
                           "lock_file": str(original.relative_to(ROOT)).replace("\\", "/"),
                           "lock_file_sha256": hashlib.sha256(original.read_bytes()).hexdigest(),
                           "lock_wheel_count": 0, "lock_sdist": item.get("sdist"),
                           "lock_hashes": [item["sdist"]["hash"].removeprefix("sha256:")] if "sdist" in item else []})
    if "inventree" in projects:
        combined = {}
        for name in ("src/backend/requirements.txt", "src/backend/requirements-dev.txt"):
            original = SOURCES["inventree"] / name
            current = None
            for line in original.read_text(encoding="utf-8").splitlines():
                match = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^]]+\])?==([^\s;\\]+)", line)
                if match:
                    package, version = match.groups()
                    key = normalized(package), version
                    current = combined.setdefault(key, {"project": "inventree", "name": key[0], "version": version,
                        "lock_files": [], "lock_hashes": [], "lock_wheel_count": None})
                    current["lock_files"].append({"path": name, "sha256": hashlib.sha256(original.read_bytes()).hexdigest()})
                if current is not None:
                    current["lock_hashes"].extend(re.findall(r"--hash=sha256:([0-9a-f]{64})", line))
        result.extend(combined.values())
    return sorted(result, key=lambda item: (item["project"], item["name"], item["version"]))


def read_url(url, limit):
    if not url.startswith(("https://pypi.org/pypi/", "https://files.pythonhosted.org/")):
        raise ValueError("only official exact package metadata and file hosts are allowed")
    request = urllib.request.Request(url, headers={"User-Agent": "D4-static-dependency-inspection/1"})
    with urllib.request.urlopen(request, timeout=30) as response:
        if not response.url.startswith(("https://pypi.org/pypi/", "https://files.pythonhosted.org/")):
            raise ValueError("unexpected package metadata redirect")
        raw = response.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("static acquisition bound exceeded")
    return raw


def inspect_metadata(record, output):
    result = dict(record)
    directory = output / record["project"] / (record["name"] + "-" + record["version"])
    directory.mkdir(parents=True)
    url = "https://pypi.org/pypi/" + record["name"] + "/" + record["version"] + "/json"
    result["official_metadata_url"] = url
    try:
        raw = read_url(url, 4 * 1024 * 1024)
        metadata = json.loads(raw.decode("utf-8"))
        (directory / "pypi.json").write_bytes(raw)
        wheels = [item for item in metadata.get("urls", []) if item.get("packagetype") == "bdist_wheel"]
        sdists = [item for item in metadata.get("urls", []) if item.get("packagetype") == "sdist"]
        hashes = set(record["lock_hashes"])
        result.update(metadata_sha256=hashlib.sha256(raw).hexdigest(), observed_at=now(),
                      pypi_wheel_count=len(wheels), pypi_sdist_count=len(sdists),
                      pypi_only_sdist=not wheels and bool(sdists),
                      locked_wheel_count=sum(item["digests"]["sha256"] in hashes for item in wheels),
                      wheel_filenames=[item["filename"] for item in wheels],
                      requires_dist=metadata.get("info", {}).get("requires_dist"),
                      requires_python=metadata.get("info", {}).get("requires_python"),
                      static_directory=str(directory.relative_to(ROOT)).replace("\\", "/"))
        locked_sdists = [item for item in sdists if item["digests"]["sha256"] in hashes]
        result["locked_sdists"] = [{"filename": item["filename"], "url": item["url"], "sha256": item["digests"]["sha256"]}
                                    for item in locked_sdists]
        # Read-only source inspection is distinct from permission to build. A
        # release with a Py2-only wheel (for example) still fails the literal
        # approved "no PyPI wheel" build gate; this does not relax that gate.
        if result["pypi_only_sdist"] or result["locked_wheel_count"] == 0:
            if len(locked_sdists) != 1:
                raise ValueError("source-only exact version has no unique original-lock-matching sdist")
            item = locked_sdists[0]
            raw = read_url(item["url"], 32 * 1024 * 1024)
            if hashlib.sha256(raw).hexdigest() != item["digests"]["sha256"]:
                raise ValueError("original locked source SHA256 mismatch")
            filename = item["filename"]
            if Path(filename).name != filename or "/" in filename or "\\" in filename:
                raise ValueError("unsafe original package filename")
            archive = directory / filename
            archive.write_bytes(raw)
            result["build_declarations"] = read_build_declarations(archive, directory)
    except Exception as error:
        result["error"] = type(error).__name__ + ":" + str(error)
    return result


def read_build_declarations(archive, destination):
    selected = {}

    def take(path, size, read):
        parts = PurePosixPath(path).parts
        if len(parts) == 2 and parts[1] in {"pyproject.toml", "setup.cfg", "setup.py"}:
            if size > 1024 * 1024:
                raise ValueError("build declaration size limit exceeded")
            if parts[1] in selected:
                raise ValueError("duplicate build declaration")
            selected[parts[1]] = read()

    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as bundle:
            for item in bundle.infolist():
                take(item.filename, item.file_size, lambda item=item: bundle.read(item))
    else:
        with tarfile.open(archive, "r:*") as bundle:
            for index, item in enumerate(bundle):
                if index > 65536:
                    raise ValueError("package archive entry bound exceeded")
                if item.isfile():
                    def read(item=item):
                        with bundle.extractfile(item) as stream:
                            return stream.read()
                    take(item.name, item.size, read)
    result = {"files": {}, "build_system": None, "setup_requires_literals": [],
              "limitations": "Static declarations only; dynamic backend/setup requirements were not executed or inferred."}
    for name, raw in selected.items():
        (destination / name).write_bytes(raw)
        result["files"][name] = hashlib.sha256(raw).hexdigest()
        text = raw.decode("utf-8-sig")
        if name == "pyproject.toml":
            result["build_system"] = tomllib.loads(text).get("build-system")
        elif name == "setup.py":
            tree = ast.parse(text)
            if sum(1 for _ in ast.walk(tree)) > 10000:
                raise ValueError("setup AST bound exceeded")
            for node in ast.walk(tree):
                if isinstance(node, ast.keyword) and node.arg == "setup_requires":
                    try:
                        result["setup_requires_literals"].append(ast.literal_eval(node.value))
                    except (ValueError, TypeError):
                        result["setup_requires_literals"].append("dynamic: not evaluated")
    if result["build_system"] is None:
        result["build_system"] = {"build-backend": "setuptools.build_meta:__legacy__", "requires": ["setuptools>=40.8.0"],
                                  "origin": "frontend legacy fallback, not an explicit source declaration"}
    return result


def wheel_tag_compatible(filename):
    """CPython 3.12, normal ABI, Debian bookworm glibc 2.36, x86_64.

    This is a static filename-tag check, not an installation/runtime attestation.
    Version/marker dependency selection and binary linking are separate gates.
    """
    if not filename.endswith(".whl"):
        return False
    parts = filename[:-4].rsplit("-", 3)
    if len(parts) != 4:
        return False
    _distribution, interpreters, abis, platforms = parts

    def platform_ok(value):
        if value in {"any", "linux_x86_64", "manylinux1_x86_64", "manylinux2010_x86_64", "manylinux2014_x86_64"}:
            return True
        match = re.fullmatch(r"manylinux_2_([0-9]+)_x86_64", value)
        return match is not None and 5 <= int(match.group(1)) <= 36

    for interpreter in interpreters.split("."):
        for abi in abis.split("."):
            allowed = interpreter == "cp312" and abi in {"cp312", "abi3", "none"}
            match = re.fullmatch(r"cp3([0-9]+)", interpreter)
            allowed |= bool(match and 2 <= int(match.group(1)) <= 12 and abi == "abi3")
            match = re.fullmatch(r"py3([0-9]*)", interpreter)
            allowed |= bool(match and (not match.group(1) or int(match.group(1)) <= 12) and abi == "none")
            if allowed and any(platform_ok(platform) for platform in platforms.split(".")):
                return True
    return False


def review_saved():
    """Pure calculation over already saved exact metadata and the original lock."""
    observed = {}
    for path in sorted((ROOT / "runtime/d4/sdist-inspection").glob("*/result.json")):
        value = json.loads(path.read_text(encoding="utf-8"))
        if value.get("schema") == "d4-sdist-static-inspection/v1":
            for record in value["records"]:
                if "error" not in record:
                    observed[record["project"], record["name"], record["version"]] = record
    reviewed, artifacts = [], {}
    selected_testing = {"pytest", "pytest-django", "iniconfig", "packaging", "pluggy", "pygments"}
    for (project, name, version), record in sorted(observed.items()):
        if project != "inventree":
            continue
        metadata = json.loads((ROOT / record["static_directory"] / "pypi.json").read_text(encoding="utf-8"))
        files = [item for item in metadata["urls"] if item.get("packagetype") == "bdist_wheel"
                 and item["digests"]["sha256"] in set(record["lock_hashes"])]
        matching = [item["filename"] for item in files if wheel_tag_compatible(item["filename"])]
        runtime = any(item["path"] == "src/backend/requirements.txt" for item in record["lock_files"])
        reviewed.append({"project": project, "name": name, "version": version,
                         "selected": runtime or name in selected_testing,
                         "selection": "original runtime requirements" if runtime else "explicit pytest plugin/tool closure" if name in selected_testing else "unselected other development dependency",
                         "locked_wheel_count": len(files), "compatible_wheel_count": len(matching),
                         "compatible_filenames": matching})
        artifacts[project, name, version] = record
    original = SOURCES["paperless"] / "uv.lock"
    lock = tomllib.loads(original.read_text(encoding="utf-8"))
    grouped = {}
    for item in lock["package"]:
        if "directory" in item["source"] or "virtual" in item["source"]:
            continue
        key = item["name"], item["version"]
        group = grouped.setdefault(key, [])
        group.extend(unquote(PurePosixPath(urlsplit(wheel["url"]).path).name) for wheel in item.get("wheels", []))
        if item["source"].get("url", "").endswith(".whl"):
            group.append(unquote(PurePosixPath(urlsplit(item["source"]["url"]).path).name))
    for (name, version), filenames in sorted(grouped.items()):
        matching = sorted({filename for filename in filenames if wheel_tag_compatible(filename)})
        reviewed.append({"project": "paperless", "name": name, "version": version,
                         "selection": "whole original lock; optional extras and environment markers require separate selection",
                         "locked_wheel_count": len(set(filenames)), "compatible_wheel_count": len(matching), "compatible_filenames": matching})
    five = [("inventree", "django-mailbox", "4.10.1"), ("inventree", "django-xforwardedfor-middleware", "2.0"),
            ("paperless", "django-allauth", "65.12.1"), ("paperless", "img2pdf", "0.6.1"), ("paperless", "langdetect", "1.0.9")]
    finite = []
    for key in five:
        record = observed[key]
        sdist = record["locked_sdists"][0]
        finite.append({"project": key[0], "name": key[1], "version": key[2],
                       "source_url": sdist["url"], "source_sha256": sdist["sha256"],
                       "source_archive": record["static_directory"] + "/" + sdist["filename"],
                       "build_declarations": record["build_declarations"],
                       "pypi_wheel_count": record["pypi_wheel_count"],
                       "literal_no_pypi_wheel_gate_satisfied": record["pypi_only_sdist"],
                       "build_authorized_by_this_manifest": False,
                       "selection_reason": "original runtime requirements" if key[0] == "inventree" else
                           "direct original application dependency" if key[1] in {"django-allauth", "langdetect"} else "original ocrmypdf runtime transitive dependency"})
    result = {"schema": "d4-finite-dependency-preparation-candidate/v1", "generated_at": now(),
              "target": {"implementation": "CPython", "python": "3.12", "abi": "cp312", "os": "Linux", "architecture": "x86_64", "libc": "glibc 2.36 (Debian bookworm)"},
              "finite_source_candidates": finite, "wheel_tag_review": reviewed,
              "selected_inventree_packages": sum(item.get("selected") is True for item in reviewed),
              "selected_inventree_without_compatible_locked_wheel": [item["name"] + "==" + item["version"] for item in reviewed if item.get("selected") is True and item["compatible_wheel_count"] == 0],
              "whole_paperless_lock_without_compatible_locked_wheel": [item["name"] + "==" + item["version"] for item in reviewed if item["project"] == "paperless" and item["compatible_wheel_count"] == 0],
              "source_builds": 0, "project_executions": 0,
              "limitations": "Source candidates require the new per-package approval. No wheel was installed or linked. Static declarations cannot reveal arbitrary dynamic backend requirements. Paperless list includes unselected DB extras/groups and does not add them to the five-package candidate."}
    directory = ROOT / "runtime/d4/sdist-inspection" / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + "finite-five-" + uuid4().hex[:8])
    directory.mkdir(parents=True)
    path = directory / "preparation_manifest.json"
    path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: value for key, value in result.items() if key not in {"finite_source_candidates", "wheel_tag_review"}} | {"result": str(path)}, ensure_ascii=False))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--metadata", action="store_true", help="download exact official metadata and source declarations only")
    parser.add_argument("--project", choices=tuple(SOURCES), action="append")
    parser.add_argument("--package", action="append", help="restrict to an exact package name already found in the approved locks")
    parser.add_argument("--review-saved", action="store_true", help="pure offline wheel-tag review and finite source manifest; no network/build")
    args = parser.parse_args()
    if args.review_saved:
        if args.metadata or args.package or args.project:
            parser.error("saved review is a separate offline action")
        review_saved()
        return
    records = candidates(args.project or SOURCES)
    if args.package:
        names = set(map(normalized, args.package))
        records = [item for item in records if item["name"] in names]
        if set(item["name"] for item in records) != names:
            parser.error("package is not in the selected fixed original-lock candidates")
    if not args.metadata:
        print(json.dumps({"action": "static-lock-candidates", "candidate_count": len(records), "records": records,
                          "source_builds": 0, "project_executions": 0}, ensure_ascii=False))
        return
    output = ROOT / "runtime/d4/sdist-inspection" / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8])
    output.mkdir(parents=True)
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda record: inspect_metadata(record, output), records))
    report = {"schema": "d4-sdist-static-inspection/v1", "generated_at": now(), "records": results,
              "exact_versions_checked": len(results), "pypi_only_sdist": [item["name"] + "==" + item["version"] for item in results if item.get("pypi_only_sdist")],
              "metadata_errors": sum("error" in item for item in results), "source_builds": 0, "project_executions": 0,
              "limits": "PyPI no-wheel classification is release-level and includes all groups in the selected original locks. It does not establish selected dependency closure or wheel tag compatibility."}
    path = output / "result.json"
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: value for key, value in report.items() if key != "records"} | {"result": str(path)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
