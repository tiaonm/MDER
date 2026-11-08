# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Read-only historical protection and an explicit independent D11 freeze.

The check command does not manage services, query targets or touch databases.
The freeze command is invoked only after the reviewed candidate is complete.
"""
from __future__ import annotations
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

import argparse
import ast
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(working_path(ROOT, 'verification')))
from d10_release import ALLOWED_SOURCE_SUFFIXES, FRONTEND_ROOT_FILES, protection as d10_protection
from d10_release import canonical, digest, encoded, filemap, safe_path
from d10_release import safe_working_source


VERSION = "0.3.0rc1"
NAME = "product-console-" + VERSION
D10_BASELINE = "runtime/d10/baselines/product-console-0.2.0rc1.json"
D10_BASELINE_SHA256 = "4b95c23d78bfe3f9a9004cea6158d1dbebefa646506005a52ba22db85b6c576f"


class ReleaseError(ValueError):
    pass


def utc():
    return datetime.now(timezone.utc).isoformat()


def protection(root):
    result = d10_protection(root)
    result["schema"] = "d11-named-material-protection/v1"
    result["coverage_limit"] = "仅覆盖八个历史ZIP、原执行/报告发布及其基线、D9和D10冻结产品发布/基线/ZIP；不是全工作区审计。"
    entry = {"baseline": D10_BASELINE, "baseline_sha256": D10_BASELINE_SHA256, "passed": False}
    try:
        raw = safe_path(root, D10_BASELINE).read_bytes()
        if digest(raw) != D10_BASELINE_SHA256:
            raise ReleaseError("D10_BASELINE_CHANGED")
        baseline = json.loads(raw.decode("utf-8"))
        if baseline.get("schema") != "product-console-baseline/v2" or baseline.get("version") != "0.2.0rc1":
            raise ReleaseError("D10_BASELINE_SCHEMA")
        expected = baseline["files"]
        actual = filemap(Path(root) / baseline["release"])
        if actual != expected or len(actual) != 43:
            raise ReleaseError("D10_RELEASE_FILE_SET_OR_BYTES_CHANGED")
        archive = safe_path(root, baseline["archive"])
        if digest(archive.read_bytes()) != baseline["archive_sha256"]:
            raise ReleaseError("D10_ARCHIVE_CHANGED")
        if safe_path(root, D10_BASELINE + ".sha256").read_text(encoding="ascii").strip() != D10_BASELINE_SHA256 + "  " + Path(D10_BASELINE).name:
            raise ReleaseError("D10_BASELINE_SIDECAR_CHANGED")
        if safe_path(root, baseline["archive"] + ".sha256").read_text(encoding="ascii").strip() != baseline["archive_sha256"] + "  " + archive.name:
            raise ReleaseError("D10_ARCHIVE_SIDECAR_CHANGED")
        with zipfile.ZipFile(archive) as source:
            names = source.namelist()
            if len(names) != len(set(names)) or {name:digest(source.read(name)) for name in names} != expected:
                raise ReleaseError("D10_ARCHIVE_MEMBERS_CHANGED")
        # Reused guards must be the already reviewed frozen tool bytes, not a
        # later working copy that happens to produce a similar green result.
        for borrowed in ("verification/d10_release.py", "verification/d9_release.py"):
            if digest(safe_working_source(root, borrowed).read_bytes()) != expected[borrowed]:
                raise ReleaseError("BORROWED_GUARD_SOURCE_CHANGED:" + borrowed)
        entry.update(passed=True, release=baseline["release"], files=expected,
                     file_count=len(actual), archive=baseline["archive"],
                     archive_sha256=baseline["archive_sha256"], complete_file_set_matches=True,
                     all_file_bytes_match=True, old_digest_sidecars_match=True,
                     working_guard_bytes_match_frozen=True)
        result["covered_old_release_file_count"] += len(actual)
    except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile) as exc:
        result["errors"].append({"path": D10_BASELINE, "code": type(exc).__name__ + ":" + str(exc)})
    result["d10_product"] = entry
    result.update(passed=not result["errors"], finished_at=utc())
    return result


def save_record(root, category, value):
    folder = Path(root) / "runtime/d11" / category / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8])
    folder.mkdir(parents=True, exist_ok=False)
    path = folder / "result.json"
    with path.open("xb") as output:
        output.write(encoded(value))
    return path


def _verification_dependencies(root, relative):
    # 依赖名称保持verification/...，当前文件读取才映射到tests/verification。
    path = safe_working_source(root, relative)
    text = path.read_text(encoding="utf-8")
    candidates = set()
    if path.suffix == ".py":
        tree = ast.parse(text, filename=relative)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                candidates.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    candidates.add(node.module)
                if node.module == "verification":
                    candidates.update("verification." + alias.name for alias in node.names)
        for module in candidates:
            parts = module.split(".")
            if parts[0] == "verification":
                candidate = "verification/" + "/".join(parts[1:]) + ".py"
            elif len(parts) == 1:
                candidate = "verification/" + module + ".py"
            else:
                continue
            if working_path(root, candidate).is_file():
                yield candidate
    # Covers relative ESM helper imports and Python tools loading a local
    # helper by filename; product/frontend sources are separately collected.
    for name in re.findall(r"['\"](?:\./)?(d(?:9|10|11)[A-Za-z0-9_.-]*\.(?:py|mjs))['\"]", text):
        candidate = "verification/" + name
        if working_path(root, candidate).is_file():
            yield candidate


def release_inputs(root):
    root = Path(root).resolve()
    names = set()
    for folder_name in ("product_console", "frontend/src"):
        # 物理目录与发布成员名分开；不会改写旧发布清单或冻结摘要。
        folder = working_path(root, folder_name)
        if not folder.is_dir():
            raise ReleaseError("SOURCE_DIRECTORY_MISSING:" + folder_name)
        for path in folder.rglob("*"):
            if "__pycache__" in path.parts or not path.is_file():
                continue
            if path.suffix.lower() not in ALLOWED_SOURCE_SUFFIXES:
                raise ReleaseError("UNEXPECTED_SOURCE_FILE:" + path.relative_to(root).as_posix())
            names.add(folder_name + "/" + path.relative_to(folder).as_posix())
    names.update("frontend/" + name for name in FRONTEND_ROOT_FILES)
    seeds = {"verification/" + path.name for pattern in ("d11*.py", "d11*.mjs")
             for path in (working_path(root, 'verification')).glob(pattern)}
    seeds.update({"verification/d10_release.py", "verification/d9_release.py"})
    pending, checked = list(seeds), set()
    while pending:
        name = pending.pop()
        if name in checked:
            continue
        checked.add(name)
        for dependency in _verification_dependencies(root, name):
            if dependency not in checked:
                pending.append(dependency)
    names.update(checked)
    names.add("实施记录/D11_运行说明.md")
    for name in names:
        if any(part in {"node_modules", "private", "postgres", "_work", ".git", "__pycache__"} for part in name.split("/")):
            raise ReleaseError("PRIVATE_OR_RUNTIME_INPUT_DENIED")
        safe_working_source(root, name)
    return sorted(names)


def freeze(root, protected, protection_path):
    root = Path(root).resolve()
    if not protected["passed"]:
        raise ReleaseError("OLD_MATERIAL_PROTECTION_FAILED")
    release = root / "releases" / NAME
    baseline_path = root / "runtime/d11/baselines" / (NAME + ".json")
    archive_path = root / "releases" / (NAME + ".zip")
    for destination in (release, baseline_path, baseline_path.with_suffix(".json.sha256"),
                        archive_path, archive_path.with_suffix(".zip.sha256")):
        if destination.exists():
            raise ReleaseError("REFUSE_TO_OVERWRITE:" + str(destination))
    inputs = release_inputs(root)
    payload = {name:safe_working_source(root,name).read_bytes() for name in inputs}
    if not re.search(rb'__version__\s*=\s*[\'"]0\.3\.0rc1[\'"]', payload["product_console/__init__.py"]):
        raise ReleaseError("PRODUCT_VERSION_MISMATCH")
    if not {"product_console/static/materials.js", "product_console/static/materials.css"} <= payload.keys():
        raise ReleaseError("COMPILED_FRONTEND_MISSING")
    expected = {name:digest(raw) for name,raw in sorted(payload.items())}
    release.mkdir(exist_ok=False)
    for name,raw in payload.items():
        path = release.joinpath(*name.split("/"))
        path.parent.mkdir(parents=True,exist_ok=True)
        with path.open("xb") as output:
            output.write(raw)
    if filemap(release) != expected:
        raise ReleaseError("RELEASE_COPY_CHANGED")
    if any(digest(safe_working_source(root,name).read_bytes()) != value for name,value in expected.items()):
        raise ReleaseError("WORKING_SOURCE_CHANGED_DURING_FREEZE")
    with zipfile.ZipFile(archive_path,"x",compression=zipfile.ZIP_DEFLATED) as archive:
        for name,raw in sorted(payload.items()):
            archive.writestr(name,raw)
    archive_sha = digest(archive_path.read_bytes())
    with zipfile.ZipFile(archive_path) as archive:
        members = archive.namelist()
        if len(members) != len(set(members)) or {name:digest(archive.read(name)) for name in members} != expected:
            raise ReleaseError("RELEASE_ARCHIVE_CHANGED")
    baseline = {"schema":"product-console-baseline/v3", "version":VERSION, "captured_at":utc(),
                "release":release.relative_to(root).as_posix(), "files":expected,
                "source_file_count":len(expected), "release_filemap_sha256":digest(canonical(expected)),
                "archive":archive_path.relative_to(root).as_posix(), "archive_sha256":archive_sha,
                "protection_record":Path(protection_path).relative_to(root).as_posix(),
                "protection_record_sha256":digest(Path(protection_path).read_bytes()),
                "scope":"D11产品计划版本与历史证据参考对照；不生成当前执行结果或正式结论。",
                "package_contents":"产品源码/同源构建产物、前端组件/锁定构建说明、D11工程工具及必要D10/D9本地helper依赖、运行说明；不含数据库/凭据/node_modules/_work/历史ZIP副本。",
                "verification_helpers":[name for name in inputs if name.startswith("verification/")],
                "workspace_dependency":"需既有工作区Python/独立PostgreSQL及具名历史材料；前端重建依package-lock执行npm ci。",
                "new_target_runs":0, "new_security_experiments":0}
    baseline_path.parent.mkdir(parents=True,exist_ok=True)
    baseline_raw = encoded(baseline)
    with baseline_path.open("xb") as output:
        output.write(baseline_raw)
    with baseline_path.with_suffix(".json.sha256").open("x",encoding="ascii") as output:
        output.write(digest(baseline_raw)+"  "+baseline_path.name+"\n")
    with archive_path.with_suffix(".zip.sha256").open("x",encoding="ascii") as output:
        output.write(archive_sha+"  "+archive_path.name+"\n")
    readback = {"schema":"d11-freeze-readback/v1", "version":VERSION, "passed":True,
                "working_equals_release_equals_zip_equals_baseline":True,
                "source_file_count":len(expected), "archive_sha256":archive_sha,
                "baseline_sha256":digest(baseline_raw), "recorded_at":utc(),
                "verification_helpers":baseline["verification_helpers"]}
    readback_path = save_record(root,"freeze-readback",readback)
    return {"version":VERSION, "release":str(release), "source_files":len(expected),
            "baseline":str(baseline_path), "baseline_sha256":digest(baseline_raw),
            "release_filemap_sha256":baseline["release_filemap_sha256"],
            "archive":str(archive_path), "archive_sha256":archive_sha, "readback":str(readback_path)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("check","freeze"))
    parser.add_argument("--root",type=Path,default=ROOT)
    args = parser.parse_args()
    root = args.root.resolve()
    protected = protection(root)
    record = save_record(root,"protection",protected)
    response = {"action":args.action, "passed":protected["passed"], "protection_record":str(record),
                "historical_zips":protected["covered_historical_zip_count"],
                "old_release_files":protected["covered_old_release_file_count"], "errors":protected["errors"]}
    if args.action == "freeze" and protected["passed"]:
        try:
            response["freeze"] = freeze(root,protected,record)
        except (OSError,ValueError,KeyError,TypeError,zipfile.BadZipFile,SyntaxError) as exc:
            response.update(passed=False,freeze_error=type(exc).__name__+":"+str(exc))
    print(json.dumps(response,ensure_ascii=False))
    return 0 if response["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
