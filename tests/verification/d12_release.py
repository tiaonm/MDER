# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Read-only historical protection and an explicit independent D12 freeze.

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
from d11_release import ALLOWED_SOURCE_SUFFIXES, FRONTEND_ROOT_FILES, protection as d11_protection
from d11_release import canonical, digest, encoded, filemap, safe_path
from d10_release import safe_working_source


VERSION = "0.4.0rc3"
NAME = "product-console-" + VERSION
D11_BASELINE = "runtime/d11/baselines/product-console-0.3.0rc1.json"
D11_BASELINE_SHA256 = "8b105b7e737a86e131636e2427ab09d8dbc350fee6199f35d5e7fd9fac14751a"
D6_BASELINE = "runtime/d6/baselines/d6-advisory-0.1.0rc4.json"
D6_BASELINE_SHA256 = "7fe6cb719b50118183b5617478700fd55e6f965b665b3d004a0e7e6e94880797"
D12_RC1_BASELINE_SHA256 = "924f958a8336a3709cc9d0bda17601477f8a28989a1673ad14bd06cae6914466"


class ReleaseError(ValueError):
    pass


def utc():
    return datetime.now(timezone.utc).isoformat()


def protection(root):
    result = d11_protection(root)
    result["schema"] = "d12-named-material-protection/v1"
    result["coverage_limit"] = "仅覆盖八个历史ZIP、原执行/报告发布及其基线、D9/D10/D11冻结产品发布/基线/ZIP及D6冻结解析器12文件；不是全工作区审计。"
    entry = {"baseline": D11_BASELINE, "baseline_sha256": D11_BASELINE_SHA256, "passed": False}
    try:
        raw = safe_path(root, D11_BASELINE).read_bytes()
        if digest(raw) != D11_BASELINE_SHA256:
            raise ReleaseError("D11_BASELINE_CHANGED")
        baseline = json.loads(raw.decode("utf-8"))
        if baseline.get("schema") != "product-console-baseline/v3" or baseline.get("version") != "0.3.0rc1":
            raise ReleaseError("D11_BASELINE_SCHEMA")
        expected = baseline["files"]
        actual = filemap(Path(root) / baseline["release"])
        if actual != expected or len(actual) != 47:
            raise ReleaseError("D11_RELEASE_FILE_SET_OR_BYTES_CHANGED")
        archive = safe_path(root, baseline["archive"])
        if digest(archive.read_bytes()) != baseline["archive_sha256"]:
            raise ReleaseError("D11_ARCHIVE_CHANGED")
        if safe_path(root, D11_BASELINE + ".sha256").read_text(encoding="ascii").strip() != D11_BASELINE_SHA256 + "  " + Path(D11_BASELINE).name:
            raise ReleaseError("D11_BASELINE_SIDECAR_CHANGED")
        if safe_path(root, baseline["archive"] + ".sha256").read_text(encoding="ascii").strip() != baseline["archive_sha256"] + "  " + archive.name:
            raise ReleaseError("D11_ARCHIVE_SIDECAR_CHANGED")
        with zipfile.ZipFile(archive) as source:
            names = source.namelist()
            if len(names) != len(set(names)) or {name:digest(source.read(name)) for name in names} != expected:
                raise ReleaseError("D11_ARCHIVE_MEMBERS_CHANGED")
        # Reused guards must be the already reviewed frozen tool bytes, not a
        # later working copy that happens to produce a similar green result.
        for borrowed in ("verification/d11_release.py", "verification/d10_release.py", "verification/d9_release.py"):
            if digest(safe_working_source(root, borrowed).read_bytes()) != expected[borrowed]:
                raise ReleaseError("BORROWED_GUARD_SOURCE_CHANGED:" + borrowed)
        entry.update(passed=True, release=baseline["release"], files=expected,
                     file_count=len(actual), archive=baseline["archive"],
                     archive_sha256=baseline["archive_sha256"], complete_file_set_matches=True,
                     all_file_bytes_match=True, old_digest_sidecars_match=True,
                     working_guard_bytes_match_frozen=True)
        result["covered_old_release_file_count"] += len(actual)
    except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile) as exc:
        result["errors"].append({"path": D11_BASELINE, "code": type(exc).__name__ + ":" + str(exc)})
    result["d11_product"] = entry
    dependency = {"baseline":D6_BASELINE,"passed":False}
    try:
        raw = safe_path(root,D6_BASELINE).read_bytes()
        if digest(raw) != D6_BASELINE_SHA256:
            raise ReleaseError("D6_BASELINE_CHANGED")
        fixed = json.loads(raw.decode("utf-8"))
        expected = fixed["files"]
        actual = filemap(Path(root)/"releases/d6-advisory-0.1.0rc4")
        if actual != expected or len(actual) != 12:
            raise ReleaseError("D6_DEPENDENCY_RELEASE_CHANGED")
        dependency.update(passed=True,file_count=len(actual),baseline_sha256=D6_BASELINE_SHA256)
        result["covered_old_release_file_count"] += len(actual)
    except (OSError,ValueError,KeyError,TypeError) as exc:
        result["errors"].append({"path":D6_BASELINE,"code":type(exc).__name__+":"+str(exc)})
    result["d6_dependency"] = dependency
    previous = {"baseline":"runtime/d12/baselines/product-console-0.4.0rc1.json","passed":False}
    try:
        raw=safe_path(root,previous["baseline"]).read_bytes()
        if digest(raw)!=D12_RC1_BASELINE_SHA256:raise ReleaseError("D12_RC1_BASELINE_CHANGED")
        fixed=json.loads(raw)
        if filemap(Path(root)/fixed['release'])!=fixed['files'] or len(fixed['files'])!=54:raise ReleaseError("D12_RC1_RELEASE_CHANGED")
        archive=safe_path(root,fixed['archive'])
        if digest(archive.read_bytes())!=fixed['archive_sha256']:raise ReleaseError("D12_RC1_ZIP_CHANGED")
        with zipfile.ZipFile(archive) as zipped:
            if {name:digest(zipped.read(name)) for name in zipped.namelist()}!=fixed['files']:raise ReleaseError("D12_RC1_ZIP_MEMBERS_CHANGED")
        evidence=Path(root)/'runtime/d12/executions/5689a11d-fef4-4728-bbe8-6fafc19061bf/final'
        if len(filemap(evidence))!=106 or digest(canonical(filemap(evidence)))!='ec760ad0d1814ce2d86f2a8a01c2eb8adcfd5e49c3a375e99513b293708d43b8':raise ReleaseError('FIRST_NATIVE_EVIDENCE_CHANGED')
        previous.update(passed=True,source_files=54,first_native_evidence_files=106)
        result['covered_old_release_file_count']+=54
    except (OSError,ValueError,KeyError,TypeError,zipfile.BadZipFile) as exc:
        result['errors'].append({'path':previous['baseline'],'code':type(exc).__name__+':'+str(exc)})
    result['d12_rc1_and_first_native_run']=previous
    previous2={'baseline':'runtime/d12/baselines/product-console-0.4.0rc2.json','passed':False}
    try:
        raw=safe_path(root,previous2['baseline']).read_bytes()
        if digest(raw)!='e26c8c1e342020778c52d563eee76aa4a74c388bea5f91f9b8de6c823585e540':raise ReleaseError('D12_RC2_BASELINE_CHANGED')
        fixed=json.loads(raw)
        if len(fixed['files'])!=54 or filemap(Path(root)/fixed['release'])!=fixed['files']:raise ReleaseError('D12_RC2_RELEASE_CHANGED')
        archive=safe_path(root,fixed['archive'])
        if digest(archive.read_bytes())!=fixed['archive_sha256']:raise ReleaseError('D12_RC2_ZIP_CHANGED')
        evidence=Path(root)/'runtime/d12/executions/34874a6e-ef72-4bce-9af9-7cecdeb434b6/final'
        if len(filemap(evidence))!=1163 or digest(canonical(filemap(evidence)))!='70baa6eaaaf7200dfc2cfd1e81ce09d45dc713238cc6cde3007b1d6045e31fca':raise ReleaseError('RC2_SEALED_NATIVE_EVIDENCE_CHANGED')
        previous2.update(passed=True,source_files=54,sealed_evidence_files=1163)
        result['covered_old_release_file_count']+=54
    except (OSError,ValueError,KeyError,TypeError,zipfile.BadZipFile) as exc:
        result['errors'].append({'path':previous2['baseline'],'code':type(exc).__name__+':'+str(exc)})
    result['d12_rc2_and_sealed_native_run']=previous2
    result.update(passed=not result["errors"], finished_at=utc())
    return result


def save_record(root, category, value):
    folder = Path(root) / "runtime/d12" / category / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8])
    folder.mkdir(parents=True, exist_ok=False)
    path = folder / "result.json"
    with path.open("xb") as output:
        output.write(encoded(value))
    return path


def _verification_dependencies(root, relative):
    # 只解析当前helper的物理位置；依赖图仍使用原logical成员名。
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
        # 新源码目录不等于新历史身份：采集时映射，返回键仍保留旧logical名。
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
    seeds = {"verification/" + path.name for pattern in ("d12*.py", "d12*.mjs")
             for path in (working_path(root, 'verification')).glob(pattern)}
    seeds.update({"verification/d11_release.py", "verification/d9_release.py"})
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
    names.add("实施记录/D12_运行说明.md")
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
    baseline_path = root / "runtime/d12/baselines" / (NAME + ".json")
    archive_path = root / "releases" / (NAME + ".zip")
    for destination in (release, baseline_path, baseline_path.with_suffix(".json.sha256"),
                        archive_path, archive_path.with_suffix(".zip.sha256")):
        if destination.exists():
            raise ReleaseError("REFUSE_TO_OVERWRITE:" + str(destination))
    inputs = release_inputs(root)
    payload = {name:safe_working_source(root,name).read_bytes() for name in inputs}
    if not re.search(rb'__version__\s*=\s*[\'"]0\.4\.0rc3[\'"]', payload["product_console/__init__.py"]):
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
    baseline = {"schema":"product-console-baseline/v4", "version":VERSION, "captured_at":utc(),
                "release":release.relative_to(root).as_posix(), "files":expected,
                "source_file_count":len(expected), "release_filemap_sha256":digest(canonical(expected)),
                "archive":archive_path.relative_to(root).as_posix(), "archive_sha256":archive_sha,
                "protection_record":Path(protection_path).relative_to(root).as_posix(),
                "protection_record_sha256":digest(Path(protection_path).read_bytes()),
                "scope":"D12限定依赖公告原生Run/Observation执行闭环；不写正式Evaluation，不开放其他方法或接管。",
                "package_contents":"产品源码/同源构建产物、前端组件/锁定构建说明、D12工程工具及必要D11/D9本地helper依赖、运行说明；不含数据库/凭据/node_modules/_work/历史ZIP副本。",
                "verification_helpers":[name for name in inputs if name.startswith("verification/")],
                "workspace_dependency":"需既有工作区Python/独立PostgreSQL及具名历史材料；前端重建依package-lock执行npm ci。",
                "native_dependency_execution_enabled":True, "target_service_access_enabled":False, "other_methods_enabled":False, "live_validation":"本次代码冻结时另存具名执行记录，不把冻结当真实运行通过"}
    baseline_path.parent.mkdir(parents=True,exist_ok=True)
    baseline_raw = encoded(baseline)
    with baseline_path.open("xb") as output:
        output.write(baseline_raw)
    with baseline_path.with_suffix(".json.sha256").open("x",encoding="ascii") as output:
        output.write(digest(baseline_raw)+"  "+baseline_path.name+"\n")
    with archive_path.with_suffix(".zip.sha256").open("x",encoding="ascii") as output:
        output.write(archive_sha+"  "+archive_path.name+"\n")
    readback = {"schema":"d12-freeze-readback/v1", "version":VERSION, "passed":True,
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
