# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Recover only one explicitly named owned RC6 component batch's originals."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
import argparse
import base64
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import tarfile
from uuid import uuid4

from d4_remote import run_python

ROOT = Path(__file__).resolve().parents[2]
GUEST = "/srv/quality-platform-d4-6a76cca0b89a"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--batch", required=True)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()
    if not re.fullmatch(r"component-rc6-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}", args.batch):
        parser.error("one exact current RC6 component batch name required")
    if not args.execute:
        print(json.dumps({"prepare_only": True, "reads": 0, "network_requests": 0}))
        return 0
    local = ROOT / "runtime/d4/components" / args.batch
    if not (local / "tested-platform-map.json").is_file():
        raise ValueError("original local component launch and platform map required")
    destination = local / ("acquisition-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8])
    destination.mkdir(exist_ok=False)
    script = r'''import datetime,hashlib,io,json,os,pathlib,stat,tarfile
root=pathlib.Path(GUEST_ROOT);source=root/'operator-jobs'/EXACT_BATCH
if root.is_symlink() or source.is_symlink() or json.loads((root/'owner.json').read_text())['session']!='6a76cca0b89a':raise RuntimeError('owned exact source required')
facts=json.loads((source/'result.json').read_bytes())
if type(facts.get('cleanup',{}).get('confirmed')) is not bool:raise RuntimeError('actual cleanup fact is missing')
expected=json.loads((source/'code/tested-platform-map.json').read_bytes())
actual={p.relative_to(source/'code/platform').as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted((source/'code/platform').rglob('*')) if p.is_file()}
if actual!=expected:raise RuntimeError('tested platform bytes changed before acquisition')
rows,excluded=[],[]
pruned={'docker-config','tmp','home','component-tests','component-temp'}
for directory,dirs,files in os.walk(source,topdown=True,followlinks=False):
 parent=pathlib.Path(directory)
 for name in list(dirs):
  if name in pruned:
   excluded.append({'path':str(parent/name),'reason':'client config or component scratch/temporary fixture directory not traversed'});dirs.remove(name)
  elif (parent/name).is_symlink():raise RuntimeError('linked artifact subtree denied')
 for name in sorted(files):
  path=parent/name;info=path.lstat()
  if not stat.S_ISREG(info.st_mode) or path.is_symlink():raise RuntimeError('regular component original required')
  if path.suffix in ('.pem','.key','.p12','.pfx'):raise RuntimeError('unexpected key material in component deliverables')
  if info.st_size>4*1024*1024:raise RuntimeError('bounded component original exceeded')
  raw=path.read_bytes();rows.append({'archive_path':path.relative_to(source).as_posix(),'guest_path':str(path),'size_bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'mtime_ns':info.st_mtime_ns})
if sum(row['size_bytes'] for row in rows)>32*1024*1024:raise RuntimeError('bounded component acquisition exceeded')
out=root/'operator-artifacts'/DELIVERY_NAME;out.mkdir(mode=0o700,parents=True,exist_ok=False)
manifest={'schema':'d4-linux-component-original-acquisition/v1','acquired_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'batch':EXACT_BATCH,'files':rows,'excluded_directories':excluded,'tested_platform_files':len(expected),'no_project_execution':True,'no_service_database_or_old_container_actions':True,'cleanup_confirmed':facts['cleanup']['confirmed']}
manifest_raw=(json.dumps(manifest,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode()
with (out/'acquisition.json').open('xb') as stream:stream.write(manifest_raw)
archive=out/'linux-component-originals.tar.gz'
with tarfile.open(archive,'x:gz') as bundle:
 for row in rows:
  raw=pathlib.Path(row['guest_path']).read_bytes()
  if hashlib.sha256(raw).hexdigest()!=row['sha256']:raise RuntimeError('component original changed during acquisition')
  item=tarfile.TarInfo(row['archive_path']);item.size=len(raw);item.mode=0o600;item.mtime=row['mtime_ns']//1000000000;bundle.addfile(item,io.BytesIO(raw))
 item=tarfile.TarInfo('acquisition.json');item.size=len(manifest_raw);item.mode=0o600;bundle.addfile(item,io.BytesIO(manifest_raw))
raw=archive.read_bytes()
print(json.dumps({'guest_archive':str(archive),'archive_sha256':hashlib.sha256(raw).hexdigest(),'archive_size_bytes':len(raw),'acquisition_sha256':hashlib.sha256(manifest_raw).hexdigest(),'files':len(rows)}))
'''.replace("GUEST_ROOT", repr(GUEST)).replace("EXACT_BATCH", repr(args.batch)).replace("DELIVERY_NAME", repr(args.batch + "-" + destination.name))
    result = run_python(script, label="collect-owned-rc6-component-originals", timeout_seconds=30)
    if result["exit_code"] != 0 or result["timed_out"]:
        raise RuntimeError("component acquisition failed; see " + result["diagnostics"])
    reference = json.loads(result["stdout"])
    with (destination / "guest-reference.json").open("x", encoding="utf-8") as stream:
        json.dump(reference, stream, indent=2)
    fetched = run_python("import pathlib,base64\nprint(base64.b64encode(pathlib.Path(" + repr(reference["guest_archive"]) + ").read_bytes()).decode())\n",
                         label="retrieve-owned-rc6-component-originals", timeout_seconds=30)
    if fetched["exit_code"] != 0 or fetched["timed_out"]:
        raise RuntimeError("component original transfer failed; see " + fetched["diagnostics"])
    raw = base64.b64decode(fetched["stdout"], validate=False)
    if len(raw) != reference["archive_size_bytes"] or sha(raw) != reference["archive_sha256"]:
        raise RuntimeError("component archive transfer differs")
    with (destination / "linux-component-originals.tar.gz").open("xb") as stream:
        stream.write(raw)
    originals = destination / "originals"; originals.mkdir()
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as bundle:
        manifest_raw = bundle.extractfile("acquisition.json").read()
        if sha(manifest_raw) != reference["acquisition_sha256"]:
            raise RuntimeError("acquisition manifest differs")
        manifest = json.loads(manifest_raw)
        wanted = {row["archive_path"]: row for row in manifest["files"]}
        wanted["acquisition.json"] = {"size_bytes": len(manifest_raw), "sha256": sha(manifest_raw)}
        seen = set()
        for member in bundle.getmembers():
            p = PurePosixPath(member.name)
            if (not member.isfile() or p.is_absolute() or ".." in p.parts or "\\" in member.name or ":" in member.name
                    or member.name not in wanted or member.name.casefold() in seen):
                raise RuntimeError("unsafe component archive member")
            seen.add(member.name.casefold())
            content = bundle.extractfile(member).read(); expected = wanted[member.name]
            if len(content) != expected["size_bytes"] or sha(content) != expected["sha256"]:
                raise RuntimeError("component original bytes differ")
            path = originals.joinpath(*p.parts); path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(content)
        if seen != {name.casefold() for name in wanted}:
            raise RuntimeError("component original set incomplete")
    local_map_raw = (local / "tested-platform-map.json").read_bytes()
    if (originals / "code/tested-platform-map.json").read_bytes() != local_map_raw:
        raise RuntimeError("guest tested platform map differs from original local bytes")
    expected = json.loads(local_map_raw)
    actual = {p.relative_to(working_path(ROOT, 'platform')).as_posix(): sha(p.read_bytes()) for p in sorted((working_path(ROOT, 'platform')).rglob("*")) if p.is_file()}
    if actual != expected:
        raise RuntimeError("current local platform differs from actually tested bytes; cannot authorize freeze")
    full = json.loads((originals / "runtime/worker-result.json").read_bytes())
    parent = json.loads((originals / "result.json").read_bytes())
    record = {**reference, "schema": "d4-linux-component-local-original-verification/v1", "originals_verified": len(manifest["files"]),
              "tested_platform_map_sha256": sha(local_map_raw), "platform_files": len(expected), "current_local_platform_exactly_matches": True,
              "successful": parent.get("successful") is True,
              "default_component_result": full.get("components"), "operator_components": full.get("operator_components"), "actual_original_shape": full.get("shape"), "actual_mount_order_shape": full.get("mount_order_shape"),
              "cleanup": parent["cleanup"], "source_transport": result["diagnostics"], "archive_transport": fetched["diagnostics"],
              "platform_frozen_by_this_tool": False, "business_executions": 0, "old_resources_mutated": False}
    with (destination / "acquisition-verification.json").open("x", encoding="utf-8") as stream:
        json.dump(record, stream, ensure_ascii=False, indent=2)
    print(json.dumps({"local_directory": str(destination), "archive_sha256": reference["archive_sha256"],
                      "acquisition_sha256": reference["acquisition_sha256"], "originals_verified": len(manifest["files"]),
                      "platform_files": len(expected), "current_local_platform_exactly_matches": True,
                      "successful": parent.get("successful") is True,
                      "component_counts": (full.get("components") or {}).get("counts"), "cleanup_confirmed": parent["cleanup"]["confirmed"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


