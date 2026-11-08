# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Collect public originals from the exact completed application-image jobs.

Archives no secret directory or duplicate wheel bytes. Every included regular
file is hashed at the guest and verified after safe local extraction. This
does not alter sources, inspect services or execute project/application code.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import stat
import tarfile
from uuid import uuid4

from d4_remote import run_python


ROOT = Path(__file__).resolve().parents[2]
GUEST = "/srv/quality-platform-d4-6a76cca0b89a"
JOBS = {"inventree-success": "application-images-20261022T180519Z-d7c290af-inventree",
        "paperless-success": "application-images-20261022T180313Z-12da865a-paperless",
        "inventree-inventory-failure": "application-images-20261022T180313Z-12da865a-inventree",
        "inventree-name-guard-failure": "application-images-20261022T180145Z-6e07e6ec-inventree",
        "paperless-name-guard-failure": "application-images-20261022T180145Z-6e07e6ec-paperless"}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    name = "delivery-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8]
    directory = ROOT / "runtime/d4/application-images" / name
    directory.mkdir(parents=True, exist_ok=False)
    script = r'''import datetime,hashlib,io,json,os,pathlib,stat,tarfile
root=pathlib.Path(GUEST_ROOT)
if json.loads((root/'owner.json').read_text())['session']!='6a76cca0b89a': raise RuntimeError('designated owner required')
out=root/'operator-artifacts'/DELIVERY_NAME
out.mkdir(mode=0o700,parents=True,exist_ok=False)
files,exclusions=[],[]
for alias,jobname in SOURCE_JOBS.items():
 source=root/'operator-jobs'/jobname
 if not source.is_dir() or source.is_symlink(): raise RuntimeError('exact original job required')
 for path in sorted(source.rglob('*')):
  info=path.lstat(); relative=path.relative_to(source)
  if stat.S_ISLNK(info.st_mode): raise RuntimeError('public original traverses symlink')
  if not stat.S_ISREG(info.st_mode): continue
  if relative.parts[0]=='docker-config':
   exclusions.append({'guest_path':str(path),'reason':'Docker client config excluded regardless of current contents'});continue
  if relative.parts[:2]==('context','wheels'):
   raw=path.read_bytes();exclusions.append({'guest_path':str(path),'reason':'duplicate wheel bytes remain in guest; original URL and SHA chain in installation-provenance.json',
     'size_bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()});continue
  if path.suffix.lower() in ('.key','.pem','.p12','.pfx') or any(part in ('control-secrets','supervisor-secrets','client-secrets','preparation-secrets') for part in relative.parts):
   raise RuntimeError('unexpected secret in public job selection')
  if info.st_size>67108864: raise RuntimeError('public original file bound')
  raw=path.read_bytes()
  files.append({'archive_path':alias+'/'+relative.as_posix(),'guest_path':str(path),'size_bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'mtime_ns':info.st_mtime_ns})
if sum(row['size_bytes'] for row in files)>134217728: raise RuntimeError('bounded public collection exceeded')
manifest={'schema':'d4-application-image-public-collection/v1','generated_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),
 'source_jobs':SOURCE_JOBS,'files':files,'excluded_files':exclusions,'contains_secrets':False,'contains_duplicate_wheel_bytes':False,
 'snapshot_difference':{'preparation_platform_release':'0.4.0rc1','preparation_platform_baseline_sha256':'6baf79b42a9cfa47a8b9fc34b3cb02da73c57aedffcd45f17e0a48bd3d5d44d1',
   'next_execution_release':'0.4.0rc2','next_execution_baseline_sha256':'e176b88268b6e1c62b1abb2c85d74c6b5409735fd89d3a646c4dc019b32b77de',
   'next_execution_binding_source':'root coordinator verified RC2; collection is not a new installation or project execution',
   'application_images_contain_platform_files':False,'source_snapshots':{'inventree':'b9793b0a1fb803f2d2833d58ac77e6020acc5381','paperless':'c5bb5b237baffa6cf2d9077265ba0d2a413a4bcc'}},
 'failure_record_policy':'Original failed results remain unchanged; only the existing append-only stop followup resolves the prior inventory physical resource fact. No failed preparation is relabeled successful.'}
manifest_raw=(json.dumps(manifest,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode('utf-8')
with (out/'collection-manifest.json').open('xb') as stream:stream.write(manifest_raw)
archive=out/'application-image-public-originals.tar.gz'
with tarfile.open(archive,'x:gz') as bundle:
 for row in files:
  raw=pathlib.Path(row['guest_path']).read_bytes()
  if hashlib.sha256(raw).hexdigest()!=row['sha256']:raise RuntimeError('original changed while collecting')
  entry=tarfile.TarInfo(row['archive_path']);entry.size=len(raw);entry.mode=0o600;entry.mtime=row['mtime_ns']//1000000000
  bundle.addfile(entry,io.BytesIO(raw))
 entry=tarfile.TarInfo('collection-manifest.json');entry.size=len(manifest_raw);entry.mode=0o600
 bundle.addfile(entry,io.BytesIO(manifest_raw))
raw=archive.read_bytes()
print(json.dumps({'guest_archive':str(archive),'sha256':hashlib.sha256(raw).hexdigest(),'size_bytes':len(raw),
 'files':len(files),'excluded_duplicate_bytes':sum(row.get('size_bytes',0) for row in exclusions),'manifest_sha256':hashlib.sha256(manifest_raw).hexdigest()}))
'''.replace("GUEST_ROOT", repr(GUEST)).replace("DELIVERY_NAME", repr(name)).replace("SOURCE_JOBS", repr(JOBS))
    prepared = run_python(script, label="collect-application-image-originals", timeout_seconds=30)
    if prepared["exit_code"] != 0 or prepared["timed_out"]:
        raise RuntimeError("public original collection failed; see " + prepared["diagnostics"])
    reference = json.loads(prepared["stdout"])
    (directory / "guest-archive-reference.json").write_text(json.dumps(reference, indent=2) + "\n", encoding="utf-8")
    fetch = "import base64,pathlib\np=pathlib.Path(" + repr(reference["guest_archive"]) + ")\nprint(base64.b64encode(p.read_bytes()).decode('ascii'))\n"
    transported = run_python(fetch, label="retrieve-application-image-originals", timeout_seconds=30)
    if transported["exit_code"] != 0 or transported["timed_out"]:
        raise RuntimeError("original archive transport incomplete; see " + transported["diagnostics"])
    raw = base64.b64decode(transported["stdout"], validate=False)
    if len(raw) != reference["size_bytes"] or sha(raw) != reference["sha256"]:
        raise RuntimeError("original archive transfer SHA differs")
    archive_path = directory / "application-image-public-originals.tar.gz"
    with archive_path.open("xb") as stream:
        stream.write(raw)
    unpacked = directory / "originals"; unpacked.mkdir()
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as bundle:
        names = set()
        manifest_member = bundle.getmember("collection-manifest.json")
        manifest_raw = bundle.extractfile(manifest_member).read()
        if sha(manifest_raw) != reference["manifest_sha256"]:
            raise RuntimeError("public manifest transfer SHA differs")
        manifest = json.loads(manifest_raw)
        wanted = {row["archive_path"]: row for row in manifest["files"]}
        wanted["collection-manifest.json"] = {"size_bytes": len(manifest_raw), "sha256": sha(manifest_raw)}
        for member in bundle.getmembers():
            path = PurePosixPath(member.name)
            if (not member.isfile() or path.is_absolute() or any(part in {".", ".."} for part in path.parts)
                    or "\\" in member.name or ":" in member.name or member.name in names or member.name not in wanted):
                raise RuntimeError("unsafe original archive member")
            names.add(member.name)
            payload = bundle.extractfile(member).read()
            expected = wanted[member.name]
            if len(payload) != expected["size_bytes"] or sha(payload) != expected["sha256"]:
                raise RuntimeError("original member SHA differs")
            target = unpacked.joinpath(*path.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as stream:
                stream.write(payload)
        if names != set(wanted):
            raise RuntimeError("original archive file collection differs")
    result = {"schema": "d4-application-image-local-collection/v1", "archive_sha256": reference["sha256"],
        "archive_size_bytes": len(raw), "guest_archive": reference["guest_archive"], "originals_verified": len(manifest["files"]),
        "excluded_duplicate_wheel_bytes": reference["excluded_duplicate_bytes"], "contains_secrets": False,
        "source_collection_transport": prepared["diagnostics"], "archive_transport": transported["diagnostics"],
        "snapshot_difference": manifest["snapshot_difference"]}
    with (directory / "collection-verification.json").open("x", encoding="utf-8") as stream:
        json.dump(result, stream, ensure_ascii=False, indent=2)
    print(json.dumps({"local_directory": str(directory), "archive_sha256": reference["sha256"],
        "archive_size_bytes": len(raw), "originals_verified": len(manifest["files"]), "excluded_duplicate_wheel_bytes": reference["excluded_duplicate_bytes"]}))


if __name__ == "__main__":
    main()
