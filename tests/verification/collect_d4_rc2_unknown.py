# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Read-only acquisition of one explicitly named RC2 unknown operation.

No Docker, database, endpoint, process or intake access. Signed originals are
not rewritten; an original containing concrete credentials is excluded whole.
"""
import argparse
import base64
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import tarfile
from uuid import uuid4

from d4_remote import run_python


ROOT = Path(__file__).resolve().parents[2]
GUEST = "/srv/quality-platform-d4-6a76cca0b89a"
RUN_ID = "031c6914-9cf8-48ed-8b1b-de1d427d4156"
OPERATION_ID = "0108da8f-7908-45fb-b21a-4b1845ab1124"
SOURCES = {
    "original-invocation": "operator/first-project-rc2-3bc38d42",
    "original-acceptance": "acceptance/rc2/inventree/20261022T181814Z-75c8547f",
    "original-create-observation": "unknown-observations/original-create-ba690af1",
    "original-report": "unknown-observations/report-1df6ea36",
    "original-receipt": "supervisor/rc2/inventree/" + OPERATION_ID + "/receipt.json",
    "original-journal": "supervisor/rc2/inventree/" + OPERATION_ID + "/journal.json",
}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()
    if not args.execute:
        print(json.dumps({"action": "prepare-only", "sources": SOURCES,
                          "read_originals": False, "network_requests": 0}))
        return 0
    name = "unknown-acquisition-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8]
    local = ROOT / "runtime/d4/rc2-unknown" / name
    local.mkdir(parents=True, exist_ok=False)
    script = r'''import datetime,hashlib,io,json,os,pathlib,re,stat,tarfile
root=pathlib.Path(GUEST_ROOT)
if root.is_symlink() or json.loads((root/'owner.json').read_text())['session']!='6a76cca0b89a':raise RuntimeError('designated owner required')
out=root/'operator-artifacts'/BATCH_NAME
out.mkdir(mode=0o700,parents=True,exist_ok=False)
rows,excluded=[],[]
def ordinary(path):
 if not path.is_relative_to(root):raise RuntimeError('root escape')
 for item in (*reversed(path.parents),path):
  if item.is_symlink():raise RuntimeError('symlink original denied')
 if not stat.S_ISREG(path.stat().st_mode):raise RuntimeError('regular original required')
def sensitive(value):
 if isinstance(value,dict):
  for key,item in value.items():
   key=key.lower().replace('-','_')
   if key in ('password','passwd','private_key','private_key_pem','private_key_bytes','authorization','token','capability_token','capability','access_token','refresh_token','client_secret') and item not in (None,'',{},[]):return True
   if sensitive(item):return True
 elif isinstance(value,list):
  return any(sensitive(item) for item in value)
 elif isinstance(value,str):
  return bool(re.search(r'(?i)\b(?:[A-Z0-9_]*(?:PASSWORD|PASSWD|TOKEN|SECRET|PRIVATE_KEY))=[^\s\'\"]+',value) or re.search(r'(?i)\bBearer\s+[A-Za-z0-9_.\-]{16,}',value))
 return False
for alias,relative in EXPLICIT_SOURCES.items():
 source=root/relative
 if not source.exists() or source.is_symlink():raise RuntimeError('exact source missing or linked: '+relative)
 candidates=[source] if source.is_file() else []
 if source.is_dir():
  for directory,dirs,files in os.walk(source,topdown=True,followlinks=False):
   if any('secret' in part.lower() or part in ('postgres-data','docker-config','.ssh','intake') for part in dirs):raise RuntimeError('unexpected secret subtree; do not traverse')
   for filename in files:candidates.append(pathlib.Path(directory)/filename)
 for path in sorted(candidates):
  ordinary(path)
  if path.stat().st_size>8388608:raise RuntimeError('bounded original exceeded')
  raw=path.read_bytes()
  row={'archive_path':alias+'/'+(path.name if source.is_file() else path.relative_to(source).as_posix()),'guest_path':str(path),'size_bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'mtime_ns':path.stat().st_mtime_ns}
  if ('manifest' in path.name.lower() or path.suffix.lower() in ('.key','.pem','.p12','.pfx') or b'-----BEGIN PRIVATE KEY-----' in raw or b'-----BEGIN OPENSSH PRIVATE KEY-----' in raw or b'-----BEGIN RSA PRIVATE KEY-----' in raw):
   row['reason']='manifest/key material not collected; hash only';excluded.append(row);continue
  try:value=json.loads(raw)
  except (ValueError,UnicodeError):value=None
  if (sensitive(value) or re.search(rb'(?i)\bBearer\s+[A-Za-z0-9_.\-]{16,}',raw)
      or re.search(rb'(?i)\b[A-Z0-9_]*(?:PASSWORD|PASSWD|TOKEN|SECRET|PRIVATE_KEY)=[^\s\'\"]+',raw)):
   row['reason']='concrete credential/capability content not collected; original kept unchanged, SHA only';excluded.append(row);continue
  rows.append(row)
if sum(row['size_bytes'] for row in rows)>16777216:raise RuntimeError('bounded collection exceeded')
body=json.loads((root/EXPLICIT_SOURCES['original-receipt']).read_text())['body']
journal=json.loads((root/EXPLICIT_SOURCES['original-journal']).read_text())
create=json.loads((root/EXPLICIT_SOURCES['original-create-observation']/'result.json').read_text())
acceptance=json.loads((root/EXPLICIT_SOURCES['original-acceptance']/'result.json').read_text())
if body['operation_id']!=EXPECTED_OPERATION or body['run_id']!=EXPECTED_RUN or journal['operation_id']!=EXPECTED_OPERATION:raise RuntimeError('original binding differs')
notes={'schema':'d4-rc2-original-unknown-facts/v1','run_id':EXPECTED_RUN,'operation_id':EXPECTED_OPERATION,
 'signed_receipt_status':body['status'],'signed_receipt_error':body.get('error'),'signed_receipt_cleanup':body.get('cleanup'),
 'original_create_state':create['state'],'original_create_id':create['id'],'original_create_image':create['image'],
 'start_attempted_by_original_journal':create['start_attempted_by_original_journal'],
 'acceptance_successful':acceptance['successful'],'acceptance_error':acceptance['error'],
 'responsibility':'Original execution_unknown, lock and budget liability remain retained according to original acceptance/report; this acquisition performs no state mutation or reconciliation.',
 'no_new_business_execution':True,'no_docker_or_database_access_by_collection':True,
 'signature_verification':'Original signature bytes retained when safe; this acquisition is byte/SHA verification, not independent cryptographic or database audit.',
 'label_repair':'Separate application-image preparation only; not a business retry, new Run or resolution of the original unknown.',
 'preparation_label_repair_originals':'runtime/d4/application-images/delivery-20261022T182617Z-acbc15f7'}
notes_raw=(json.dumps(notes,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode()
manifest={'schema':'d4-rc2-original-unknown-public-acquisition/v1','acquired_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),
 'exact_sources':EXPLICIT_SOURCES,'files':rows,'excluded_hash_only':excluded,'notes_sha256':hashlib.sha256(notes_raw).hexdigest(),
 'no_secret_directory_or_manifest_collected':True,'not_a_new_run':True,'originals_rewritten':False}
manifest_raw=(json.dumps(manifest,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode()
for filename,raw in [('acquisition.json',manifest_raw),('original-unknown-facts.json',notes_raw)]:
 with (out/filename).open('xb') as stream:stream.write(raw)
archive=out/'rc2-original-unknown-public-originals.tar.gz'
with tarfile.open(archive,'x:gz') as bundle:
 for row in rows:
  raw=pathlib.Path(row['guest_path']).read_bytes()
  if hashlib.sha256(raw).hexdigest()!=row['sha256']:raise RuntimeError('original changed during acquisition')
  info=tarfile.TarInfo(row['archive_path']);info.size=len(raw);info.mode=0o600;info.mtime=row['mtime_ns']//1000000000
  bundle.addfile(info,io.BytesIO(raw))
 for filename,raw in [('acquisition.json',manifest_raw),('original-unknown-facts.json',notes_raw)]:
  info=tarfile.TarInfo(filename);info.size=len(raw);info.mode=0o600;bundle.addfile(info,io.BytesIO(raw))
raw=archive.read_bytes()
print(json.dumps({'guest_archive':str(archive),'archive_sha256':hashlib.sha256(raw).hexdigest(),'archive_size_bytes':len(raw),'acquisition_sha256':hashlib.sha256(manifest_raw).hexdigest(),'notes_sha256':hashlib.sha256(notes_raw).hexdigest(),'files':len(rows),'excluded_hash_only':len(excluded),'excluded_paths':[row['archive_path'] for row in excluded]}))
'''.replace("GUEST_ROOT", repr(GUEST)).replace("BATCH_NAME", repr(name)).replace("EXPLICIT_SOURCES", repr(SOURCES)).replace("EXPECTED_RUN", repr(RUN_ID)).replace("EXPECTED_OPERATION", repr(OPERATION_ID))
    result = run_python(script, label="collect-original-rc2-unknown-public-files", timeout_seconds=30)
    if result["exit_code"] != 0 or result["timed_out"]:
        raise RuntimeError("exact unknown collection failed; see " + result["diagnostics"])
    reference = json.loads(result["stdout"])
    with (local / "guest-archive-reference.json").open("x", encoding="utf-8") as stream:
        json.dump(reference, stream, indent=2)
    fetched = run_python("import base64,pathlib\nprint(base64.b64encode(pathlib.Path(" + repr(reference["guest_archive"]) + ").read_bytes()).decode())\n",
                         label="retrieve-original-rc2-unknown-public-files", timeout_seconds=30)
    if fetched["exit_code"] != 0 or fetched["timed_out"]:
        raise RuntimeError("exact original transfer failed; see " + fetched["diagnostics"])
    raw = base64.b64decode(fetched["stdout"], validate=False)
    if len(raw) != reference["archive_size_bytes"] or digest(raw) != reference["archive_sha256"]:
        raise RuntimeError("archive bytes differ")
    with (local / "rc2-original-unknown-public-originals.tar.gz").open("xb") as stream:
        stream.write(raw)
    originals = local / "originals"
    originals.mkdir()
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as bundle:
        members = bundle.getmembers()
        manifest_raw = bundle.extractfile("acquisition.json").read()
        if digest(manifest_raw) != reference["acquisition_sha256"]:
            raise RuntimeError("acquisition SHA differs")
        manifest = json.loads(manifest_raw)
        wanted = {row["archive_path"]: row for row in manifest["files"]}
        wanted["acquisition.json"] = {"size_bytes": len(manifest_raw), "sha256": digest(manifest_raw)}
        note_raw = bundle.extractfile("original-unknown-facts.json").read()
        if digest(note_raw) != reference["notes_sha256"]:
            raise RuntimeError("fact notes SHA differs")
        wanted["original-unknown-facts.json"] = {"size_bytes": len(note_raw), "sha256": digest(note_raw)}
        seen = set()
        for member in members:
            path = PurePosixPath(member.name)
            if (not member.isfile() or path.is_absolute() or any(part in (".", "..") for part in path.parts)
                    or "\\" in member.name or ":" in member.name or member.name.casefold() in seen or member.name not in wanted):
                raise RuntimeError("unsafe original archive member")
            seen.add(member.name.casefold())
            content = bundle.extractfile(member).read()
            expected = wanted[member.name]
            if len(content) != expected["size_bytes"] or digest(content) != expected["sha256"]:
                raise RuntimeError("original file bytes differ")
            target = originals.joinpath(*path.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as stream:
                stream.write(content)
        if seen != {name.casefold() for name in wanted}:
            raise RuntimeError("original collection incomplete")
    verification = {**reference, "schema": "d4-rc2-original-unknown-local-verification/v1",
                    "originals_verified": len(manifest["files"]), "acquisition_transport": result["diagnostics"],
                    "archive_transport": fetched["diagnostics"], "no_new_business_execution": True}
    with (local / "acquisition-verification.json").open("x", encoding="utf-8") as stream:
        json.dump(verification, stream, ensure_ascii=False, indent=2)
    print(json.dumps({"local_directory": str(local), **reference}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
