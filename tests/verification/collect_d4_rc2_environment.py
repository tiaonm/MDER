# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Collect exact RC2 public environment/preflight originals, never live Runs.

Only the enumerated completed preparation paths are read. No Docker, database,
service, process-control or project execution call exists in this collector.
Settings/restricted wheel copies are hash-mapped only; secret paths are pruned.
"""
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
SOURCES = {
    "control-preflight": "control-preflight-rc2/20261022T181250Z-73ac9020",
    "ready-environment": "environment-preparations-rc2/20261022T181616Z-2d9372f4",
    "public-profile": "profile-preparation.rc2.json",
    "kernel-preflight": "supervisor-kernel-preflight/actual-proof-77f335be",
    "stack-preparation": "operator/prepare-rc2-stack-976458f8",
    "control-preflight-invocation": "operator/control-preflight-rc2-47cc3594",
    "initial-environment-failure": "operator/prepare-rc2-environments-3c7d1028",
    "restricted-environment-success": "operator/prepare-rc2-environments-restricted-4b20e2e5",
    "activate-ready-profile": "operator/activate-rc2-ready-71898f91"}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    name = "acquisition-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8]
    destination = ROOT / "runtime/d4/rc2-environment" / name
    destination.mkdir(parents=True, exist_ok=False)
    script = r'''import datetime,hashlib,io,json,os,pathlib,re,stat,tarfile
root=pathlib.Path(GUEST_ROOT)
if root.is_symlink() or json.loads((root/'owner.json').read_text())['session']!='6a76cca0b89a':raise RuntimeError('designated owner required')
out=root/'operator-artifacts'/ACQUISITION_NAME
out.mkdir(mode=0o700,parents=True,exist_ok=False)
rows,excluded,secret_pruned=[],[],[]
def forbidden_directory(name):
 return 'secret' in name.lower() or name in ('postgres-data','postgres-data-rc2','DBdata','.ssh','docker-config')
def exact_regular(path):
 for component in (*reversed(path.parents),path):
  if stat.S_ISLNK(component.lstat().st_mode):raise RuntimeError('original symlink denied')
 if not path.is_file() or not path.is_relative_to(root):raise RuntimeError('ordinary explicit public original required')
 return path
def digest_file(path):
 digest=hashlib.sha256()
 with path.open('rb') as stream:
  for block in iter(lambda:stream.read(262144),b''):digest.update(block)
 return digest.hexdigest()
def sensitive_json(value):
 if isinstance(value,dict):
  for key,item in value.items():
   normalized=key.lower().replace('-','_')
   if normalized in ('password','private_key_pem','private_key_bytes','authorization') and item not in (None,''):return True
   if normalized in ('token','capability_token') and isinstance(item,dict) and ('signature' in item or 'body' in item):return True
   if sensitive_json(item):return True
 elif isinstance(value,list):
  for item in value:
   if isinstance(item,str) and re.match(r'^[A-Z0-9_]*(?:PASSWORD|TOKEN|SECRET|PRIVATE_KEY)=.',item):return True
   if sensitive_json(item):return True
 return False
for alias,relative in EXPLICIT_SOURCES.items():
 source=root/relative
 if not source.exists():raise RuntimeError('exact public source missing: '+relative)
 candidates=[]
 if source.is_file():candidates=[source]
 else:
  for directory,dirs,files in os.walk(source,topdown=True,followlinks=False):
   parent=pathlib.Path(directory)
   pruned=[part for part in dirs if forbidden_directory(part)]
   for part in pruned:secret_pruned.append({'guest_path':str(parent/part),'reason':'secret/database/client-config directory not traversed or collected'})
   dirs[:]=[part for part in dirs if part not in pruned]
   for filename in files:candidates.append(parent/filename)
 for path in sorted(candidates):
  exact_regular(path)
  local=path.name if source.is_file() else path.relative_to(source).as_posix()
  row={'archive_path':alias+'/'+local,'guest_path':str(path),'size_bytes':path.stat().st_size,'sha256':digest_file(path),'mtime_ns':path.stat().st_mtime_ns}
  if (path.suffix.lower() in ('.pem','.key','.p12','.pfx') or path.name.endswith('.whl')
      or 'restricted-inputs' in path.parts or 'settings' in path.name.lower()):
   row['reason']='settings/private material or duplicate restricted wheel: hash and existing restricted-copy-map only, no contents collected'
   excluded.append(row);continue
  if row['size_bytes']>8388608:raise RuntimeError('public file bound')
  raw=path.read_bytes()
  if b'-----BEGIN PRIVATE KEY-----' in raw or b'-----BEGIN RSA PRIVATE KEY-----' in raw or b'-----BEGIN OPENSSH PRIVATE KEY-----' in raw:
   row['reason']='private key content not collected';excluded.append(row);continue
  try:value=json.loads(raw)
  except (ValueError,UnicodeError):value=None
  if sensitive_json(value):
   row['reason']='concrete credential/capability value not collected; SHA only';excluded.append(row);continue
  rows.append(row)
if sum(row['size_bytes'] for row in rows)>67108864:raise RuntimeError('public collection bound')
notes={'schema':'d4-rc2-boundary-and-snapshot-notes/v1',
 'automatic_approval_boundary':{'rejected_action':'retry with whole D4 ROOT bind plus DAC_OVERRIDE',
  'executed':False,'source':'root coordinator explicit handoff; rejected action has no guest command/process original',
  'verbatim_review_reason':'not provided to collector; no quotation invented'},
 'safe_alternative':{'source_originals':'restricted-environment-success/invocation.json and restricted-copy-map.json',
  'scope':'exact five wheel copies, only-settings temporary copies, and exact public inputs',
  'whole_root_mount':False,'keys_or_database_credentials_mounted':False,'new_capability_added':False,
  'failed_attempt_originals_retained':True},
 'snapshot_difference':{'dependency_image_preparation_release':'0.4.0rc1','dependency_image_preparation_baseline_sha256':'6baf79b42a9cfa47a8b9fc34b3cb02da73c57aedffcd45f17e0a48bd3d5d44d1',
  'environment_control_preflight_release':'0.4.0rc2','environment_control_preflight_baseline_sha256':'e176b88268b6e1c62b1abb2c85d74c6b5409735fd89d3a646c4dc019b32b77de',
  'not_a_dependency_install_rerun':True},
 'live_resources':'No current Run directory, Docker API, database connection, service endpoint or process was read/stopped by this collection.'}
note_raw=(json.dumps(notes,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode()
manifest={'schema':'d4-rc2-environment-public-acquisition/v1','acquired_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),
 'explicit_sources':EXPLICIT_SOURCES,'files':rows,'excluded_hash_only':excluded,'secret_directories_not_traversed':secret_pruned,
 'boundary_and_snapshot_notes_sha256':hashlib.sha256(note_raw).hexdigest(),'collection_is_not_a_new_execution':True}
manifest_raw=(json.dumps(manifest,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode()
with (out/'acquisition.json').open('xb') as stream:stream.write(manifest_raw)
with (out/'boundary-and-snapshot-notes.json').open('xb') as stream:stream.write(note_raw)
archive=out/'rc2-environment-public-originals.tar.gz'
with tarfile.open(archive,'x:gz') as bundle:
 for row in rows:
  raw=pathlib.Path(row['guest_path']).read_bytes()
  if hashlib.sha256(raw).hexdigest()!=row['sha256']:raise RuntimeError('original changed during acquisition')
  entry=tarfile.TarInfo(row['archive_path']);entry.size=len(raw);entry.mode=0o600;entry.mtime=row['mtime_ns']//1000000000
  bundle.addfile(entry,io.BytesIO(raw))
 for filename,raw in [('acquisition.json',manifest_raw),('boundary-and-snapshot-notes.json',note_raw)]:
  entry=tarfile.TarInfo(filename);entry.size=len(raw);entry.mode=0o600;bundle.addfile(entry,io.BytesIO(raw))
raw=archive.read_bytes()
print(json.dumps({'guest_archive':str(archive),'archive_sha256':hashlib.sha256(raw).hexdigest(),'archive_size_bytes':len(raw),
 'acquisition_sha256':hashlib.sha256(manifest_raw).hexdigest(),'files':len(rows),'excluded_hash_only':len(excluded),
 'excluded_bytes':sum(row['size_bytes'] for row in excluded),'secret_directories_pruned':len(secret_pruned)}))
'''.replace("GUEST_ROOT", repr(GUEST)).replace("ACQUISITION_NAME", repr(name)).replace("EXPLICIT_SOURCES", repr(SOURCES))
    acquired = run_python(script, label="collect-rc2-public-environment", timeout_seconds=30)
    if acquired["exit_code"] != 0 or acquired["timed_out"]:
        raise RuntimeError("public acquisition failed: " + acquired["diagnostics"])
    reference = json.loads(acquired["stdout"])
    (destination / "guest-archive-reference.json").write_text(json.dumps(reference, indent=2) + "\n", encoding="utf-8")
    fetched = run_python("import base64,pathlib\np=pathlib.Path(" + repr(reference["guest_archive"]) + ")\nprint(base64.b64encode(p.read_bytes()).decode())\n",
                         label="retrieve-rc2-public-environment", timeout_seconds=30)
    if fetched["exit_code"] != 0 or fetched["timed_out"]:
        raise RuntimeError("public acquisition transport incomplete: " + fetched["diagnostics"])
    raw = base64.b64decode(fetched["stdout"])
    if len(raw) != reference["archive_size_bytes"] or sha(raw) != reference["archive_sha256"]:
        raise RuntimeError("acquired archive transfer SHA differs")
    with (destination / "rc2-environment-public-originals.tar.gz").open("xb") as stream:
        stream.write(raw)
    unpacked = destination / "originals"; unpacked.mkdir()
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        acquisition_raw = archive.extractfile("acquisition.json").read()
        if sha(acquisition_raw) != reference["acquisition_sha256"]:
            raise RuntimeError("acquisition manifest SHA differs")
        acquisition = json.loads(acquisition_raw)
        notes = archive.extractfile("boundary-and-snapshot-notes.json").read()
        if sha(notes) != acquisition["boundary_and_snapshot_notes_sha256"]:
            raise RuntimeError("boundary notes SHA differs")
        wanted = {row["archive_path"]: row for row in acquisition["files"]}
        for filename, payload in (("acquisition.json", acquisition_raw), ("boundary-and-snapshot-notes.json", notes)):
            wanted[filename] = {"size_bytes": len(payload), "sha256": sha(payload)}
        seen, insensitive = set(), set()
        for member in archive.getmembers():
            path = PurePosixPath(member.name)
            if (not member.isfile() or path.is_absolute() or any(part in {".", ".."} for part in path.parts)
                    or "\\" in member.name or ":" in member.name or member.name.casefold() in insensitive or member.name not in wanted):
                raise RuntimeError("unsafe public acquisition member")
            seen.add(member.name); insensitive.add(member.name.casefold())
            payload = archive.extractfile(member).read()
            if len(payload) != wanted[member.name]["size_bytes"] or sha(payload) != wanted[member.name]["sha256"]:
                raise RuntimeError("original file SHA differs")
            target = unpacked.joinpath(*path.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as stream:
                stream.write(payload)
        if seen != set(wanted):
            raise RuntimeError("public acquisition file set differs")
    verification = {"schema": "d4-rc2-environment-local-acquisition/v1", **reference,
        "originals_verified": len(acquisition["files"]), "acquisition_transport": acquired["diagnostics"],
        "archive_transport": fetched["diagnostics"], "original_bytes_unchanged": True,
        "live_services_or_run_resources_touched": False}
    with (destination / "acquisition-verification.json").open("x", encoding="utf-8") as stream:
        json.dump(verification, stream, ensure_ascii=False, indent=2)
    print(json.dumps({"local_directory": str(destination), **reference}))


if __name__ == "__main__":
    main()
