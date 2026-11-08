# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Exclusive deployment of the already-tested/frozen D4 RC3 bytes to Kali."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
from pathlib import Path
import argparse
import base64
import hashlib
import io
import json
import tarfile

from d4_remote import run_python


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execute", action="store_true")
    if not parser.parse_args().execute:
        print(json.dumps({"prepared_only": True, "side_effects": "none", "scope": "deploy only frozen RC3 and scoped task tools"}))
        return 0
    root = Path(__file__).resolve().parents[2]
    files = {}
    for path in sorted((root / "releases/platform-0.4.0rc3").rglob("*")):
        if path.is_file():
            files[path.relative_to(root).as_posix()] = path.read_bytes()
    for name in ("platform-0.4.0rc3.json", "platform-0.4.0rc3.freeze.json", "platform-0.4.0rc3.freeze-record.json", "platform-0.4.0rc3.source-basis.zip"):
        files["baselines/" + name] = (root / "runtime/d4/baselines" / name).read_bytes()
    tools = ("prepare_d4_recovery_profile.py", "setup_d4_recovery.py", "run_d4_recovery.py", "setup_d4_linux.py",
             "prepare_d4_profile.py", "prepare_d4_environments.py", "run_d4_checks.py", "check_d4_control_preflight.py",
             "audit_d4_database.py", "retire_d4_approved_supervisor.py")
    for name in tools:
        files["operator/runtime-rc3/" + name] = (working_path(root, 'verification') / name).read_bytes()
    for name in ("approved-proposal.original.md", "confirmation.json"):
        files["management-recovery/rc3-v1/approval/" + name] = (root / "runtime/d4/approvals/created-never-started-v1" / name).read_bytes()
    manifest = {name: hashlib.sha256(raw).hexdigest() for name, raw in files.items()}
    if hashlib.sha256(files["baselines/platform-0.4.0rc3.json"]).hexdigest() != "392bed8ac03e2ae6e40cab78299f5d4a936b8b26776e0b5d8541b6ebe8950722":
        raise ValueError("frozen deployment input differs")
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as archive:
        for name, raw in files.items():
            item = tarfile.TarInfo(name); item.size = len(raw); item.mode = 0o600
            archive.addfile(item, io.BytesIO(raw))
    payload = stream.getvalue()
    script = '''import base64,hashlib,io,json,os,pathlib,stat,tarfile
root=pathlib.Path('/srv/quality-platform-d4-6a76cca0b89a')
assert json.loads((root/'owner.json').read_bytes())['session']=='6a76cca0b89a'
manifest=MANIFEST
raw=base64.b64decode(PAYLOAD)
assert hashlib.sha256(raw).hexdigest()==ARCHIVE_SHA
with tarfile.open(fileobj=io.BytesIO(raw),mode='r:gz') as archive:
 members=archive.getmembers()
 assert len(members)==len(manifest) and {x.name for x in members}==set(manifest)
 for x in members:
  assert x.isfile() and not x.name.startswith('/') and '..' not in pathlib.PurePosixPath(x.name).parts and '\\\\' not in x.name
  p=root/x.name
  assert p.is_relative_to(root) and not p.exists() and not p.is_symlink()
  for parent in (p,*p.parents):
   if parent==root.parent: break
   assert not parent.is_symlink()
 for x in members:
  p=root/x.name; data=archive.extractfile(x).read()
  assert hashlib.sha256(data).hexdigest()==manifest[x.name]
  p.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
  with p.open('xb') as f: f.write(data);f.flush();os.fsync(f.fileno())
  os.chmod(p,0o444)
release=root/'releases/platform-0.4.0rc3'
actual={p.relative_to(release).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in release.rglob('*') if p.is_file()}
baseline=json.loads((root/'baselines/platform-0.4.0rc3.json').read_bytes())
assert actual==baseline['files'] and len(actual)==45
for p in sorted((p for p in release.rglob('*') if p.is_dir()),key=lambda p:len(p.parts),reverse=True): os.chmod(p,0o555)
os.chmod(release,0o555)
old=root/'releases/platform-0.4.0rc2'
assert {p.relative_to(old).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in old.rglob('*') if p.is_file()}==json.loads((root/'baselines/platform-0.4.0rc2.json').read_bytes())['files']
print(json.dumps({'deployed':True,'platform_files':len(actual),'files_written':len(manifest),'baseline_sha256':hashlib.sha256((root/'baselines/platform-0.4.0rc3.json').read_bytes()).hexdigest(),'old_rc2_unchanged':True,'services_started':False,'database_mutations':0,'container_actions':0}))
'''.replace("MANIFEST", repr(manifest)).replace("PAYLOAD", repr(base64.b64encode(payload).decode("ascii"))).replace("ARCHIVE_SHA", repr(hashlib.sha256(payload).hexdigest()))
    result = run_python(script, label="deploy-frozen-rc3-and-scoped-tools", timeout_seconds=45)
    # Print only bounded metadata, never archive/base64 contents.
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["exit_code"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
