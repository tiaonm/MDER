# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Exclusive deploy of the tested RC4 release or final scoped external tools."""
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
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('part',choices=('release','tools'))
    p.add_argument('--execute',action='store_true');a=p.parse_args()
    if not a.execute:
        print(json.dumps({'prepared_only':True,'part':a.part,'side_effects':'none'}));return 0
    root=Path(__file__).resolve().parents[2];files={}
    if a.part=='release':
        release=root/'releases/platform-0.4.0rc4';baseline=root/'runtime/d4/baselines/platform-0.4.0rc4.json'
        expected=json.loads(baseline.read_bytes())['files'];actual={x.relative_to(release).as_posix():hashlib.sha256(x.read_bytes()).hexdigest() for x in release.rglob('*') if x.is_file()}
        record=json.loads((baseline.parent/'platform-0.4.0rc4.freeze-record.json').read_bytes())
        assert actual==expected and len(actual)==45 and record['baseline_sha256']==hashlib.sha256(baseline.read_bytes()).hexdigest()
        for x in sorted(release.rglob('*')):
            if x.is_file():files[x.relative_to(root).as_posix()]=x.read_bytes()
        for name in ('platform-0.4.0rc4.json','platform-0.4.0rc4.freeze.json','platform-0.4.0rc4.freeze-record.json','platform-0.4.0rc4.source-basis.zip'):
            files['baselines/'+name]=(baseline.parent/name).read_bytes()
        for name in ('approved-proposal.original.md','confirmation.json'):
            files['approvals/mount-order-unissued-v1/'+name]=(root/'runtime/d4/approvals/mount-order-unissued-v1'/name).read_bytes()
        assert hashlib.sha256(files['approvals/mount-order-unissued-v1/confirmation.json']).hexdigest()=='4890690cac0c0af72908a81a8a71a80a1bc9c4492217077a3f70373f346bfe94'
    else:
        names=('prepare_d4_recovery_profile_rc4.py','setup_d4_recovery_rc4.py','run_d4_recovery.py',
               'setup_d4_recovery.py','prepare_d4_recovery_profile.py','prepare_d4_profile.py','prepare_d4_environments.py','setup_d4_linux.py',
               'run_d4_checks.py','check_d4_control_preflight.py','audit_d4_database.py',
               'audit_d4_original_resolution.py','retire_d4_approved_supervisor.py',
               'retire_d4_temporary_managers.py','verify_d4_unissued_management_attempt.py')
        for name in names:files['operator/runtime-rc4/'+name]=(working_path(root, 'verification')/name).read_bytes()
    mapping={n:hashlib.sha256(raw).hexdigest() for n,raw in files.items()};stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode='w:gz') as ar:
        for n,raw in files.items():
            item=tarfile.TarInfo(n);item.size=len(raw);item.mode=0o444;ar.addfile(item,io.BytesIO(raw))
    raw=stream.getvalue()
    script='''import pathlib,json,base64,hashlib,io,tarfile,os
root=pathlib.Path('/srv/quality-platform-d4-6a76cca0b89a');assert json.loads((root/'owner.json').read_bytes())['session']=='6a76cca0b89a'
mapping=MAPPING;raw=base64.b64decode(PAYLOAD);assert hashlib.sha256(raw).hexdigest()==ARCHIVE_SHA
with tarfile.open(fileobj=io.BytesIO(raw),mode='r:gz') as ar:
 members=ar.getmembers();assert len(members)==len(mapping) and {x.name for x in members}==set(mapping)
 for x in members:
  p=root/x.name;assert x.isfile() and not x.name.startswith('/') and '..' not in pathlib.PurePosixPath(x.name).parts and not p.exists() and not p.is_symlink()
  assert all(not parent.is_symlink() for parent in (p,*p.parents))
 for x in members:
  p=root/x.name;data=ar.extractfile(x).read();assert hashlib.sha256(data).hexdigest()==mapping[x.name];p.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
  with p.open('xb') as f:f.write(data);f.flush();os.fsync(f.fileno())
  os.chmod(p,0o444)
for version in ('0.4.0rc2','0.4.0rc3'):
 p=root/'releases'/('platform-'+version);assert {x.relative_to(p).as_posix():hashlib.sha256(x.read_bytes()).hexdigest() for x in p.rglob('*') if x.is_file()}==json.loads((root/'baselines'/('platform-'+version+'.json')).read_bytes())['files']
if PART=='release':
 p=root/'releases/platform-0.4.0rc4';assert {x.relative_to(p).as_posix():hashlib.sha256(x.read_bytes()).hexdigest() for x in p.rglob('*') if x.is_file()}==json.loads((root/'baselines/platform-0.4.0rc4.json').read_bytes())['files']
 for d in sorted([x for x in p.rglob('*') if x.is_dir()],key=lambda x:len(x.parts),reverse=True):os.chmod(d,0o555)
 os.chmod(p,0o555)
print(json.dumps({'deployed':True,'part':PART,'files_written':len(mapping),'files':mapping,'old_releases_unchanged':True,'container_actions':0,'database_mutations':0}))
'''.replace('MAPPING',repr(mapping)).replace('PAYLOAD',repr(base64.b64encode(raw).decode())).replace('ARCHIVE_SHA',repr(hashlib.sha256(raw).hexdigest())).replace('PART',repr(a.part))
    r=run_python(script,label='deploy-frozen-rc4-'+a.part,timeout_seconds=45)
    if r['exit_code']==0:
        value=json.loads(r['stdout']);value.pop('files');print(json.dumps({**value,'transport':r['diagnostics']},ensure_ascii=False))
    else:print(json.dumps(r,ensure_ascii=False))
    return 0 if r['exit_code']==0 else 1


if __name__=='__main__':raise SystemExit(main())
