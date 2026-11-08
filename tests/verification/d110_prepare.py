# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D110 backups and composition, preserving D109 and all failed originals."""
from pathlib import Path
from hashlib import sha256
import json
import shutil
import sys
ROOT=Path(__file__).resolve().parents[2]
HOME=ROOT/'runtime/d110/real-source-binding-20261103-v1'


def digest(raw):return sha256(raw).hexdigest()
def save(path,value):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('x',encoding='utf8')as stream:json.dump(value,stream,ensure_ascii=False,indent=2)


def backup():
    HOME.mkdir(parents=True,exist_ok=False)
    paths=[ROOT/n for n in ('DEVELOPMENT.md','规划/路线.md','Run-Semantic-Acceptance.cmd',
        'product_console/__init__.py','runtime/security/native-engine/v1/installation.json')]
    for folder in ('security_engine/rules','product_console/security'):
        paths.extend(p for p in (ROOT/folder).rglob('*')if p.is_file()and '__pycache__'not in p.parts)
    rows=[]
    for p in sorted(set(paths)):
        raw=p.read_bytes();name=p.relative_to(ROOT).as_posix()
        out=HOME/'before'/name;out.parent.mkdir(parents=True,exist_ok=True);out.write_bytes(raw)
        rows.append({'path':name,'bytes':len(raw),'sha256':digest(raw)})
    save(HOME/'backup-manifest.json',rows)
    originals=[]
    for folder in ('runtime/d109','runtime/security/v1/tasks','runtime/security/native-engine/v1/compositions',
                   'rules/native-source/0.1.0-rc1','rules/native-source/0.1.1-rc1'):
        for p in sorted((ROOT/folder).rglob('*')):
            if p.is_file()and '__pycache__'not in p.parts and p.name!='standalone.lock':
                raw=p.read_bytes();originals.append({'path':p.relative_to(ROOT).as_posix(),'bytes':len(raw),'sha256':digest(raw)})
    save(HOME/'old-originals.json',originals);print(json.dumps({'backups':len(rows),'originals':len(originals)}))


def composition(label):
    old=ROOT/'runtime/security/native-engine/v1/compositions/d109-candidate-r3'
    dest=old.parent/label;dest.mkdir(exist_ok=False)
    manifest=json.loads((old/'composition-manifest.json').read_bytes())
    for row in manifest['files']:
        raw=(old/row['path']).read_bytes();assert len(raw)==row['bytes']and digest(raw)==row['sha256'],row['path']
        p=dest/row['path'];p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)
    for folder in ('security_engine/rules','rules/native-source/0.1.2-rc2'):
        for p in (ROOT/folder).rglob('*'):
            if p.is_file()and '__pycache__'not in p.parts:
                out=dest/p.relative_to(ROOT);out.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(p,out)
    manifest.update({'version':label,'rule_pack':'native-source/0.1.2-rc2',
        'parent_composition_sha256':digest((old/'composition-manifest.json').read_bytes())})
    manifest['files']=[{'path':p.relative_to(dest).as_posix(),'bytes':p.stat().st_size,'sha256':digest(p.read_bytes())}for p in sorted(dest.rglob('*'))if p.is_file()]
    raw=json.dumps(manifest,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode('utf8')
    (dest/'composition-manifest.json').write_bytes(raw)
    save(HOME/(label+'.json'),{'path':dest.relative_to(ROOT).as_posix(),'sha256':digest(raw),'files':len(manifest['files'])})
    print(label,digest(raw))


if __name__=='__main__':backup()if sys.argv[1]=='backup'else composition(sys.argv[1])
