# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Reversible author preparation. No source execution, installs or tests."""
from pathlib import Path
from hashlib import sha256
from workspace_layout import working_path
import json,shutil,sys
ROOT=Path(__file__).resolve().parents[2]
HOME=ROOT/'runtime/d112/project-planning-20261103-v1'

def ref(p):
    raw=p.read_bytes();return {'path':p.relative_to(ROOT).as_posix(),'bytes':len(raw),'sha256':sha256(raw).hexdigest()}
def current_source(logical):
    # 仅用于当前作者源码；旧结果、composition成员和历史摘要仍走原路径。
    # 路线是本轮明确迁移的现行文档，不在通用源码prefix表内。
    return ROOT/'docs/规划/路线.md' if logical=='规划/路线.md' else working_path(ROOT,logical)

def source_ref(logical):
    # 物理读新布局，记录保留调用方的logical键，不把src/apps前缀写进旧配方。
    row=ref(current_source(logical));row['path']=logical;return row

def put(p,v):
    p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('x',encoding='utf8')as f:json.dump(v,f,ensure_ascii=False,indent=2)
def backup():
    HOME.mkdir(parents=True,exist_ok=False);files=[]
    for folder in ('product_console/security','security_engine/rules','frontend/src/security'):
        source=current_source(folder)
        files.extend(folder+'/'+p.relative_to(source).as_posix()for p in source.rglob('*')if p.is_file()and '__pycache__'not in p.parts)
    files.extend(n for n in ('product_console/__init__.py','product_console/static/security.js','product_console/static/security.css',
        'frontend/build-meta.json','Run-Semantic-Acceptance.cmd','DEVELOPMENT.md','规划/路线.md','runtime/security/native-engine/v1/installation.json'))
    for logical in files:
        d=HOME/'before'/logical;d.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(current_source(logical),d)
    put(HOME/'backup-manifest.json',[source_ref(logical)for logical in files])
    old=[]
    for folder in ('runtime/d111','runtime/security/v1/tasks','runtime/security/native-engine/v1/compositions','runtime/security/native-engine/v1/acceptances','rules/native-source'):
        old.extend(ref(p)for p in sorted((ROOT/folder).rglob('*'))if p.is_file()and '__pycache__'not in p.parts and p.suffix!='.lock')
    put(HOME/'old-originals.json',old);print(json.dumps({'backups':len(files),'old_originals':len(old)}))
def composition(label):
    old=ROOT/'runtime/security/native-engine/v1/compositions/d111-candidate-r10';dest=old.parent/label;dest.mkdir(exist_ok=False)
    doc=json.loads((old/'composition-manifest.json').read_bytes())
    for row in doc['files']:
        src=old/row['path'];assert ref(src)['sha256']==row['sha256'];p=dest/row['path'];p.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(src,p)
    for folder in ('security_engine/rules','security_engine/project','engine_protocol/project','rules/native-source/0.2.0-rc1'):
        source=current_source(folder)
        for src in source.rglob('*'):
            if src.is_file()and '__pycache__'not in src.parts:
                # composition成员仍用logical名，不把宿主src层级混入容器布局。
                p=dest/folder/src.relative_to(source);p.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(src,p)
    doc.update(version=label,rule_pack='native-source/0.2.0-rc1',parent_composition_sha256=sha256((old/'composition-manifest.json').read_bytes()).hexdigest())
    doc['files']=[{'path':p.relative_to(dest).as_posix(),'bytes':p.stat().st_size,'sha256':sha256(p.read_bytes()).hexdigest()}for p in sorted(dest.rglob('*'))if p.is_file()]
    raw=json.dumps(doc,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode('utf8');(dest/'composition-manifest.json').write_bytes(raw)
    put(HOME/(label+'.json'),{'path':dest.relative_to(ROOT).as_posix(),'sha256':sha256(raw).hexdigest()});print(label,sha256(raw).hexdigest())
if __name__=='__main__':backup()if sys.argv[1]=='backup'else composition(sys.argv[1])
