# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Freeze actual author bytes and an engineering-only native installation."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
from pathlib import Path
import hashlib
import json
import sys
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from product_console.security import contracts as c
from product_console.security.docker_cli import executable_sha
from product_console.security.native_tool import IMAGE
from product_console.local_projects import save_new
HOME=ROOT/'runtime/d108/rules-platform-20261103-v1'


def freeze(label,composition_label,continuation=None,repair=None):
    composition=ROOT/'runtime/security/native-engine/v1/compositions'/composition_label
    sha=c.digest((composition/'composition-manifest.json').read_bytes())
    pack=composition/'rules/native-source/0.1.0-rc1'
    workspace=hashlib.sha256(str(HOME/'platform-workspace').casefold().encode()).hexdigest()
    install={'schema':'security-native-installation/v1','admission':'engineering_only','engineering_workspaces':[workspace],
        'composition_path':composition.relative_to(ROOT).as_posix(),'composition_sha256':sha,'image_id':IMAGE,
        'docker_sha256':executable_sha(),'rule_pack_sha256':c.digest((pack/'rules.json').read_bytes()),
        'model_pack_sha256':c.digest((pack/'models.json').read_bytes()),
        'notice':'固定候选制品；完整规则、真实项目、平台和生命周期验收尚待完成，未默认开放其他工作区。'}
    pointer=ROOT/'runtime/security/native-engine/v1/installation.json'
    if pointer.exists():save_new(HOME/(label+'-previous-installation.json'),pointer.read_bytes())
    pointer.write_bytes(c.encoded(install))
    files=[]
    folders=['security_engine/rules','engine_protocol/rules','product_console','frontend/src','rules/native-source/0.1.0-rc1','tools/native_rules_v1']
    # 当前宿主目录和绑定logical成员分列；不把src/apps路径误写成容器/旧配方身份。
    found={}
    for folder in folders:
        source=working_path(ROOT,folder)
        for path in source.rglob('*'):
            if path.is_file() and '__pycache__' not in path.parts and path.suffix.lower() in ('.py','.jsx','.js','.css','.json','.html','.txt','.mjs','.md'):
                found[folder+'/'+path.relative_to(source).as_posix()]=path
    for path in (working_path(ROOT, 'verification')).glob('*d108*'):
        if path.is_file():found['verification/'+path.name]=path
    # Entrypoint embeds this binding hash, so its separate receipt is not a
    # self-referential member of the hash it embeds.
    found.update({logical:working_path(ROOT,logical)for logical in ('frontend/package.json','frontend/package-lock.json')})
    for logical,path in sorted(found.items()):
        raw=path.read_bytes();files.append({'path':logical,'bytes':len(raw),'sha256':c.digest(raw)})
    binding={'schema':'d108.native-rules-platform-binding/1','version':label,'installation':install,
        'files':files,'composition_manifest':{'path':(composition/'composition-manifest.json').relative_to(ROOT).as_posix(),
            'bytes':(composition/'composition-manifest.json').stat().st_size,'sha256':sha},
        'limits':{'docker_total':400,'active_minutes':360,'windows_min_bytes':4294967296,'linux_min_bytes':2147483648,'file_ms':5000},
        'allowed':['engineering','native-rule-controls','existing-fixed-real-source','platform-integration','cancel','platform-restart-readback','headless-local-ui'],
        'forbidden':['target-app-execution','source-execution','model-call','dependency-install','image-build','old-A1-A2-capacity-work','old-result-overwrite']}
    if continuation:
        path=HOME/continuation;raw=path.read_bytes()
        binding['continuation']={'path':path.relative_to(ROOT).as_posix(),'bytes':len(raw),'sha256':c.digest(raw)}
    if repair:
        path=HOME/repair;raw=path.read_bytes()
        binding['previous_attempt']={'path':path.relative_to(ROOT).as_posix(),'bytes':len(raw),'sha256':c.digest(raw)}
    raw=c.encoded(binding);save_new(HOME/(label+'.json'),raw)
    archive=HOME/'author-archive'/label;archive.mkdir(parents=True,exist_ok=False)
    for row in files:
        target=archive/row['path'];target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes(working_path(ROOT,row['path']).read_bytes())
    (archive/'archive-manifest.json').write_bytes(raw)
    print(json.dumps({'path':str(HOME/(label+'.json')),'sha256':c.digest(raw),'files':len(files),'composition_sha256':sha}))
    return binding,c.digest(raw)

if __name__=='__main__':freeze(sys.argv[1],sys.argv[2],None if len(sys.argv)<4 or sys.argv[3]=='-' else sys.argv[3],sys.argv[4]if len(sys.argv)>4 else None)
