"""只叠已批准E增量到新组成；四旧包保留准确字节，宿主准入另行显式应用。"""
from copy import deepcopy
import os
from pathlib import Path
import re
import stat
import subprocess
import zipfile

from tools.native_i3_v1 import compose_increment as base
from tools.native_i3_v5.worker import PACK,PACKS,WORKER,LEGACY

PARENT_SHA='467279f5711c0b42f4348416b64164580f13eafe6aa39d840bc46bf4dc2fab61'
PARENT_PATH='runtime/security/native-engine/v1/compositions/d142-primary-r1/composition-manifest.json'
PARENT_BYTES,PARENT_MEMBERS=60564,403
HELPER='tools/native_i3_v5/diagnostics.py'
REVISIONS={'e0016-i3':PACK,'e0016-i3-compat15':'e-development-mechanisms/0.2.3-rc1',
           'e0016-i3-compat14':'e-development-mechanisms/0.2.2-rc1',
           'e0016-i3-compat13':'e-development-mechanisms/0.2.1-rc1'}


def require(value,code):
    if not value:
        raise ValueError('D145_'+code)


def production_path(name,mapping):
    # staged任意前缀必须有批准映射；不搜索suffix，也不把错误样本偷偷换成活动src。
    target=mapping.get(name,name[4:] if name.startswith('src/') else name)
    base._relative(target)
    require(target.startswith('security_engine/') or target in ('rules/'+PACK+'/rules.json','rules/'+PACK+'/models.json'),
            'PRODUCTION_DESTINATION')
    return target


def increment(root,approved_path,parent):
    approved=base._json(base._path(root,Path(approved_path)).read_bytes())
    require(set(approved) in ({'manifest','archive','allowed_production_paths'},
        {'manifest','archive','allowed_production_paths','production_mapping'}),'APPROVAL_SHAPE')
    allowed=approved['allowed_production_paths'];mapping=approved.get('production_mapping',{})
    require(type(allowed) is list and allowed and len(set(allowed))==len(allowed)
            and type(mapping) is dict and set(mapping)<=set(allowed),'APPROVED_MAPPING')
    for name in allowed:
        base._relative(name);production_path(name,mapping)
    manifest=base._json(base._identity(root,approved['manifest']).read_bytes())
    archive_path=base._identity(root,approved['archive'])
    require(manifest.get('schema')=='e-engine-author-increment/1' and manifest.get('immutable_after_handoff') is True
            and manifest.get('delta_only') is True and manifest.get('archive')==approved['archive'], 'INCREMENT_CONTRACT')
    expected={'path':PARENT_PATH,'bytes':PARENT_BYTES,'sha256':PARENT_SHA}
    require(manifest.get('parent',{}).get('native_composition')==expected
            and parent['composition_sha256']==PARENT_SHA,'INCREMENT_PARENT')
    members=base._rows(manifest['members']);production={}
    with zipfile.ZipFile(archive_path) as archive:
        infos=archive.infolist();names=[info.filename for info in infos]
        require(len(names)==len(members) and set(names)==set(members),'ARCHIVE_MEMBER_SET')
        for info in infos:
            mode=info.external_attr>>16
            require(not info.is_dir() and not info.flag_bits&1 and not stat.S_ISLNK(mode)
                    and (not stat.S_IFMT(mode) or stat.S_ISREG(mode)),'ARCHIVE_MEMBER_TYPE')
            row=members[info.filename]
            require(info.file_size==row['bytes'],'ARCHIVE_MEMBER_SIZE')
            raw=archive.read(info)
            require(len(raw)==row['bytes'] and base._sha(raw)==row['sha256'],'ARCHIVE_MEMBER_CHANGED')
            if row.get('role')=='production':
                require(row.get('change') in ('new','modified') and (
                    row['change']=='modified' and re.fullmatch('[0-9a-f]{64}',str(row.get('parent_sha256')))
                    or row['change']=='new' and row.get('parent_sha256') is None),'PRODUCTION_PREIMAGE')
                target=production_path(info.filename,mapping)
                require(target.casefold() not in {name.casefold() for name in production},'PRODUCTION_MAPPING_COLLISION')
                production[target]=(raw,row)
    actual={row['path'] for _,row in production.values()}
    require(actual==set(allowed) and manifest.get('production_count')==len(production),'PRODUCTION_SCOPE')
    return approved,manifest,production


def compose(root,*,parent,approved_path,out_home,name,revision='e0016-i3',pack=PACK,generate_primary=False):
    from product_console.security.native_candidate import ROW_FIELDS
    # installation含运行层扩展，不能整份继承成候选；必须由调用者显式核验后投影。
    require(type(parent) is dict and set(parent)==ROW_FIELDS,'PARENT_DESCRIPTOR_ONLY')
    root=Path(root).absolute()
    require(root.is_dir() and not base._reparse(root),'ROOT');root=root.resolve()
    require(REVISIONS.get(revision)==pack and name and re.fullmatch('[a-z0-9-]+',name),'COMPOSITION_IDENTITY')
    require(parent['composition_sha256']==PARENT_SHA,'PARENT_IDENTITY')
    parent_dir,old,members=base._parent(root,parent)
    require(len(members)==PARENT_MEMBERS and base._ref(root,parent_dir/'composition-manifest.json')=={
        'path':PARENT_PATH,'bytes':PARENT_BYTES,'sha256':PARENT_SHA},'PARENT_MEMBER_IDENTITY')
    require(parent.get('image_id')=='sha256:33ea05663a0b1918b4dbcd22bb62c353217928a5a8e8535f9bc6b72189926c30'
            and parent.get('rule_pack')=='e-development-mechanisms/0.2.3-rc1'
            and (parent.get('rule_pack_sha256'),parent.get('model_pack_sha256'))==LEGACY[parent['rule_pack']],
            'PARENT_METHOD_IDENTITY')
    home=base._path(root,Path(out_home));approved,increment_manifest,production=increment(root,approved_path,parent)
    destination=base._path(root,base.COMPOSITIONS+'/'+name)
    require(not destination.exists() and not (home/'composition-receipt.json').exists(),'OUTPUT_EXISTS')
    require(pack!=PACK or generate_primary is True,'CATALOGUE_REQUIRES_EXPLICIT_APPROVAL')
    for target,(_,row) in production.items():
        before=members.get(target)
        require(row['change']!='modified' or before is not None and before['sha256']==row['parent_sha256'],
                'INCREMENT_PREIMAGE')
        require(row['change']!='new' or before is None,'INCREMENT_NEW_EXISTS')
    additions={name:base._path(root,root/name).read_bytes() for name in (WORKER,HELPER,'tools/native_i3_v5/__init__.py')}
    destination.mkdir(parents=True,exist_ok=False)
    for relative in members:
        target=base._path(root,destination/relative);target.parent.mkdir(parents=True,exist_ok=True)
        os.link(base._path(root,parent_dir/relative),target)
    for relative,(raw,_row) in production.items():
        target=base._path(root,destination/relative)
        if target.exists():
            target.unlink()  # 只解除新端；禁止改写父树共享inode。
        base._put(root,target,raw)
    for relative,raw in additions.items():
        target=base._path(root,destination/relative)
        require(not target.exists(),'NEW_WORKER_ALREADY_EXISTS');base._put(root,target,raw)
    if pack==PACK:
        program=('import json,sys;sys.path.insert(0,sys.argv[1]);'
                 'from security_engine.development.catalogue_i3 import documents;'
                 'print(json.dumps(documents(),ensure_ascii=False,sort_keys=True))')
        argv=[str(root/'env/d2/Scripts/python.exe'),'-I','-S','-B','-X','utf8','-c',program,str(destination)]
        base._put(root,home/'catalogue-command.json',base._encoded({'argv':argv,'target_execution':False}))
        try:
            done=subprocess.run(argv,capture_output=True,timeout=60)
        except subprocess.TimeoutExpired as error:
            # 超时也保留实际捕获原字节，不自动追加生成调用或删除失败组成。
            base._put(root,home/'catalogue.stdout',error.stdout or b'')
            base._put(root,home/'catalogue.stderr',error.stderr or b'')
            raise ValueError('D145_CATALOGUE_GENERATION_TIMEOUT') from error
        base._put(root,home/'catalogue.stdout',done.stdout);base._put(root,home/'catalogue.stderr',done.stderr)
        require(done.returncode==0,'CATALOGUE_GENERATION_FAILED');rules,models=base._json(done.stdout)
        declared=increment_manifest.get('explicit_pack',{})
        require(declared.get('rule_canonical_sha256')==base._sha(base._encoded(rules))
                and declared.get('model_canonical_sha256')==base._sha(base._encoded(models)), 'CATALOGUE_HANDOFF_CHANGED')
        for leaf,doc in (('rules.json',rules),('models.json',models)):
            target=destination/'rules'/pack/leaf;raw=base._encoded(doc)
            if target.exists():
                require(target.read_bytes()==raw,'SUPPLIED_CATALOGUE_CHANGED')
            else:
                base._put(root,target,raw)
    else:
        paths=[parent_dir/'rules'/pack/leaf for leaf in ('rules.json','models.json')]
        rules,models=[base._json(path.read_bytes()) for path in paths]
        require(tuple(base._sha(base._encoded(doc)) for doc in (rules,models))==LEGACY[pack],'LEGACY_CATALOGUE_CHANGED')
        require(all((destination/path.relative_to(parent_dir)).read_bytes()==path.read_bytes() for path in paths),
                'LEGACY_RAW_CHANGED')
        base._put(root,home/'catalogue-command.json',base._encoded({'mode':'retained_legacy_catalogue',
            'rules':base._ref(root,paths[0]),'models':base._ref(root,paths[1]),'target_execution':False}))
    require(all(doc['id']+'/'+doc['version']==pack for doc in (rules,models)),'PACK_VERSION')
    manifest={key:deepcopy(value) for key,value in old.items() if key!='files'}
    manifest.update(version='m-'+name,rule_pack=pack,parent_composition_sha256=PARENT_SHA,
        e_increment_manifest_sha256=approved['manifest']['sha256'],e_increment_archive_sha256=approved['archive']['sha256'])
    manifest['files']=[base._ref(root,path)|{'path':path.relative_to(destination).as_posix()}
                       for path in sorted(base._tree(root,destination))]
    raw=base._encoded(manifest);base._put(root,destination/'composition-manifest.json',raw)
    descriptor={**parent,'revision':revision,'rule_pack':pack,'worker_path':WORKER,
        'composition_path':destination.relative_to(root).as_posix(),'composition_sha256':base._sha(raw),
        'rule_pack_sha256':base._sha(base._encoded(rules)),'model_pack_sha256':base._sha(base._encoded(models))}
    base._parent(root,parent);base._parent(root,descriptor)
    receipt={'schema':'d145-new-pack-composition/1','candidate':descriptor,'parent':parent,'approved':approved,
             'worker':base._ref(root,root/WORKER),'diagnostics':base._ref(root,root/HELPER),
             'production_mapping':{row['path']:target for target,(_,row) in production.items()},
             'image_builds':0,'image_pulls':0,'target_starts':0,'model_calls':0}
    base._put(root,home/'composition-receipt.json',base._encoded(receipt))
    return receipt


def register(root,descriptor,*,before_path):
    # 沿宿主真实白名单/完整validator；未由M应用profile时立即失败，不注入临时profile。
    from product_console.security.native_candidate import profile,validate_candidate_descriptor,ROW_FIELDS
    from product_console.security.native_tool import IMAGE
    root=Path(root).resolve()
    selected=profile(descriptor['revision'])
    require(set(descriptor)==ROW_FIELDS and selected.worker==WORKER and REVISIONS.get(selected.revision)==selected.pack
            and descriptor['rule_pack']==selected.pack and descriptor['worker_path']==WORKER
            and descriptor['image_id']==IMAGE and descriptor['admission']=='engineering_only','HOST_PROFILE_NOT_READY')
    _,manifest,_=base._parent(root,descriptor)
    require(manifest['parent_composition_sha256']==selected.parent
            and manifest['e_increment_manifest_sha256']==selected.increment_manifest
            and manifest['e_increment_archive_sha256']==selected.increment_archive,'HOST_PROFILE_LINEAGE')
    validate_candidate_descriptor(root,descriptor,selected)
    before_path=base._path(root,Path(before_path));config=base._path(root,base.REGISTRY)
    raw=config.read_bytes();value=base._json(raw)
    require(type(value) is dict and set(value)=={'schema','candidates'}
            and value['schema']=='security-native-candidates/1' and type(value['candidates']) is dict,'REGISTRY_SCHEMA')
    require(descriptor['revision'] not in value['candidates'],'REVISION_EXISTS')
    lock=base._path(root,'config/.security-native-candidates.compose.lock')
    with lock.open('xb') as stream:
        stream.write(str(os.getpid()).encode('ascii'))
    try:
        require(config.read_bytes()==raw,'REGISTRY_RACE');base._put(root,before_path,raw)
        value['candidates'][descriptor['revision']]=descriptor
        staged=before_path.parent/'registry.next.json';base._put(root,staged,base._encoded(value))
        require(config.read_bytes()==raw,'REGISTRY_RACE');os.replace(staged,config)
    finally:
        lock.unlink()
