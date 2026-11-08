"""D145集成API：物料化、宿主变更提案与真实登记分离，不把未就绪平台伪装通过。"""
from pathlib import Path
from tools.native_i3_v5 import compose as tool

ROLES={'primary':('e0016-i3',tool.PACK),
       'compat15':('e0016-i3-compat15','e-development-mechanisms/0.2.3-rc1'),
       'compat14':('e0016-i3-compat14','e-development-mechanisms/0.2.2-rc1'),
       'compat13':('e0016-i3-compat13','e-development-mechanisms/0.2.1-rc1')}


def compose(root,*,parent,approved_path,out_home,roles=tuple(ROLES),generate_primary=False):
    """返回role→准确receipt；不会自动登记、构建、安装或派发任何容器。"""
    root=Path(root).resolve();home=tool.base._path(root,Path(out_home))
    tool.require(type(roles) in (tuple,list) and roles and len(set(roles))==len(roles)
                 and set(roles)<=set(ROLES),'ROLES')
    # 四份输出先共同预检，避免后一个已存在而覆盖前一份已交付材料。
    for role in roles:
        tool.require(not tool.base._path(root,tool.base.COMPOSITIONS+'/d145-'+role+'-r1').exists()
                     and not (home/role/'composition-receipt.json').exists(),'ROLE_OUTPUT_EXISTS')
    result={}
    for role in roles:
        revision,pack=ROLES[role]
        result[role]=tool.compose(root,parent=parent,approved_path=approved_path,out_home=home/role,
            name='d145-'+role+'-r1',revision=revision,pack=pack,generate_primary=generate_primary)
    return result


def profile_proposals(receipts):
    result=[]
    for role,receipt in receipts.items():
        tool.require(role in ROLES,'ROLE');descriptor=receipt['candidate'];revision,pack=ROLES[role]
        tool.require(descriptor['revision']==revision and descriptor['rule_pack']==pack
                     and descriptor['worker_path']==tool.WORKER,'ROLE_DESCRIPTOR')
        approved=receipt['approved']
        result.append({'revision':revision,'pack':pack,'adapter':'native-i3-adapter/0.1.0-rc1',
            'worker':tool.WORKER,'parent':tool.PARENT_SHA,'increment_manifest':approved['manifest']['sha256'],
            'increment_archive':approved['archive']['sha256'],'label':'D145真实入口与跨文件／'+role+'（工程候选）'})
    return result


def host_change_plan(root,receipts):
    """先交准确备份manifest；由M统一保全D144原像后应用少量宿主改动，这里只读。"""
    root=Path(root).resolve()
    files=('src/product_console/security/native_candidate.py','src/product_console/security/native_tool.py',
           'src/product_console/security/native_adapter.py')
    return {'schema':'d145-host-integration-proposal/1','applied':False,'production_admission':False,
        'current_file_refs':[tool.base._ref(root,root/name) for name in files],
        'required_rollback_baseline':'D144239livefiles原字节；不能把当前快照当作改动前原像。',
        'profiles':profile_proposals(receipts),'edits':{
            files[0]:['PROFILES追加四个准确SHA档；I3所需catalogue成员门显式支持0.2.4，不改旧行。'],
            files[1]:['VERSIONS增加0.2.4映射；project_format增加0.2.4，不迁移默认安装。'],
            files[2]:['可能风险判据使用显式包集合0.2.3+0.2.4，所有守卫同步使用集合；保旧包语义与unknown。',
                      'I3适用说明分支加入0.2.4，不能只在纯测试临时patch。']},
        'default_installation_changed':False,'builds':0,'pulls':0}


def register(root,receipt,*,before_path,installation_path):
    """宿主真实profile/pack/适配器完成后才能登记；无fallback/测试注入。"""
    from product_console.security.native_candidate import load
    root=Path(root).resolve();descriptor=receipt['candidate']
    destination=tool.base._path(root,Path(installation_path))
    tool.require(not destination.exists(),'INSTALLATION_OUTPUT_EXISTS')
    tool.register(root,descriptor,before_path=before_path)
    install,_,_,_=load(root,descriptor['revision'])
    tool.base._put(root,destination,tool.base._encoded(install))
    return install
