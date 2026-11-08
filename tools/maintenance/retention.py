"""项目统一保留/冷归档：先保护、再验证归档，移除由具名PowerShell入口完成。"""
from pathlib import Path
import argparse,hashlib,json,os,re,shutil,stat,time,uuid,zipfile
import importlib.util

VERSION='workspace-retention/1.0'
_diagnostics=None

def diagnostics():
    global _diagnostics
    if _diagnostics is None:
        spec=importlib.util.spec_from_file_location('workspace_diagnostic_ledger',Path(__file__).with_name('diagnostics.py'))
        _diagnostics=importlib.util.module_from_spec(spec);spec.loader.exec_module(_diagnostics)
    return _diagnostics
def encoded(v):return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode('utf8')
def sha(raw):return hashlib.sha256(raw).hexdigest()
def require(ok,code):
    if not ok:raise ValueError('RETENTION_'+code)
def relative(v):
    require(type(v)is str and bool(v) and len(v)<=1024 and not any(ord(c)<32 for c in v) and not v.startswith('/') and ':' not in v and '\\' not in v and all(p not in ('','.','..')for p in v.split('/')),'PATH')
    return v
def ordinary(p):
    p=Path(p).absolute()
    # 逐级检查Windows junction/reparse；不存在的目标也检查已有祖先。
    for part in (p,*p.parents):
        if part.exists() or part.is_symlink():
            s=part.lstat();require(not stat.S_ISLNK(s.st_mode) and not getattr(s,'st_file_attributes',0)&1024,'LINK')
    return p
def file_sha(p):
    value=hashlib.sha256()
    with ordinary(p).open('rb')as f:
        for b in iter(lambda:f.read(1048576),b''):value.update(b)
    return value.hexdigest()
def read_json(p,limit=16*1024*1024):
    p=ordinary(p);require(p.stat().st_size<=limit,'JSON_SIZE')
    def pairs(rows):
        d={}
        for k,v in rows:require(k not in d,'DUPLICATE_KEY');d[k]=v
        return d
    return json.loads(p.read_bytes(),object_pairs_hook=pairs,parse_constant=lambda _:require(False,'NONFINITE'))
def put(p,v):
    p=ordinary(p);p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('xb')as f:f.write(encoded(v))
def overlap(a,b):
    # Windows路径大小写不产生第二份资产，角色与保护根必须按同一身份比较。
    a,b=a.casefold(),b.casefold()
    return a==b or a.startswith(b+'/') or b.startswith(a+'/')

def implementation_sha():
    # 维护依赖和实际删除入口也是判据的一部分，不能只冻结一个Python文件。
    home=Path(__file__).parent
    return sha(encoded({name:file_sha(home/name)for name in
        ('retention.py','diagnostics.py','Apply-RetentionPlan.ps1')}))
def tree(root,path):
    """不读整文件入内存；目录/空目录也登记，扫描异常绝不当作空目录。"""
    base=ordinary(Path(root)/relative(path));require(base.resolve().is_relative_to(Path(root).resolve()),'OUTSIDE')
    files=[];directories=[];folded=set()
    items=[base] if base.is_file() else [base,*sorted(base.rglob('*'))]
    for p in items:
        ordinary(p);name=p.relative_to(root).as_posix();require(name.casefold()not in folded,'CASE_COLLISION');folded.add(name.casefold())
        if p.is_dir():directories.append(name);continue
        require(p.is_file(),'NOT_REGULAR');s=p.stat()
        files.append({'path':name,'bytes':s.st_size,'sha256':file_sha(p),'mtime_ns':s.st_mtime_ns})
    return {'path':path,'directories':directories,'files':files,'bytes':sum(x['bytes']for x in files)}
def same_tree(a,b):return a==b

class Retention:
    def __init__(self,root,policy_path=None,guard=None):
        self.root=ordinary(root).resolve();self.policy_path=Path(policy_path or self.root/'config/retention-policy.json')
        self.policy=read_json(self.policy_path);self.guard=guard or (lambda:False)
        p=self.policy
        require(p.get('schema')=='workspace-retention-policy/1' and p.get('unknown_state')=='hold' and p.get('source_or_database_deletion')is False and p.get('docker_wsl_proxy_actions')is False,'POLICY')
        require(type(p['minimum_age_hours'])is int and p['minimum_age_hours']>=0 and 0<p['batch_max_bytes']<=8*1024**3,'POLICY_LIMIT')
        for roles in p['component_roles'].values():
            require(set(roles)=={'current','stable','rollback'} and len(set(roles.values()))<=3,'ROLES')
            for name in roles.values():relative(name)
        for row in p.get('role_identities',[]):
            require(file_sha(self.root/relative(row['manifest']))==row['sha256'],'ROLE_IDENTITY_CHANGED')
        self.home=self.root/'runtime/maintenance';self.home.mkdir(parents=True,exist_ok=True)
    def live_graph(self):
        """当前代码/配置的原路径依赖，与历史父SHA分开；不扫描旧报告来永久钉住所有父版本。"""
        paths=set(self.policy['keep_hot']+self.policy['open_issue_roots']);origins=[]
        # 已解决也须保留关键失败、原判据和最终修复证据；未知/改动登记直接阻断维护。
        for row in diagnostics().protected_refs(self.root):
            paths.add(row['path']);origins.append({'path':row['path'],'sha256':row['sha256']})
        # 恢复用途暂时钉住七天，不因旧mtime在下一轮马上归档回去。
        for p in sorted(self.home.glob('restore-*.json')):
            row=read_json(p)
            if row.get('destination')==str(self.root) and row.get('pin_until',0)>time.time():paths.update(row['units'])
        for roles in self.policy['component_roles'].values():paths.update(roles.values())
        seeds=[]
        for base,patterns in [('config',('*.json',)),('src/product_console',('*.py','*.json')),('execution_profiles',('*.json',))]:
            for pattern in patterns:seeds.extend((self.root/base).rglob(pattern))
        seeds += [self.root/'tests/verification/workspace_acceptance.py',self.root/'runtime/security/native-engine/v1/installation.json']
        queued=[]
        # literal仅钉住releases中的精确文件；其他热区已由typed配置和固定保护根约束。
        for p in sorted(set(seeds)):
            if p==self.policy_path or 'retention' in p.name:continue
            if not p.exists():continue
            raw=ordinary(p).read_bytes();require(len(raw)<=4*1024*1024,'REFERENCE_SCAN_SIZE')
            origins.append({'path':p.relative_to(self.root).as_posix(),'sha256':sha(raw)})
            if p.suffix=='.json':
                value=read_json(p,4*1024*1024)
                def configured_refs(v):
                    if type(v)is dict:
                        for k,item in v.items():
                            if k=='composition_path'and type(item)is str:paths.add(relative(item))
                            configured_refs(item)
                    elif type(v)is list:
                        for item in v:configured_refs(item)
                configured_refs(value)
                if type(value)is dict and value.get('schema')=='security-native-installation/v1':
                    paths.add(relative(value['composition_path']));queued.append(value['acceptance_receipt']['path'])
            text=raw.decode('utf-8-sig')
            for name in re.findall(r'[\"\']((?:runtime|releases|tools)/[^\"\'\r\n]+)[\"\']',text):
                if any(x in name for x in ('{','*','\\')):continue
                try:
                    candidate=self.root/relative(name)
                    if candidate.is_file() or Path(name).suffix:paths.add(name)
                except ValueError:continue
        # 安装准入会真实打开验收原件，递归保留该消费者的evidence，不把SHA父链当整树依赖。
        while queued:
            name=relative(queued.pop());paths.add(name);p=self.root/name
            body=read_json(p);origins.append({'path':name,'sha256':file_sha(p)})
            require(type(body)is dict and body.get('schema')=='security-native-acceptance/v1','ACCEPTANCE_SCHEMA')
            for row in body['evidence']:
                # 消费者核的是原字节，不要求日志、列表和二进制原件都能解析成JSON对象。
                child=relative(row['path']);paths.add(child);item=self.root/child
                require(item.stat().st_size==row['bytes'] and file_sha(item)==row['sha256'],'ACCEPTANCE_EVIDENCE_CHANGED')
                origins.append({'path':child,'sha256':row['sha256']})
        return {'needs_open_file':sorted(paths),'origins':origins,'policy_sha256':file_sha(self.policy_path)}
    def protected(self,path,graph):
        return any(overlap(path,x)for x in graph['needs_open_file'])
    def helper_closed(self,parent):
        """只接受已有真实helper完成原件；缺回执/未知均hold，不执行Docker来猜状态。"""
        intents=list((parent/'management').glob('*.intent.json'))
        if not intents:return False
        for intent in intents:
            p=intent.with_name(intent.name.replace('.intent.json','.json'))
            if not p.is_file():return False
            d=read_json(p)
            if d.get('helper_exit_confirmed')is not True or d.get('error') or d.get('interrupted'):return False
        return True
    def units(self):
        """类别批量识别，不由用户逐文件挑；元数据/关键诊断始终不在payload集合。"""
        out=[]
        for release in (self.root/'releases').iterdir():
            if release.is_dir():
                out.extend({'path':p.relative_to(self.root).as_posix(),'kind':'release_payload','proofs':[]}for p in release.glob('*.zip'))
        for p in (self.root/'runtime/security/native-engine/v1/compositions').glob('*'):
            if not p.is_dir():continue
            manifest=p/'composition-manifest.json';closed=False
            if manifest.is_file():
                d=read_json(manifest);closed=d.get('schema')=='native-source-composition/1' and d.get('source_execution')is False and type(d.get('files'))is list
            # 父身份只需原manifest时，归档payload而非整目录；避免来源链钉住全部完整副本。
            for payload in sorted(p.iterdir()):
                if payload.name in {'composition-manifest.json','context-manifest.json'}:continue
                out.append({'path':payload.relative_to(self.root).as_posix(),'kind':'historical_composition','closed':closed,
                            'proofs':[manifest.relative_to(self.root).as_posix()]if manifest.is_file()else[]})
        for parent in (self.root/'runtime/d31/preparation').glob('*'):
            if not parent.is_dir():continue
            result=parent/'result.json';closed=False
            if result.is_file():
                d=read_json(result);closed=d.get('schema')=='security-http-tool/v1' and d.get('target_started')is False and d.get('engine_executed')is False and self.helper_closed(parent)
            for tail in ('unpacked','tool-context/zap','tool-context/jre','tool-context/jre.tar','target-context/app'):
                p=parent/tail
                if p.exists():out.append({'path':p.relative_to(self.root).as_posix(),'kind':'historical_build_payload','closed':closed,'proofs':[result.relative_to(self.root).as_posix()]if result.exists()else[]})
        out.extend(diagnostics().resolved_units(self.root))
        return out
    def plan(self):
        graph=self.live_graph();now=time.time();rows=[];total=0
        for row in self.units():
            path=row['path'];reason=None;data=None
            if self.protected(path,graph):reason='keep_hot_reference_or_role'
            elif row.get('closed')is False:reason='hold_unclosed_or_unknown'
            elif row['kind']=='release_payload' and not any(path.split('/')[1].startswith(x)for x in self.policy.get('archive_release_prefixes',[])):
                reason='hold_needs_consumer_contract'
            elif row['kind']=='historical_build_payload' and not path.endswith('/tool-context/jre.tar'):
                reason='hold_needs_consumer_contract'
            else:
                try:
                    data=tree(self.root,path)
                    if any(now-x['mtime_ns']/1e9<self.policy['minimum_age_hours']*3600 for x in data['files']):reason='hold_recent'
                    elif total+data['bytes']>self.policy['batch_max_bytes']:reason='hold_batch_capacity'
                except (OSError,ValueError):reason='hold_scan_unknown'
            if reason is None:total+=data['bytes']
            rows.append({**row,'state':'archive_eligible'if reason is None else reason,'tree':data,
                         'proof_refs':[{'path':n,'sha256':file_sha(self.root/n)}for n in row['proofs']]})
        return {'schema':'workspace-retention-plan/1','policy_sha256':graph['policy_sha256'],'live_graph_sha256':sha(encoded(graph)),
                'tool_sha256':implementation_sha(),
                'created_at':time.time(),'units':rows,'eligible_bytes':total,'guard_clear':self.guard()is True,
                'delete_allowed':False,'archive_required':True}
    def check_plan(self,plan):
        require(plan.get('schema')=='workspace-retention-plan/1' and self.guard()is True,'ACTIVE_OR_PLAN')
        require(plan.get('tool_sha256')==implementation_sha(),'TOOL_CHANGED')
        require(plan.get('guard_clear')is True,'PLAN_WAS_NOT_CLEAR')
        graph=self.live_graph();require(sha(encoded(graph))==plan['live_graph_sha256'],'LIVE_REFERENCES_CHANGED')
        require(file_sha(self.policy_path)==plan['policy_sha256'],'POLICY_CHANGED')
        known={r['path']:r for r in self.units()};seen=set();total=0
        for row in plan['units']:
            require(row['path']not in seen,'DUPLICATE_UNIT');seen.add(row['path'])
            if row['state']!='archive_eligible':continue
            original=known.get(row['path']);require(original is not None,'UNRECOGNIZED_UNIT')
            require(all(row.get(k)==v for k,v in original.items()) and row.get('closed')is not False,'UNIT_CHANGED')
            require(row['kind']!='historical_build_payload' or row['path'].endswith('/tool-context/jre.tar'),'CONSUMER_CONTRACT_REQUIRED')
            require(row['kind']!='release_payload' or any(row['path'].split('/')[1].startswith(x)for x in self.policy.get('archive_release_prefixes',[])),'CONSUMER_CONTRACT_REQUIRED')
            require(not self.protected(row['path'],graph),'NEW_HOT_REFERENCE')
            require(tree(self.root,row['path'])==row['tree'],'SOURCE_CHANGED')
            require(all(time.time()-x['mtime_ns']/1e9>=self.policy['minimum_age_hours']*3600 for x in row['tree']['files']),'SOURCE_TOO_RECENT')
            total+=row['tree']['bytes']
            for proof in row['proof_refs']:require(file_sha(self.root/proof['path'])==proof['sha256'],'PROOF_CHANGED')
        require(total==plan['eligible_bytes'] and total<=self.policy['batch_max_bytes'],'PLAN_CAPACITY')
    def archive(self,plan,vault=None):
        self.check_plan(plan);vault=ordinary(vault or self.policy['archive_root'])
        require(not vault.resolve().is_relative_to(self.root),'ARCHIVE_MUST_BE_OFF_WORKSPACE')
        vault.mkdir(parents=True,exist_ok=True)
        require(shutil.disk_usage(vault).free>=plan['eligible_bytes']+self.policy['archive_free_reserve_bytes'],'ARCHIVE_SPACE')
        units=[r for r in plan['units']if r['state']=='archive_eligible'];require(bool(units),'EMPTY_PLAN')
        index={'schema':'workspace-content-archive/1','plan_sha256':sha(encoded(plan)),'units':units}
        identity='archive-'+time.strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:8]
        partial=vault/(identity+'.zip.partial');final=vault/(identity+'.zip');blobs=set()
        with zipfile.ZipFile(partial,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6,allowZip64=True)as z:
            z.writestr('index.json',encoded(index))
            for row in units:
                for entry in row['tree']['files']:
                    if entry['sha256']in blobs:continue
                    # 同字节只放一份；不同原路径通过清单重建，不重复保留完整版本树。
                    with ordinary(self.root/entry['path']).open('rb')as source,z.open('blobs/'+entry['sha256'],'w',force_zip64=True)as target:
                        shutil.copyfileobj(source,target,1048576)
                    blobs.add(entry['sha256'])
        receipt={'schema':'workspace-retention-archive-receipt/1','archive':str(final),'archive_sha256':file_sha(partial),
                 'archive_bytes':partial.stat().st_size,'plan':plan,'index_sha256':sha(encoded(index)),'verified':False,'hot_copy_removed':False}
        self.verify_archive({**receipt,'archive':str(partial)});self.check_plan(plan)
        partial.rename(final);receipt['verified']=True
        put(self.home/(identity+'.verified.json'),receipt)
        return receipt
    def verify_archive(self,receipt):
        path=ordinary(receipt['archive']);require(path.stat().st_size==receipt['archive_bytes'] and file_sha(path)==receipt['archive_sha256'],'ARCHIVE_CHANGED')
        with zipfile.ZipFile(path)as z:
            infos=z.infolist();require(len({x.filename for x in infos})==len(infos),'ARCHIVE_DUPLICATE')
            require(all(not stat.S_ISLNK(x.external_attr>>16) and not x.flag_bits&1 for x in infos),'ARCHIVE_LINK')
            require(z.getinfo('index.json').file_size<=32*1024*1024,'INDEX_SIZE')
            raw=z.read('index.json');require(sha(raw)==receipt['index_sha256'],'INDEX_CHANGED');index=json.loads(raw)
            require(index=={'schema':'workspace-content-archive/1','plan_sha256':sha(encoded(receipt['plan'])),'units':[x for x in receipt['plan']['units']if x['state']=='archive_eligible']},'INDEX_BINDING')
            names=set();expected={};directories=set()
            for row in index['units']:
                unit=relative(row['path'])
                # 空目录同样属于归档对象，不能用伪造目录从单元范围跳出去。
                for name in row['tree']['directories']:
                    name=relative(name);folded=name.casefold()
                    require((name==unit or name.startswith(unit+'/')) and folded not in directories,'INDEX_DIRECTORY')
                    directories.add(folded)
                for entry in row['tree']['files']:
                    name=relative(entry['path']);require((name==unit or name.startswith(unit+'/')) and name.casefold()not in names,'INDEX_PATH')
                    names.add(name.casefold());require(type(entry['bytes'])is int and 0<=entry['bytes']<=self.policy['batch_max_bytes'] and re.fullmatch('[0-9a-f]{64}',entry['sha256']),'INDEX_MEMBER')
                    if entry['sha256']in expected:require(expected[entry['sha256']]==entry['bytes'],'INDEX_MEMBER')
                    expected[entry['sha256']]=entry['bytes']
            require(not names&directories and not any(d.startswith(f+'/')for d in directories for f in names),'INDEX_TYPE_COLLISION')
            require({x.filename for x in infos}=={'index.json'}|{'blobs/'+x for x in expected},'ARCHIVE_MEMBERS')
            for digest,size in expected.items():
                require(z.getinfo('blobs/'+digest).file_size==size,'ARCHIVE_MEMBER_SIZE')
                value=hashlib.sha256();count=0
                with z.open('blobs/'+digest)as f:
                    for b in iter(lambda:f.read(1048576),b''):count+=len(b);value.update(b)
                require(count==size and value.hexdigest()==digest,'ARCHIVE_MEMBER_CHANGED')
        return index
    def removal_ticket(self,receipt,resume=False):
        require(receipt.get('verified')is True,'ARCHIVE_NOT_VERIFIED');self.verify_archive(receipt)
        plan=receipt['plan'];rows=[x for x in plan['units']if x['state']=='archive_eligible'];present=[];absent=[]
        for row in rows:
            path=relative(row['path']);kind=row['kind']
            allowed=(kind=='release_payload' and re.fullmatch(r'releases/[^/]+/[^/]+\.zip',path)) or (
                kind=='historical_composition' and re.fullmatch(r'runtime/security/native-engine/v1/compositions/[^/]+/[^/]+',path)
                and path.rsplit('/',1)[1]not in {'composition-manifest.json','context-manifest.json'}) or (
                kind=='historical_build_payload' and re.fullmatch(r'runtime/d31/preparation/[0-9a-f]{32}/tool-context/jre\.tar',path)) or (
                kind=='resolved_execution_copy' and re.fullmatch(r'runtime/d[0-9]+/[^/]+/.+',path))
            require(bool(allowed),'UNRECOGNIZED_UNIT')
        if not resume:self.check_plan(plan)
        else:
            # 中断后仅核剩余子集；已有完整归档不丢，不能因半批已移除又无限重建副本。
            require(self.guard()is True and file_sha(self.policy_path)==plan['policy_sha256'],'ACTIVE_OR_POLICY')
            require(plan.get('tool_sha256')==implementation_sha(),'TOOL_CHANGED')
            graph=self.live_graph();require(sha(encoded(graph))==plan['live_graph_sha256'],'LIVE_REFERENCES_CHANGED')
            registered={r['path']:r for r in diagnostics().resolved_units(self.root)}
            for row in rows:
                require(not self.protected(row['path'],graph),'NEW_HOT_REFERENCE')
                for proof in row['proof_refs']:require(file_sha(self.root/proof['path'])==proof['sha256'],'PROOF_CHANGED')
                p=ordinary(self.root/relative(row['path']))
                if not p.exists():absent.append(row['path']);continue
                if row['kind']=='resolved_execution_copy':
                    require(registered.get(row['path'])=={k:row[k]for k in ('path','kind','closed','proofs')},'RESOLUTION_NOT_REGISTERED')
                current=tree(self.root,row['path']);old={e['path']:e for e in row['tree']['files']}
                require(all(old.get(e['path'])==e for e in current['files']) and set(current['directories'])<=set(row['tree']['directories']),'RESUME_SOURCE_CHANGED')
                present.append({**row,'tree':current})
            rows=present
        return {'schema':'workspace-removal-ticket/1','root':str(self.root),'receipt_sha256':sha(encoded(receipt)),
                'archive':receipt['archive'],'archive_sha256':receipt['archive_sha256'],
                'paths':[x['path']for x in rows],'already_absent':absent,
                'files':[e for x in rows for e in x['tree']['files']],
                'directories':[n for x in rows for n in x['tree']['directories']],
                'policy_sha256':receipt['plan']['policy_sha256'],'live_graph_sha256':receipt['plan']['live_graph_sha256'],
                'tool_sha256':implementation_sha()}
    def check_ticket(self,ticket,path=None):
        """移除每个单元之前重核工具、引用和该单元剩余原字节；本方法本身不删除。"""
        require(ticket['root']==str(self.root) and self.guard()is True,'ACTIVE')
        require(ticket.get('tool_sha256')==implementation_sha(),'TOOL_CHANGED')
        require(ticket['policy_sha256']==file_sha(self.policy_path) and
                ticket['live_graph_sha256']==sha(encoded(self.live_graph())),'GUARD_CHANGED')
        if path is not None:
            require(path in ticket['paths'],'TICKET_UNIT')
            actual=tree(self.root,path)
            require(actual['files']==[e for e in ticket['files']if e['path']==path or e['path'].startswith(path+'/')]
                and set(actual['directories'])=={d for d in ticket['directories']if d==path or d.startswith(path+'/')},'TICKET_SOURCE_CHANGED')
        return {'clear':True}
    def restore(self,receipt,destination=None):
        """恢复前全量预检冲突；不覆盖异字节，不从归档执行任何内容。"""
        index=self.verify_archive(receipt);dest=ordinary(destination or self.root)
        files=[e for row in index['units']for e in row['tree']['files']]
        # 全批预检目录冲突，不能恢复一半才发现某个空目录已被文件占用。
        for row in index['units']:
            for name in row['tree']['directories']:
                p=ordinary(dest/relative(name));require(not p.exists() or p.is_dir(),'RESTORE_DIRECTORY_CONFLICT')
                for parent in p.parents:
                    if parent==dest:break
                    require(not parent.exists() or parent.is_dir(),'RESTORE_DIRECTORY_CONFLICT')
        for entry in files:
            p=ordinary(dest/relative(entry['path']));require(p.resolve().is_relative_to(dest.resolve()),'RESTORE_OUTSIDE')
            require(not p.exists() or p.is_file() and p.stat().st_size==entry['bytes'] and file_sha(p)==entry['sha256'],'RESTORE_CONFLICT')
            for parent in p.parents:
                if parent==dest:break
                require(not parent.exists() or parent.is_dir(),'RESTORE_DIRECTORY_CONFLICT')
        with zipfile.ZipFile(ordinary(receipt['archive']))as z:
            for row in index['units']:
                for name in row['tree']['directories']:ordinary(dest/relative(name)).mkdir(parents=True,exist_ok=True)
            for entry in files:
                p=ordinary(dest/relative(entry['path']))
                if p.exists():continue
                p.parent.mkdir(parents=True,exist_ok=True)
                staging=ordinary(self.home/'restore-staging'/uuid.uuid4().hex);staging.parent.mkdir(parents=True,exist_ok=True)
                with z.open('blobs/'+entry['sha256'])as source,staging.open('xb')as target:shutil.copyfileobj(source,target,1048576)
                require(file_sha(staging)==entry['sha256'],'RESTORE_COPY_CHANGED')
                require(not p.exists(),'RESTORE_CONCURRENT_CONFLICT');staging.rename(p)
        record={'schema':'workspace-retention-restore/1','archive_sha256':receipt['archive_sha256'],'destination':str(dest),
                'files':len(files),'restored_at':time.time(),'pin_until':time.time()+7*86400,'units':[r['path']for r in index['units']]}
        put(self.home/('restore-'+uuid.uuid4().hex+'.json'),record)
        return record

def production_guard(root):
    """仅读取现有资源责任与进程世代；不查/启停Docker，不关闭任何应用。"""
    import sys
    sys.path.insert(0,str(Path(root)/'src'))
    try:
        from product_console.security.task_records import has_retained_responsibility
        from product_console.project_tests import has_retained_responsibility as quality
        from product_console.imported_tests import has_retained_responsibility as imported
        import psutil
        if has_retained_responsibility(root) or quality(root) or imported(root):return False
        for p in psutil.process_iter(['pid','name']):
            if p.pid==os.getpid() or p.info['name'].lower()not in {'python.exe','pythonw.exe','python'}:continue
            try:
                command=' '.join(p.cmdline())
                if 'product_console.server' in command and Path(p.cwd()).resolve()==Path(root).resolve():return False
            except psutil.NoSuchProcess:continue
            except psutil.AccessDenied:return False
        return True
    except Exception:return False

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',type=Path,default=Path(__file__).resolve().parents[2])
    sub=parser.add_subparsers(dest='command',required=True)
    sub.add_parser('plan');a=sub.add_parser('archive');a.add_argument('--plan',type=Path,required=True)
    for name in ('verify','ticket','restore'):
        p=sub.add_parser(name);p.add_argument('--receipt',type=Path,required=True)
        if name=='ticket':p.add_argument('--resume',action='store_true')
    p=sub.add_parser('guard');p.add_argument('--ticket',type=Path,required=True);p.add_argument('--unit')
    p=sub.add_parser('locate');p.add_argument('--path',required=True)
    args=parser.parse_args();service=Retention(args.root,guard=lambda:production_guard(args.root))
    if args.command=='plan':
        value=service.plan();path=service.home/'plans'/('plan-'+time.strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:8]+'.json');put(path,value)
        result={'plan':str(path),'guard_clear':value['guard_clear'],'eligible_units':sum(r['state']=='archive_eligible'for r in value['units']),
                'eligible_bytes':value['eligible_bytes'],'held_units':sum(r['state']!='archive_eligible'for r in value['units'])}
    elif args.command=='archive':
        # 归档行为独占；读图/核验不需要此锁，PowerShell移除持同一文件的独占句柄。
        import msvcrt
        with (service.home/'maintenance.lock').open('a+b')as lock:
            if not lock.tell():lock.write(b'0');lock.flush()
            lock.seek(0);msvcrt.locking(lock.fileno(),msvcrt.LK_NBLCK,1)
            try:receipt=service.archive(read_json(args.plan,64*1024*1024))
            finally:lock.seek(0);msvcrt.locking(lock.fileno(),msvcrt.LK_UNLCK,1)
        result={'receipt':str(service.home/(Path(receipt['archive']).stem+'.verified.json')),'archive':receipt['archive'],
                'archive_bytes':receipt['archive_bytes'],'verified':receipt['verified']}
    elif args.command in {'verify','ticket','restore'}:
        receipt=read_json(args.receipt,64*1024*1024)
        if args.command=='verify':
            index=service.verify_archive(receipt);result={'verified':True,'units':len(index['units']),'archive':receipt['archive']}
        elif args.command=='restore':result=service.restore(receipt)
        else:
            result=service.removal_ticket(receipt,resume=args.resume);path=service.home/'tickets'/('ticket-'+uuid.uuid4().hex+'.json');put(path,result);result={'ticket':str(path)}
    elif args.command=='guard':
        ticket=read_json(args.ticket,64*1024*1024)
        result=service.check_ticket(ticket,args.unit)
    else:
        name=relative(args.path);matches=[]
        for p in service.home.glob('*.verified.json'):
            d=read_json(p,64*1024*1024)
            if any(e['path']==name for u in d['plan']['units']if u['state']=='archive_eligible' for e in u['tree']['files']):
                matches.append({'receipt':str(p),'archive':d['archive'],'archive_sha256':d['archive_sha256']})
        result={'path':name,'archives':matches,'notice':'按receipt恢复会先核全归档，拒绝覆盖不同字节。'}
    print(json.dumps(result,ensure_ascii=False))
if __name__=='__main__':main()
