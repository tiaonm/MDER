"""Separate A1-only owner. D46 writes/freezes this file but does not execute it."""
from pathlib import Path
import argparse,base64,hashlib,json,re,sys,time,traceback,uuid,shutil
ROOT=Path(__file__).resolve().parents[1]
BIND='规划/冻结计划/D46_offline_a1_and_archive_binding_v1.json'

def require(value,label):
    if not value:raise ValueError(label)

def read(p):return json.loads(Path(p).read_bytes())
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def save(p,data):
    p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('xb') as stream:stream.write(data if isinstance(data,bytes) else (json.dumps(data,ensure_ascii=False,sort_keys=True)+'\n').encode())
def verify(row):
    p=ROOT/row['path'];require(p.is_file() and p.stat().st_size==row['bytes'] and sha(p)==row['sha256'],'FROZEN_REFERENCE:'+row['path']);return p

def arguments(req,d,profile,image):
    args=['create','--pull=never','--platform=linux/amd64','--name',req['name'],'--network=none','--read-only',
        '--cap-drop=ALL','--security-opt=no-new-privileges','--pids-limit=128','--cpus=2','--memory=1536m','--memory-swap=1536m',
        '--user=65532:65532','--restart=no','--no-healthcheck','--log-driver=none','--workdir=/src',
        '--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=268435456,mode=1777','--mount',f'type=bind,source={d/"source"},target=/src,readonly',
        '--mount',f'type=bind,source={d/"rules"},target=/rules,readonly','--entrypoint=python3']
    for k,v in profile['environment'].items():args.append('--env='+k+'='+v)
    for k,v in req['labels'].items():args.extend(['--label',k+'='+v])
    return args+[image,*profile['entry_arguments']]

def inspect(cli,identity,req,d,profile,image_ids,image):
    from product_console.security.adapters.osv import strict_json
    rows=strict_json(cli.require(cli.command(['container','inspect',identity]))['out'])
    require(type(rows) is list and len(rows)==1,'INSPECT_SHAPE');item=rows[0];cfg=item['Config'];host=item['HostConfig']
    require(re.fullmatch('[0-9a-f]{64}',item['Id']) and item['Name']=='/'+req['name'] and item['Image'] in image_ids,'RESOURCE_IDENTITY')
    require(cfg['Image'] in (image,'docker.io/'+image) and all(cfg.get('Labels',{}).get(k)==v for k,v in req['labels'].items()),'IMAGE_LABEL_BINDING')
    require(cfg['Entrypoint']==['python3'] and cfg['Cmd']==profile['entry_arguments'] and cfg['User']=='65532:65532' and cfg['WorkingDir']=='/src' and cfg['Tty'] is False,'ENTRY_CONTRACT')
    wanted={'NetworkMode':'none','ReadonlyRootfs':True,'Privileged':False,'Memory':1536*1024*1024,'MemorySwap':1536*1024*1024,
        'NanoCpus':2000000000,'PidsLimit':128,'AutoRemove':False}
    require(all(host.get(k)==v for k,v in wanted.items()) and not host.get('PortBindings') and host['RestartPolicy']['Name']=='no' and host['LogConfig']['Type']=='none','ISOLATION')
    require({x.upper() for x in host.get('CapDrop',[])}=={'ALL'} and any(x.split(':')[0]=='no-new-privileges' for x in host.get('SecurityOpt',[])),'CAPABILITIES')
    env={}
    for row in cfg['Env']:
        k,v=row.split('=',1);require(k not in env,'DUPLICATE_ENV');env[k]=v
    require(all(env.get(k)==v for k,v in profile['environment'].items()) and not any(k.lower() in {'http_proxy','https_proxy','all_proxy','no_proxy'} for k in env),'ENVIRONMENT')
    def normalized(value):
        value=value.replace('\\','/').lower().rstrip('/')
        for prefix in ('/run/desktop/mnt/host/','/host_mnt/'):
            if value.startswith(prefix):value=value[len(prefix):]
        return re.sub('^([a-z]):/',r'\1/',value)
    mounts=item.get('Mounts',[])
    for target,source in (('/src',d/'source'),('/rules',d/'rules')):
        m=[x for x in mounts if x['Destination']==target]
        require(len(m)==1 and m[0]['Type']=='bind' and m[0]['RW'] is False and normalized(m[0]['Source'])==normalized(str(source)),'READONLY_INPUT_MOUNT')
    require(not any(x['Destination'] not in {'/src','/rules','/tmp'} for x in mounts),'EXTRA_MOUNT')
    tmp=host.get('Tmpfs',{}).get('/tmp','').split(',')
    require(all(x in tmp for x in ('nosuid','nodev','noexec','size=268435456','mode=1777')),'TMPFS_BUDGET')
    descriptor=item.get('ImageManifestDescriptor')
    require(descriptor is None or descriptor.get('digest')==image.split('@')[1],'PLATFORM_MANIFEST')
    return item

def execute(binding_sha):
    require(re.fullmatch('[0-9a-f]{64}',binding_sha or '') and sha(ROOT/BIND)==binding_sha,'EXPLICIT_ACTUAL_BINDING_CONFIRMATION')
    bound=read(ROOT/BIND)
    for row in bound['execution_references']:verify(row)
    method=read(verify(bound['method']));profile=read(verify(method['profile']));lock_path=verify(method['input_lock']);lock=read(lock_path)
    require(method['id']=='d46-offline-a1/0.1.0-rc1' and method['proposed_budget']['A1_containers_max']==1 and method['proposed_budget']['A2_runs_max']==0,'ONLY_A1_SCOPE')
    require(shutil.disk_usage(ROOT).free>=512*1024*1024,'EVIDENCE_DISK_RESERVE_512MIB')
    # The ledger is an admission lock. A crash after intent consumes the one
    # proposed attempt; no silent retry and no overwrite of old failures.
    ledger=ROOT/'runtime/d46/acceptance-intent.json'
    require(not ledger.exists(),'A1_ATTEMPT_ALREADY_RECORDED')
    run_id='a1-'+uuid.uuid4().hex;d=ROOT/'runtime/d46/acceptance'/run_id;d.mkdir(parents=True)
    save(ledger,{'schema':'d46-A1-intent/v1','binding_sha256':binding_sha,'run_id':run_id,'actual_user_authorization_required':True,'created_at_epoch':time.time()})
    save(d/'binding.json',bound);save(d/'method.json',method);save(d/'input-lock.json',lock)
    for target,row in [('source/offline_a1_inner.py',method['inner_driver']),('source/metachecks.yaml',method['metachecks'])]:save(d/target,verify(row).read_bytes())
    save(d/'source/input-lock.json',lock_path.read_bytes())
    for row in lock['configs']:save(d/'rules'/row['name'],verify(row).read_bytes())
    from product_console.security.docker_cli import DockerCommands
    from product_console.security.semgrep_tool import IMAGE,KNOWN_DOCKER_IDS,validate_image
    from product_console.security import semgrep_container
    require(IMAGE==method['engine_image'],'FIXED_ENGINE_IMAGE')
    workspace=hashlib.sha256(str(ROOT.resolve()).casefold().encode()).hexdigest()
    req={'name':'security-a1-'+run_id,'labels':{'security.workspace':workspace,'security.task':run_id,'security.profile':profile['id'],'security.method':binding_sha}}
    save(d/'request.json',req);cli=DockerCommands(ROOT,d);cid=None;intent=False;released=False;exit_observed=False;run=None;inner=None;error=None
    try:
        image=validate_image(cli.require(cli.command(['image','inspect',IMAGE]))['out']);save(d/'image.json',image)
        for original in method['prior_diagnostic_containers']:
            require(semgrep_container.absent(cli,original),'PRIOR_DIAGNOSTIC_RESOURCE_PRESENT')
        listed=cli.require(cli.command(['container','ls','--all','--no-trunc','--filter','label=security.workspace='+workspace,'--format','{{json .}}']))['out']
        names=[json.loads(row).get('Names','') for row in listed.decode().splitlines() if row.strip()]
        require(not any(name.startswith(('security-sast-','security-a1-')) for name in names),'WORKSPACE_ENGINE_NOT_QUIESCENT')
        args=arguments(req,d,profile,IMAGE);save(d/'invocation.json',{'arguments':args});intent=True
        cid=cli.require(cli.command(args))['out'].decode('ascii').strip()
        item=inspect(cli,cid,req,d,profile,KNOWN_DOCKER_IDS,IMAGE);save(d/'container-created.json',item)
        run=cli.command(['container','start','--attach',cid],timeout=300,stdout_limit=32*1024*1024,stderr_limit=4*1024*1024)
        save(d/'stdout.json',run['out']);save(d/'stderr.log',run['err'])
        item=inspect(cli,cid,req,d,profile,KNOWN_DOCKER_IDS,IMAGE);save(d/'container-exited.json',item)
        exit_observed=item['State'].get('Running') is False and item['State'].get('Status') in {'exited','dead'}
        require(exit_observed and run['capture_complete'] and not run['output_truncated'] and run['helper_exit_confirmed'],'CAPTURE_OR_EXIT_UNCONFIRMED')
        from product_console.security.adapters.osv import strict_json
        inner=strict_json(run['out']);save(d/'inner-observation.json',inner)
        if 'native_original' in inner:
            native=inner['native_original']
            for name,key in (('native-stdout.json','stdout'),('native-stderr.log','stderr')):
                raw=base64.b64decode(native[key+'_base64'],validate=True);require(hashlib.sha256(raw).hexdigest()==native[key+'_sha256'],'NATIVE_ORIGINAL_HASH');save(d/name,raw)
            save(d/'normalized-metachecks.yaml',base64.b64decode(inner['normalized_metachecks_base64'],validate=True))
    except Exception as exc:
        error=type(exc).__name__+':'+str(exc);save(d/'failure.log',traceback.format_exc().encode())
    finally:
        if intent:
            try:
                item=inspect(cli,cid or req['name'],req,d,profile,KNOWN_DOCKER_IDS,IMAGE);cid=item['Id']
                if item['State'].get('Running'):
                    cli.require(cli.command(['container','stop','--time','5',cid],timeout=15));item=inspect(cli,cid,req,d,profile,KNOWN_DOCKER_IDS,IMAGE)
                exit_observed=item['State'].get('Running') is False and item['State'].get('Status') in {'created','exited','dead'}
                require(exit_observed,'ORIGINAL_RESOURCE_ACTIVE');cli.require(cli.command(['container','rm',cid]));released=semgrep_container.absent(cli,cid) and not cli.unknown
            except Exception as exc:error=(error+'; ' if error else '')+type(exc).__name__+':'+str(exc)
        save(d/'management-index.json',{'commands':cli.index,'unknown_helper':cli.unknown})
        save(d/'cleanup.json',{'container_id':cid,'create_intent':intent,'original_exit_observed':exit_observed,'removed_and_absent':released,'unknown_helper':cli.unknown,'evidence_deleted':False})
    passed=not error and released and run is not None and run['exit_code']==0 and inner is not None and inner.get('passed') is True and inner.get('core_invocations')==1 and inner.get('rule_count')==13 and inner.get('metacheck_count')==6
    result={'schema':'d46-A1-only-result/v1','binding_sha256':binding_sha,'passed':bool(passed),'container_attempts':1 if intent else 0,
        'core_invocations_observed':inner.get('core_invocations') if inner else None,'error':error,'released':released,'A2_executed':False,'target_starts':0}
    save(d/'result.json',result);print(json.dumps(result,ensure_ascii=False));return 0 if passed else 2

def main():
    p=argparse.ArgumentParser();p.add_argument('--execute',action='store_true');p.add_argument('--confirm-binding-sha256');a=p.parse_args()
    if not a.execute:
        print('Plan only. No Docker/engine/service is invoked. Actual user confirmation is required before --execute.');return 0
    return execute(a.confirm_binding_sha256)

if __name__=='__main__':sys.exit(main())
