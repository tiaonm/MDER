# 固定单次普通响应采集profile；目标可写临时层与只读材料分析容器保证不同，不混写隔离口径。
"""Fixed ordinary-response collection profile; imports and GET catalog have no effects."""
from pathlib import Path
from workspace_layout import working_path
import re
from . import contracts as c
from .http_versions import ORIGIN

PROFILE='juice-shop-local-get/v3'
APP_VERSION='20.3.0'
NODE_VERSION='22.23.4'
MAX_BODY=8*1024*1024
MAX_HEADERS=64*1024
DEADLINE=180
FILES=('product_console/security/capture_profile.py','product_console/security/capture_store.py',
       'product_console/security/capture_revisions.py',
       'product_console/security/capture_worker.mjs',
       'product_console/security/http_collector.py','product_console/security/capture_tasks.py',
       'product_console/security/capture_routes.py','product_console/security/http_contracts.py',
       'product_console/security/http_tasks.py','product_console/security/docker_cli.py',
       'rules/http-revisions/juice-shop-20.3.0-csp-presence-r1/manifest.json',
       'rules/http-revisions/juice-shop-20.3.0-csp-presence-r1/server.js',
       'rules/http-revisions/juice-shop-20.3.0-csp-presence-r1/expectation.json')
NETWORK_OPTIONS={'com.docker.network.bridge.enable_ip_masquerade':'false',
                 'com.docker.network.bridge.enable_icc':'false',
                 'com.docker.network.bridge.host_binding_ipv4':'127.0.0.1'}
VERSION_SCRIPT="process.stdout.write(JSON.stringify({node:process.version.slice(1),application:JSON.parse(require('fs').readFileSync('/app/package.json','utf8')).version,uid:process.getuid()}))"
READY_SCRIPT="const s=require('net').createConnection({host:'127.0.0.1',port:13080});s.setTimeout(300);s.on('connect',()=>{s.destroy();process.stdout.write('true')});s.on('error',()=>{s.destroy();process.stdout.write('false')});s.on('timeout',()=>{s.destroy();process.stdout.write('false')})"


# 声明既定方法／限额并绑定实际实现成员摘要；读policy不启动服务，注释变化同样改变身份。
def policy(root):
    value={'schema':'security-http-capture-profile/v1','profile':PROFILE,'application':'Juice Shop',
        'application_version':APP_VERSION,'node_version':NODE_VERSION,'origin':ORIGIN,
        'method':'GET','path':'/','get_budget':1,'follow_redirects':False,'load_assets':False,
        'readiness':'TCP only, at most 240 attempts within 120 seconds',
        'deadline_seconds':DEADLINE,'response_body_limit':MAX_BODY,'response_headers_limit':MAX_HEADERS,
        'preservation':'header projection and parsed original digests, never original body/Cookie/CSP values',
        'deployment':'internal bridge, NO published host port, ephemeral writable layer, no host mounts',
        'transport':'static collector via managed Docker exec; GET loopback13080 in owned target container namespace, not Windows loopback',
        'cleanup':'ordinary TERM, observe stopped container, remove owned container and empty owned network',
        'files':[{'path':p,'sha256':c.digest(working_path(root,p).read_bytes())} for p in FILES]}
    return {**value,'sha256':c.digest(c.encoded(value))}


def network_name(request):return 'security-capture-'+request['id']
def container_name(request):return 'security-juice-'+request['id']
def labels(request):return {'security.capture.task':request['id'],'security.capture.request':c.digest(c.encoded(request))}


# 生成自有internal桥网络及任务标签，不开启宿主端口或公网路由。
def network_args(request):
    args=['network','create','--driver=bridge','--internal']
    for key,value in NETWORK_OPTIONS.items():args+=['--opt',key+'='+value]
    for key,value in labels(request).items():args+=['--label',key+'='+value]
    return args+[network_name(request)]


# 核实际网络配置和请求标签，已知daemon默认值有限兼容；有旧身份时还核Created世代。
def validate_network(item,request,identity=None):
    options=item.get('Options') or {}
    # Docker 29 reports these normalized defaults even when not supplied.
    known={**NETWORK_OPTIONS,'com.docker.network.enable_ipv4':'true','com.docker.network.enable_ipv6':'false'}
    if (not re.fullmatch(r'[0-9a-f]{64}',item.get('Id','')) or item.get('Name')!=network_name(request)
            or item.get('Driver')!='bridge' or item.get('Scope')!='local' or item.get('Internal') is not True
            or item.get('EnableIPv6') is not False or item.get('Ingress') is not False
            or any(options.get(k)!=v for k,v in NETWORK_OPTIONS.items())
            or any(k not in known or known[k]!=v for k,v in options.items())
            or any((item.get('Labels') or {}).get(k)!=v for k,v in labels(request).items())):
        raise ValueError('CAPTURE_NETWORK_IDENTITY_OR_ISOLATION')
    if identity and (identity['id']!=item['Id'] or identity['created']!=item['Created']):
        raise ValueError('CAPTURE_NETWORK_GENERATION_CHANGED')
    return item


# 生成非root目标容器及固定资源／日志上限，临时可写层是明确既有profile而非只读根。
def container_args(request,network):
    args=['create','--pull=never','--platform=linux/amd64','--name='+container_name(request),
        '--network='+network['id'],
        '--user=65532:65532','--cap-drop=ALL','--security-opt=no-new-privileges',
        '--pids-limit=128','--cpus=2','--memory=2g','--memory-swap=2g','--restart=no',
        '--no-healthcheck','--log-driver=local','--log-opt=max-size=5m','--log-opt=max-file=1','--log-opt=compress=false',
        '--workdir=/app','--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=134217728,mode=1777',
        '--env=HOME=/tmp','--env=NODE_ENV=production','--env=PORT=13080','--entrypoint=node']
    for key,value in labels(request).items():args+=['--label',key+'='+value]
    return args+[request['target_image_id'],'build/app.js']


# 核请求镜像／命令、唯一自有网络、权限／限额／挂载及禁止代理环境；停止后网络ID空值仅限登记分支。
def validate_container(item,request,network,identity=None):
    cfg,host=item['Config'],item['HostConfig']
    if (not re.fullmatch(r'[0-9a-f]{64}',item.get('Id','')) or item.get('Name')!='/'+container_name(request)
        or item.get('Image')!=request['target_image_id'] or cfg.get('Image')!=request['target_image_id']
        or cfg.get('Entrypoint')!=['node'] or cfg.get('Cmd')!=['build/app.js'] or cfg.get('User')!='65532:65532'
        or cfg.get('WorkingDir')!='/app' or cfg.get('Tty') is not False or cfg.get('OpenStdin') is not False
        or cfg.get('Healthcheck',{}).get('Test') not in (['NONE'],None)
        or any((cfg.get('Labels') or {}).get(k)!=v for k,v in labels(request).items())
        or host.get('NetworkMode') not in (network['id'],network_name(request))
        or host.get('PortBindings')
        or host.get('ReadonlyRootfs') is not False or host.get('Privileged') is not False
        or host.get('AutoRemove') is not False or host.get('RestartPolicy',{}).get('Name')!='no'
        or host.get('Memory')!=2*1024**3 or host.get('MemorySwap')!=2*1024**3
        or host.get('NanoCpus')!=2000000000 or host.get('PidsLimit')!=128
        or {s.upper() for s in host.get('CapDrop',[])}!={'ALL'} or host.get('CapAdd')
        or host.get('Binds') or host.get('Devices') or host.get('PidMode') or host.get('IpcMode')=='host'
        or not any(s.split(':')[0]=='no-new-privileges' for s in host.get('SecurityOpt',[]))
        or host.get('LogConfig')!={'Type':'local','Config':{'max-size':'5m','max-file':'1','compress':'false'}}
        or any(m.get('Type')!='tmpfs' or m.get('Destination')!='/tmp' for m in item.get('Mounts',[]))):
        raise ValueError('CAPTURE_CONTAINER_IDENTITY_OR_ISOLATION')
    networks=item.get('NetworkSettings',{}).get('Networks') or {}
    if (len(networks)!=1 or next(iter(networks)) not in {network['id'],network_name(request)}
        or (next(iter(networks.values())).get('NetworkID')!=network['id']
            and not (item.get('State',{}).get('Running') is False
                     and next(iter(networks.values())).get('NetworkID')==''))):
        raise ValueError('CAPTURE_UNEXPECTED_NETWORK')
    flags=host.get('Tmpfs',{}).get('/tmp','').split(',')
    if not all(x in flags for x in ('nosuid','nodev','noexec','size=134217728')):
        raise ValueError('CAPTURE_TMPFS')
    env={}
    for row in cfg.get('Env',[]):
        key,value=row.split('=',1)
        if key in env:raise ValueError('CAPTURE_DUPLICATE_ENV')
        env[key]=value
    if (env.get('HOME')!='/tmp' or env.get('NODE_ENV')!='production' or env.get('PORT')!='13080'
            or any(k.casefold() in {'http_proxy','https_proxy','all_proxy','no_proxy','node_options','node_config'} for k in env)):
        raise ValueError('CAPTURE_UNEXPECTED_ENV')
    if identity and (identity['id']!=item['Id'] or identity['created']!=item['Created']):
        raise ValueError('CAPTURE_CONTAINER_GENERATION_CHANGED')
    return item
