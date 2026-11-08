# 原生分析容器生命周期：配置核对、管理helper、采集与退出移除事实分别留存，不运行被测源码。
"""One exact native container, verified isolation, bounded helpers, durable cleanup."""
from pathlib import Path
import json
import re
import psutil
from ..local_projects import save_new, ordinary
from . import contracts as c
from .docker_cli import DockerCommands
from .native_tool import IMAGE, PROFILE
from .semgrep_container import absent


def worker_path(request):
    """只接受M批准profile里的准确入口；客户请求不能提供任意容器内脚本。"""
    spec = request['specification']
    revision = spec.get('engine_revision')
    if revision is None:
        if spec.get('rule_pack', '').startswith('e-development-'):
            raise ValueError('NATIVE_EXPLICIT_REVISION_REQUIRED')
        return '/opt/project/security_engine/rules/worker.py'
    from .native_candidate import profile
    try:
        selected = profile(revision)
    except ValueError:
        raise ValueError('NATIVE_WORKER_NOT_REGISTERED') from None
    if spec.get('rule_pack') != selected.pack or spec.get('worker_path') != selected.worker:
        raise ValueError('NATIVE_WORKER_NOT_REGISTERED')
    return '/opt/project/' + selected.worker


def labels(request):
    return {'security.task': request['id'], 'security.workspace': request['workspace'],
            'security.request': c.digest(c.encoded(request)), 'security.profile': PROFILE}


# 生成固定无网络、只读挂载和限额的容器参数；配置声明随后仍须inspect核真。
def arguments(request, directory, composition):
    directory, composition = Path(directory), Path(composition)
    args = ['create', '--pull=never', '--platform=linux/amd64', '--name=security-native-' + request['id'],
        '--network=none', '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges',
        '--pids-limit=64', '--cpus=2', '--memory=1g', '--memory-swap=1g', '--user=10001:10001',
        '--restart=no', '--no-healthcheck', '--log-driver=none', '--workdir=/tmp',
        '--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=67108864,mode=1777',
        '--mount', f'type=bind,source={composition},target=/opt/project,readonly',
        '--mount', f'type=bind,source={directory / "job"},target=/job,readonly',
        '--mount', f'type=bind,source={directory / "control"},target=/control,readonly',
        '--env=NATIVE_COMPOSITION_SHA256=' + request['specification']['composition_sha256'],
        '--env=PYTHONHASHSEED=0', '--entrypoint=python']
    for k, v in labels(request).items(): args += ['--label', k + '=' + v]
    return args + [IMAGE, '-I', '-S', '-B', '-X', 'utf8', worker_path(request)]


def normalize(value):
    value = str(value).replace('\\', '/').lower().rstrip('/')
    for prefix in ('/run/desktop/mnt/host/', '/host_mnt/'):
        if value.startswith(prefix): value = value[len(prefix):]
    return re.sub(r'^([a-z]):/', r'\1/', value)


# 核实际ID、请求标签、镜像、命令、权限、限额及挂载集合，不将管理回执称独立宿主OS证明。
def inspect_container(cli, ref, request, directory, composition):
    item, = json.loads(cli.require(cli.command(['container', 'inspect', ref]))['out'])
    cfg, host = item['Config'], item['HostConfig']
    if (not re.fullmatch('[0-9a-f]{64}', item['Id']) or item['Image'] != IMAGE
        or item['Name'] != '/security-native-' + request['id'] or cfg['Image'] != IMAGE
        or any(cfg.get('Labels', {}).get(k) != v for k, v in labels(request).items())
        or cfg['Entrypoint'] != ['python'] or cfg['Cmd'] != ['-I', '-S', '-B', '-X', 'utf8', worker_path(request)]
        or cfg['User'] != '10001:10001' or cfg['Tty'] is not False or cfg['WorkingDir'] != '/tmp'
        or host['NetworkMode'] != 'none' or host['ReadonlyRootfs'] is not True or host['Privileged'] is not False
        or host['Memory'] != 1073741824 or host['MemorySwap'] != 1073741824 or host['NanoCpus'] != 2000000000
        or host['PidsLimit'] != 64 or host['AutoRemove'] is not False or host['PortBindings']
        or host['RestartPolicy']['Name'] != 'no' or set(host['CapDrop']) != {'ALL'}
        or not any(x.split(':')[0] == 'no-new-privileges' for x in host['SecurityOpt'])
        or host['LogConfig']['Type'] != 'none'):
        raise ValueError('NATIVE_CONTAINER_BINDING')
    env = dict(x.split('=', 1) for x in cfg['Env'])
    if env.get('NATIVE_COMPOSITION_SHA256') != request['specification']['composition_sha256'] or any(k.lower() in ('http_proxy', 'https_proxy', 'all_proxy') for k in env): raise ValueError('NATIVE_ENVIRONMENT')
    expected = {'/opt/project': composition, '/job': Path(directory) / 'job', '/control': Path(directory) / 'control'}
    mounts = [m for m in item['Mounts'] if m['Type'] == 'bind']
    if len(mounts) != 3 or any(m['Destination'] not in expected or m['RW'] is not False or normalize(m['Source']) != normalize(expected[m['Destination']]) for m in mounts): raise ValueError('NATIVE_READONLY_MOUNTS')
    if any(m['Destination'] not in set(expected) | {'/tmp'} for m in item['Mounts']): raise ValueError('NATIVE_EXTRA_MOUNT')
    if not {'nosuid', 'nodev', 'noexec'} <= set(host['Tmpfs'].get('/tmp', '').split(',')): raise ValueError('NATIVE_TMPFS')
    return item


# 先记内存条件与创建意图，再核实际容器并采集输出；取消锁存与实际运行观察分开。
# finally核自有资源已停才普通移除并复查缺席；创建或helper责任未知时不释放，原结果与失败材料保留。
def execute(root, directory, composition, request, *, cancel, progress=None):
    """Return only after exact exit/removal evidence, including failures/cancel."""
    directory = Path(directory)
    cli = DockerCommands(root, directory, request['specification']['docker_sha256'])
    identity, intent, ended, removed = None, False, False, False
    exit_code, error, stop, raw = None, None, None, None
    def state(**changes):
        if progress: progress(**changes)
    try:
        free = psutil.virtual_memory().available
        save_new(directory / 'memory-preflight.json', c.encoded({'available_bytes': free, 'minimum_bytes': 4294967296}))
        if free < 4294967296: raise ValueError('WINDOWS_MEMORY_BELOW_4GIB')
        if cancel.is_set(): stop = 'cancelled'
        else:
            cli.require(cli.command(['image', 'inspect', IMAGE]))
            intent = True
            state(launch_intent=True, status='creating')
            result = cli.require(cli.command(arguments(request, directory, composition)))
            cid = result['out'].decode('ascii').strip()
            item = inspect_container(cli, cid, request, directory, composition)
            identity = {'id': item['Id'], 'image_id': item['Image'], 'name': item['Name'], 'labels': labels(request)}
            state(container=identity, status='container_created')
            running_seen = [False]
            def tick():
                if not running_seen[0]:
                    current = inspect_container(cli,cid,request,directory,composition)
                    if current['State']['Running']:
                        running_seen[0]=True
                        state(status='running',running_observed=True)
            def interrupt(reason):
                nonlocal stop
                stop = reason
                state(status='stopping', stop_reason=reason)
                save_new(directory / 'control/cancel', b'cancel\n')
                inspect_container(cli, cid, request, directory, composition)
                cli.require(cli.command(['container', 'stop', '--time', '5', cid], timeout=15))
            raw = cli.command(['container', 'start', '--attach', cid], timeout=1200,
                stdout_limit=32*1024*1024, stderr_limit=4*1024*1024, cancel=cancel, interrupt=interrupt,tick=tick)
            stop = stop or raw['interrupted']
            save_new(directory / 'stdout.json', raw['out']); save_new(directory / 'stderr.log', raw['err'])
            item = inspect_container(cli, cid, request, directory, composition)
            ended = item['State']['Running'] is False and item['State']['Status'] in ('exited', 'dead')
            exit_code = item['State']['ExitCode']
            if item['State'].get('OOMKilled'): raise ValueError('NATIVE_MEMORY_LIMIT')
            if not ended or not raw['capture_complete'] or raw['output_truncated'] or not raw['helper_exit_confirmed'] or raw['error']: raise ValueError('NATIVE_CAPTURE_OR_EXIT')
            if not stop and (raw['exit_code'] != 0 or exit_code != 0): raise ValueError('NATIVE_WORKER_EXIT_' + str(exit_code))
    except Exception as exc:
        error = type(exc).__name__ + ':' + str(exc)[:300]
    finally:
        try:
            if intent:
                item = inspect_container(cli, identity['id'] if identity else 'security-native-' + request['id'], request, directory, composition)
                if identity is None:
                    identity = {'id': item['Id'], 'image_id': item['Image'], 'name': item['Name'], 'labels': labels(request)}
                    state(container=identity)
                if item['State']['Running']:
                    cli.require(cli.command(['container', 'stop', '--time', '5', identity['id']], timeout=15))
                    item = inspect_container(cli, identity['id'], request, directory, composition)
                ended = item['State']['Running'] is False and item['State']['Status'] in ('created', 'exited', 'dead')
                if not ended: raise ValueError('NATIVE_STILL_ACTIVE')
                cli.require(cli.command(['container', 'rm', identity['id']]))
                removed = absent(cli, identity['id'])
            released = (not intent or ended and removed) and not cli.unknown
        except Exception as exc:
            released = False
            error = error or type(exc).__name__ + ':' + str(exc)[:200]
        receipt = {'schema': 'security-native-container-receipt/v1', 'task_id': request['id'],
            'request_sha256': c.digest(c.encoded(request)), 'container': identity, 'create_intent': intent,
            'container_exit_observed': ended, 'container_removed': removed, 'helpers_exit_confirmed': not cli.unknown,
            'exit_confirmed': released, 'cleanup_state': 'released_evidence_retained' if released else 'unknown',
            'exit_code': exit_code, 'error': error, 'stop_reason': stop,
            'capture_complete': bool(raw and raw['capture_complete']), 'evidence_deleted': False}
        save_new(directory / 'management-index.json', c.encoded({'commands': cli.index, 'unknown_helper': cli.unknown}))
        save_new(directory / 'container-receipt.json', c.encoded(receipt))
    return receipt
