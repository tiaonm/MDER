"""D134独立源码工程执行；不登记平台项目、不使用保留标签，也不输出准确率。"""
from __future__ import annotations

from contextlib import contextmanager
import json
import msvcrt
from pathlib import Path
import re
import shutil
import sys
import threading
import time
import uuid
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests', 'tests/verification'):
    sys.path.insert(0, str(ROOT / part))

import psutil
from engine_protocol.rules import RuleJob, digest
from engine_protocol.project import unbundle, validate_bound
from product_console.local_projects import ordinary, save_new
from product_console.security import contracts as c, native_container
from product_console.security.adapters.osv import strict_json
from product_console.security.docker_cli import DockerCommands
from product_console.security.native_adapter import NativeAdapter, validate_raw
from product_console.security.native_candidate import load
from product_console.security.native_tool import IMAGE, PROFILE
from verification.d126.native import abi as read_existing_abi

HOME = ROOT / 'runtime/d134'
WORKSPACE = '5f32a1881c97b9a2c8bde43261c948ac6419941cceb60df9f9c29a6ebf85dff0'
REVISION = 'e0012-i3'
BUDGET = {'docker_commands_maximum': 80, 'cleanup_reserve': 40,
          'wall_seconds_maximum': 3600, 'host_minimum_bytes': 4294967296,
          'C_reserve_bytes': 2147483648, 'D_reserve_bytes': 2147483648,
          'file_deadline_ms': 5000}
OLD_DOCKER_AUDIT = 1441
_SHA_FIELDS = ('composition_sha256', 'rule_pack_sha256', 'model_pack_sha256')
_CLEANUP = (('container', 'inspect'), ('container', 'stop'), ('container', 'rm'), ('container', 'ls'))


def require(okay, code):
    if not okay:
        raise ValueError('D134_' + code)


def put(path, value):
    save_new(Path(path), value if type(value) is bytes else c.encoded(value))


def read(path, maximum=32 * 1024 * 1024):
    path = ordinary(Path(path))
    require(path.is_file() and path.stat().st_size <= maximum, 'FILE_LIMIT')
    with path.open('rb') as stream:
        body = stream.read(maximum + 1)
    require(len(body) <= maximum, 'FILE_LIMIT')
    return body


def ref(path):
    path = Path(path)
    body = read(path)
    return {'path': path.resolve().relative_to(ROOT.resolve()).as_posix(),
            'bytes': len(body), 'sha256': c.digest(body)}


def referenced(row, maximum=2 * 1024 * 1024):
    c.fields(row, {'path', 'bytes', 'sha256'})
    relative = c.relative_path(row['path'])
    require(type(row['bytes']) is int and 0 <= row['bytes'] <= maximum, 'REFERENCE_SIZE')
    c.sha(row['sha256'])
    path = ordinary(ROOT / relative)
    require(path.resolve().is_relative_to(ROOT.resolve()), 'REFERENCE_ROOT')
    body = read(path, maximum)
    require(len(body) == row['bytes'] and c.digest(body) == row['sha256'], 'REFERENCE_CHANGED')
    return body


def validate_scope(scope):
    """只消费执行范围，不读取M的私有用例/预期；规范字节比较拒绝bool冒充整数。"""
    require(type(scope) is dict and scope.get('schema') == 'd134-independent-scope/1', 'SCOPE_SCHEMA')
    require(scope.get('primary_revision') == REVISION and scope.get('workspace') == WORKSPACE,
            'SCOPE_METHOD_OR_WORKSPACE')
    require(c.encoded(scope.get('budget')) == c.encoded(BUDGET), 'BUDGET_CHANGED')
    projects = scope.get('projects')
    require(type(projects) is list and len(projects) == 2, 'TWO_PROJECTS_REQUIRED')
    names = set()
    for project in projects:
        name = project.get('name') if type(project) is dict else None
        require(type(name) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,79}', name)
                and name.casefold() not in names and name not in ('.', '..'), 'PROJECT_NAME')
        names.add(name.casefold())
        rows = project.get('files')
        require(type(rows) is list and 1 <= len(rows) <= 32, 'PROJECT_FILES')
        selected, total = set(), 0
        for row in rows:
            c.fields(row, {'path', 'bytes', 'sha256', 'language', 'source_ref'})
            path = c.relative_path(row['path'])
            require(path.casefold() not in selected and type(row['bytes']) is int
                    and 0 <= row['bytes'] <= 2 * 1024 * 1024, 'SOURCE_IDENTITY')
            language = 'python' if path.lower().endswith('.py') else 'javascript' if path.lower().endswith(('.js', '.mjs', '.cjs')) else None
            require(language is not None and row['language'] == language, 'SOURCE_LANGUAGE')
            c.sha(row['sha256']); c.fields(row['source_ref'], {'path', 'bytes', 'sha256'})
            require(c.encoded({k: row[k] for k in ('bytes', 'sha256')}) ==
                    c.encoded({k: row['source_ref'][k] for k in ('bytes', 'sha256')}), 'SOURCE_REFERENCE_IDENTITY')
            c.relative_path(row['source_ref']['path'])
            total += row['bytes']; selected.add(path.casefold())
        require(total <= 1024 * 1024, 'PROJECT_SOURCE_SIZE')
    c.fields(scope.get('method_ref'), {'path', 'bytes', 'sha256'})
    return scope


def checked_method(scope):
    raw = referenced(scope['method_ref'])
    install, composition, rules, models = load(ROOT, scope['primary_revision'])
    require(c.encoded(strict_json(raw)) == c.encoded(install), 'METHOD_REFERENCE_CHANGED')
    require(install['admission'] == 'engineering_only' and WORKSPACE in install['engineering_workspaces']
            and install['production_admission'] is False and install['image_id'] == IMAGE, 'ENGINEERING_ADMISSION')
    return install, composition, rules, models


def prepare_job(directory, project, scope, install, rules):
    """按原RuleJob构建独立来源，不调用旧15模型构造器，更不伪造平台committed。"""
    validate_scope(scope)
    require(project in scope['projects'], 'PROJECT_NOT_IN_SCOPE')
    require(install['revision'] == REVISION and WORKSPACE in install['engineering_workspaces'], 'JOB_METHOD')
    require(c.digest(c.encoded(rules)) == install['rule_pack_sha256'], 'RULE_PACK_CHANGED')
    rows, source = [], {}
    for entry in sorted(project['files'], key=lambda row: row['path']):
        body = referenced(entry['source_ref'])
        require(len(body) == entry['bytes'] and c.digest(body) == entry['sha256'], 'SOURCE_CHANGED')
        source[entry['path']] = body
        rows.append({k: entry[k] for k in ('path', 'bytes', 'sha256', 'language')})
    inventory = [{k: row[k] for k in ('path', 'bytes', 'sha256')} for row in rows]
    source_sha, scope_sha = digest(inventory), digest(scope)
    snapshot = 'd134-source-' + source_sha[:32]
    project_id = str(uuid.uuid5(uuid.NAMESPACE_URL, WORKSPACE + ':' + project['name'] + ':' + source_sha))
    task_id = 'st-' + uuid.uuid4().hex
    selected = sorted(row['id'] for row in rules['rules'])
    spec = {k: install[k] for k in ('composition_sha256', 'composition_path', 'rule_pack_sha256',
        'model_pack_sha256', 'image_id', 'docker_sha256', 'worker_path')}
    spec.update(schema='security-native-specification/v1', engine='native-sast', engine_revision=REVISION,
        rule_pack=install['rule_pack'], adapter_version=install['adapter_version'], project_id=project_id,
        inputs=rows, project_inventory=inventory, project_source_sha256=source_sha, selected_rules=selected,
        container_profile=PROFILE, excluded_count=0, unsupported_file_count=0,
        source_execution=False, security_confirmation=False,
        gaps=['仅分析本scope列出的支持源码；非平台导入，静态候选与未知不证明项目安全。'])
    job = {'schema': 'se.rule_job/1', 'task_id': task_id, 'workspace': WORKSPACE,
        'snapshot_id': snapshot, 'project_id': project_id, 'files': rows,
        'selected_rules': selected, 'source_execution': False, **{k: spec[k] for k in _SHA_FIELDS}}
    RuleJob.parse(job)
    request = {'schema': 'd134-native-evaluation-request/1', 'id': task_id, 'workspace': WORKSPACE,
        'snapshot': {'id': snapshot, 'project_id': project_id}, 'specification': spec,
        'plan_sha256': scope_sha, 'scope_sha256': scope_sha,
        'source_identity_kind': 'non_platform_source_identity', 'platform_registered': False}
    directory = ordinary(Path(directory)); directory.mkdir(parents=True, exist_ok=False)
    (directory / 'job/source').mkdir(parents=True); (directory / 'control').mkdir()
    for name, body in source.items():
        put(directory / 'job/source' / c.relative_path(name), body)
    put(directory / 'job/job.json', job)
    put(directory / 'job/inventory.json', {'schema': 'se.project_inventory/1', 'workspace': WORKSPACE,
        'snapshot_id': snapshot, 'project_id': project_id, 'source_sha256': source_sha, 'files': inventory})
    put(directory / 'request.json', request)
    put(directory / 'source-provenance.json', {'schema': 'd134-source-provenance/1',
        'project_name': project['name'], 'scope_sha256': scope_sha, 'files': project['files'],
        'non_platform_source_identity': True, 'platform_registered': False})
    put(directory / 'project-signature.json', project_signature(project, scope, install))
    return request, job


def project_signature(project, scope, install):
    """按本项目原字节/方法核复用；其他项目的资源中断不要求已完成项目重跑。"""
    return {'schema': 'd134-project-execution-identity/1', 'name': project['name'],
            'workspace': scope['workspace'], 'revision': scope['primary_revision'],
            'inputs': sorted(({k: row[k] for k in ('path', 'bytes', 'sha256', 'language')}
                             for row in project['files']), key=lambda row: row['path']),
            'method_sha256': digest(install), 'runner_sha256': c.digest(Path(__file__).read_bytes()),
            'source_execution': False, 'model_calls': 0}


def docker_count():
    """计全部D134运行/项目的先行管理意图，不只看最终索引，也不继承旧计数器漏扫。"""
    intents = list(HOME.glob('run-*/**/management/*.intent.json'))
    for path in intents:
        ordinary(path)
    return len(intents)


def gate(scope):
    budget = scope['budget']
    memory = psutil.virtual_memory().available
    c_free, d_free, used = shutil.disk_usage(ROOT).free, shutil.disk_usage('D:/').free, docker_count()
    state = 'blocked_resource' if memory < budget['host_minimum_bytes'] else (
        'blocked_disk_C' if c_free < budget['C_reserve_bytes'] else
        'blocked_disk_D' if d_free < budget['D_reserve_bytes'] else
        'blocked_budget' if used >= budget['docker_commands_maximum'] - budget['cleanup_reserve'] else 'ready')
    return {'state': state, 'available_memory_bytes': memory, 'C_free_bytes': c_free,
            'D_free_bytes': d_free, 'Docker_used_D134': used, 'budget': dict(budget)}


class Meter:
    def __init__(self, scope):
        self.budget = dict(scope['budget'])
        self.deadline = time.monotonic() + self.budget['wall_seconds_maximum']
        self.cleanup_only = False

    def check(self, args):
        args = list(args)
        cleanup = tuple(args[:2]) in _CLEANUP
        allowed = cleanup or tuple(args[:2]) in (('image', 'inspect'), ('container', 'start')) or args[:1] in (['info'], ['create'])
        require(allowed, 'DOCKER_OPERATION_NOT_ALLOWED')
        if args[:1] == ['create']:
            require('--pull=never' in args, 'IMPLICIT_PULL_FORBIDDEN')
        used = docker_count()
        require(used < self.budget['docker_commands_maximum'], 'DOCKER_HARD_LIMIT')
        if not cleanup:
            require(not self.cleanup_only, 'ONLY_CLEANUP_REMAINS')
            if used >= self.budget['docker_commands_maximum'] - self.budget['cleanup_reserve']:
                self.cleanup_only = True
                raise ValueError('D134_DOCKER_CLEANUP_RESERVE')
            if time.monotonic() >= self.deadline:
                self.cleanup_only = True
                raise ValueError('D134_WALL_DEADLINE')

    def cli_class(self):
        meter = self
        class CountedDocker(DockerCommands):
            def __init__(self, root, directory, *args, **kwargs):
                require(Path(root).resolve() == ROOT.resolve() and
                        Path(directory).resolve().is_relative_to(HOME.resolve()), 'CLI_OUTPUT_BOUNDARY')
                parts = Path(directory).resolve().relative_to(HOME.resolve()).parts
                require(parts and re.fullmatch(r'run-[A-Za-z0-9-]+', parts[0]), 'CLI_METERED_RUN_BOUNDARY')
                super().__init__(root, directory, *args, **kwargs)

            def command(self, args, **kwargs):
                meter.check(args)
                cleanup = tuple(list(args)[:2]) in _CLEANUP
                if not cleanup:
                    old_tick = kwargs.get('tick')
                    def tick():
                        meter.check(args)
                        if old_tick:
                            old_tick()
                    kwargs['tick'] = tick
                    kwargs['timeout'] = min(kwargs.get('timeout', 25), max(0.1, meter.deadline - time.monotonic()))
                return super().command(args, **kwargs)
        return CountedDocker


@contextmanager
def execution_lock():
    HOME.mkdir(parents=True, exist_ok=True)
    with (HOME / 'execution.lock').open('a+b') as stream:
        if not stream.tell():
            stream.write(b'0'); stream.flush()
        stream.seek(0); msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        try:
            yield
        finally:
            stream.seek(0); msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)


def validate_helpers(directory, *, success_required):
    directory = Path(directory)
    index = strict_json(read(directory / 'management-index.json', 4 * 1024 * 1024))
    require(index.get('unknown_helper') is False and type(index.get('commands')) is list, 'HELPER_INDEX_UNKNOWN')
    intents = list((directory / 'management').glob('*.intent.json'))
    require(len(intents) == len(index['commands']), 'HELPER_INTENT_COUNT')
    seen = set()
    for command in index['commands']:
        require(command['helper_exit_confirmed'] is True and type(command['job_active_processes']) is int
                and command['job_active_processes'] == 0, 'HELPER_NOT_EXITED')
        if success_required:
            DockerCommands.require(command)
        out_ref = command['stdout']
        require(type(out_ref['path']) is str and re.fullmatch(r'[A-Za-z0-9-]+\.stdout\.log', out_ref['path']),
                'HELPER_OUTPUT_PATH')
        stem = out_ref['path'][:-len('.stdout.log')]
        require(stem not in seen, 'HELPER_DUPLICATE'); seen.add(stem)
        saved = strict_json(read(directory / 'management' / (stem + '.json'), 2 * 1024 * 1024))
        intent = strict_json(read(directory / 'management' / (stem + '.intent.json'), 2 * 1024 * 1024))
        require(c.encoded(saved) == c.encoded(command) and intent.get('arguments') == command['arguments'],
                'HELPER_RECEIPT_BINDING')
        for kind, suffix in (('stdout', '.stdout.log'), ('stderr', '.stderr.log')):
            item = command[kind]
            require(item['path'] == stem + suffix, 'HELPER_OUTPUT_PATH')
            raw = read(directory / 'management' / item['path'], 32 * 1024 * 1024)
            require(len(raw) == item['bytes'] and c.digest(raw) == item['sha256'], 'HELPER_OUTPUT_CHANGED')
    return {'helpers': len(seen), 'exited': True, 'originals_verified': True}


def validate_lifecycle(directory, request, receipt, *, complete=False):
    """关联同一CID的create、退出、rm与成功缺席查询，不拿inspect错误代替缺席。"""
    container = receipt.get('container')
    require(type(container) is dict and re.fullmatch(r'[0-9a-f]{64}', container.get('id', ''))
            and container.get('image_id') == IMAGE
            and container.get('name') == '/security-native-' + request['id']
            and container.get('labels') == native_container.labels(request), 'CONTAINER_IDENTITY')
    cid = container['id']
    commands = strict_json(read(directory / 'management-index.json'))['commands']
    def output(command, key='stdout'):
        return read(directory / 'management' / command[key]['path'])
    creates = [r for r in commands if r['arguments'][:1] == ['create']]
    require(len(creates) == 1 and output(creates[0]).decode('ascii').strip() == cid,
            'CONTAINER_CREATE_EVIDENCE')
    expected = native_container.arguments(request, directory, ROOT / request['specification']['composition_path'])
    require(creates[0]['arguments'] == expected, 'CONTAINER_CREATE_ARGUMENTS')
    inspections = [r for r in commands if r['arguments'] == ['container', 'inspect', cid]]
    require(bool(inspections), 'CONTAINER_EXIT_EVIDENCE')
    terminal = False
    for command in inspections:
        item, = strict_json(output(command))
        require(item.get('Id') == cid and item.get('Image') == IMAGE
                and item.get('Name') == container['name']
                and all(item['Config']['Labels'].get(k) == v for k, v in container['labels'].items()),
                'CONTAINER_INSPECT_BINDING')
        terminal = terminal or (item['State']['Running'] is False and
                               item['State']['Status'] in ('created', 'exited', 'dead'))
    require(terminal, 'CONTAINER_EXIT_EVIDENCE')
    require(any(r['arguments'] == ['container', 'rm', cid] and r['exit_code'] == 0 for r in commands),
            'CONTAINER_REMOVAL_EVIDENCE')
    query = ['container', 'ls', '--all', '--no-trunc', '--filter', 'id=' + cid, '--format', '{{.ID}}']
    absence = [r for r in commands if r['arguments'] == query and r['exit_code'] == 0]
    require(len(absence) == 1, 'CONTAINER_ABSENCE_EVIDENCE')
    ids = output(absence[0]).decode('ascii').splitlines()
    require(all(re.fullmatch(r'[0-9a-f]{64}', value) for value in ids) and cid not in ids,
            'CONTAINER_STILL_PRESENT')
    if complete:
        starts = [r for r in commands if r['arguments'] == ['container', 'start', '--attach', cid]]
        require(len(starts) == 1 and output(starts[0]) == read(directory / 'stdout.json')
                and output(starts[0], 'stderr') == read(directory / 'stderr.log'), 'CAPTURE_BINDING')
        start_index = commands.index(starts[0])
        require(any(commands.index(command) > start_index and
                    (item := strict_json(output(command))[0])['State']['Running'] is False and
                    item['State']['Status'] in ('exited', 'dead') and
                    type(item['State'].get('ExitCode')) is int and item['State']['ExitCode'] == 0
                    for command in inspections), 'POST_ATTACH_EXIT_EVIDENCE')
    return True


def release_proof(directory, request):
    """异常也核真实退出/移除回执；prepared目录、终态字样或空列表不能冒充执行。"""
    try:
        receipt = strict_json(read(Path(directory) / 'container-receipt.json', 2 * 1024 * 1024))
        require(receipt.get('schema') == 'security-native-container-receipt/v1' and
                receipt['task_id'] == request['id'] and receipt['request_sha256'] == digest(request), 'RECEIPT_SCOPE')
        require(receipt['exit_confirmed'] is True and receipt['helpers_exit_confirmed'] is True
                and receipt['cleanup_state'] == 'released_evidence_retained', 'RECEIPT_NOT_RELEASED')
        require(type(receipt['create_intent']) is bool and (receipt['create_intent'] is False or
                receipt['container_exit_observed'] is True and receipt['container_removed'] is True), 'CONTAINER_NOT_REMOVED')
        helpers = validate_helpers(directory, success_required=False)
        if receipt['create_intent']:
            validate_lifecycle(Path(directory), request, receipt)
        return {'released': True, 'receipt_ref': ref(Path(directory) / 'container-receipt.json'),
                'helpers': helpers, 'create_intent': receipt['create_intent']}
    except Exception as error:
        return {'released': False, 'state': 'unknown', 'error_type': type(error).__name__}


def validate_project(directory, project, scope, request, job, install, *, reuse=False):
    require(strict_json(read(directory / 'request.json')) == request and
            strict_json(read(directory / 'job/job.json')) == job, 'JOB_OR_REQUEST_CHANGED')
    RuleJob.parse(job)
    require(job['files'] == request['specification']['inputs'] and
            request['plan_sha256'] == request['scope_sha256'] and
            (reuse or request['scope_sha256'] == digest(scope))
            and request.get('source_identity_kind') == 'non_platform_source_identity'
            and request.get('platform_registered') is False, 'NON_PLATFORM_JOB_BINDING')
    require(strict_json(read(directory / 'project-signature.json')) == project_signature(project, scope, install),
            'PROJECT_EXECUTION_IDENTITY')
    for entry in project['files']:
        raw = referenced(entry['source_ref'])
        require(read(directory / 'job/source' / entry['path']) == raw, 'COPIED_SOURCE_CHANGED')
    spec = request['specification']
    reader = lambda entry: read(directory / 'job/source' / c.relative_path(entry['path']), 2 * 1024 * 1024)
    stdout = read(directory / 'stdout.json')
    raw, analysis = unbundle(strict_json(stdout))
    validate_raw(raw, spec, reader, task_id=request['id'], workspace=WORKSPACE,
                 snapshot_id=request['snapshot']['id'])
    validate_bound(analysis, job, reader, spec['project_inventory'])
    normalized = NativeAdapter().parse({'stdout': stdout, 'request': request, 'reader': reader})
    actual_abi = read_existing_abi(directory / 'stderr.log', install['composition_sha256'], strict=True)
    receipt = strict_json(read(directory / 'container-receipt.json'))
    require(receipt['create_intent'] is True and receipt.get('error') is None and receipt.get('stop_reason') is None
            and type(receipt.get('exit_code')) is int and receipt['exit_code'] == 0
            and receipt.get('capture_complete') is True, 'EXECUTION_NOT_SUCCESSFUL')
    proof = release_proof(directory, request)
    require(proof['released'], 'RESOURCES_NOT_RELEASED')
    validate_helpers(directory, success_required=True)
    validate_lifecycle(directory, request, receipt, complete=True)
    require(raw['limits'].get('file_ms') == 5000 and
            len(raw['coverage']) == len(job['files']) and
            not any(row['state'] in ('failed', 'not_run') for row in raw['coverage']), 'PROCESSING_INCOMPLETE')
    for name, value in (('normalized.json', normalized), ('raw.json', raw),
                        ('project-analysis.json', analysis), ('abi.json', actual_abi)):
        if reuse:
            require(read(directory / name) == c.encoded(value), 'PRIOR_PROJECT_OUTPUT_CHANGED')
        else:
            put(directory / name, value)
    return {'name': project['name'], 'project_name': project['name'], 'directory': str(directory.resolve()),
            'passed': True, 'completed': True, 'source_execution': False, 'model_calls': 0,
            'reused': reuse, 'non_platform_source_identity': True,
            'platform_registered': False, 'task_id': request['id'], 'snapshot_id': job['snapshot_id'],
            'input_files': len(job['files']), 'candidate_count': len(raw['observations']),
            'evidence_refs': {name: ref(directory / name) for name in
                ('request.json', 'job/job.json', 'job/inventory.json', 'stdout.json', 'stderr.log',
                 'container-receipt.json', 'management-index.json', 'normalized.json', 'raw.json',
                 'project-analysis.json', 'abi.json')}, 'resource_proof': proof,
            'accuracy_evaluated': False, 'trusted_review_available': False}


def prior_project(project, scope, install):
    wanted = project_signature(project, scope, install)
    for path in HOME.glob('run-*/projects/' + project['name'] + '/launch-intent.json'):
        directory = path.parent
        try:
            if strict_json(read(directory / 'project-signature.json')) != wanted:
                continue
            intent = strict_json(read(path, 65536))
            original = directory / 'execution-result.json'
            require(original.is_file(), 'PRIOR_PROJECT_LAUNCH_UNRESOLVED')
            saved = strict_json(read(original))
            require(saved.get('passed') is True, 'PRIOR_PROJECT_LAUNCH_FAILED')
            request = strict_json(read(directory / 'request.json'))
            require(intent['task_id'] == request['id'] and intent['scope_sha256'] == request['scope_sha256']
                    and ref(directory / 'request.json') == intent['request_ref'], 'PRIOR_LAUNCH_BINDING')
            job = strict_json(read(directory / 'job/job.json'))
            observed = validate_project(directory, project, scope, request, job, install, reuse=True)
            for row in saved['evidence_refs'].values():
                referenced(row, 32 * 1024 * 1024)
            require(saved['task_id'] == observed['task_id'], 'PRIOR_TASK_ID_CHANGED')
            return observed
        except Exception as error:
            try:
                original_request = strict_json(read(directory / 'request.json'))
                proof = release_proof(directory, original_request)
            except Exception:
                proof = {'released': False, 'state': 'unknown'}
            raise PriorProjectHeld(directory, proof, str(error)) from error
    return None


class PriorProjectHeld(ValueError):
    """旧launch未闭合时携带准确资源责任，不因本轮零派发把all([])当已释放。"""
    def __init__(self, directory, proof, reason):
        self.directory, self.proof = Path(directory), proof
        super().__init__('D134_PRIOR_PROJECT_HELD:' + reason[:300])


def run(out, scope):
    """显式调用才运行；本轮作者阶段不调用。失败不自动重试或借旧结果伪造新平台状态。"""
    validate_scope(scope)
    out = ordinary(Path(out)).resolve()
    require(out.parent.resolve() == HOME.resolve() and re.fullmatch(r'run-[A-Za-z0-9-]+', out.name), 'OUTPUT_BOUNDARY')
    out.mkdir(parents=True, exist_ok=False)
    result = {'schema': 'd134-independent-execution/1', 'passed': False, 'status': 'not_started',
        'scope_sha256': digest(scope), 'projects': [], 'resources': [], 'platform_registered': False,
        'non_platform_source_identity': True, 'accuracy_evaluated': False, 'production_admission': False,
        'source_execution': False, 'target_applications_started': False, 'model_calls': 0,
        'old_I3_Docker_commands_audit_only': OLD_DOCKER_AUDIT, 'image_builds': 0, 'image_pulls': 0}
    dispatched, reused_proofs, held_proofs, health, interrupted = [], [], [], None, False
    try:
        with execution_lock():
            saved_scope = strict_json(read(HOME / 'evaluation-scope.json', 2 * 1024 * 1024))
            require(c.encoded(saved_scope) == c.encoded(scope), 'FROZEN_SCOPE_CHANGED')
            put(out / 'frozen-scope-ref.json', ref(HOME / 'evaluation-scope.json'))
            preflight = gate(scope); put(out / 'preflight.json', preflight)
            if preflight['state'] != 'ready':
                result['status'] = preflight['state']
            else:
                install, composition, rules, _ = checked_method(scope)
                meter = Meter(scope); counted = meter.cli_class()
                with patch.object(native_container, 'DockerCommands', counted):
                    for project in scope['projects']:
                        prior = prior_project(project, scope, install)
                        if prior is not None:
                            result['projects'].append(prior)
                            reused_proofs.append(prior['resource_proof'])
                            continue
                        current = gate(scope); put(out / ('gate-' + project['name'] + '.json'), current)
                        require(current['state'] == 'ready', 'RESOURCE_BEFORE_PROJECT_' + current['state'])
                        if health is None:
                            health_dir = out / 'health'; health_dir.mkdir()
                            health = counted(ROOT, health_dir, install['docker_sha256'])
                            try:
                                linux = strict_json(health.require(health.command(['info', '--format', '{{json .}}']))['out'])
                                require(linux.get('OSType') == 'linux' and type(linux.get('MemTotal')) is int
                                        and linux['MemTotal'] >= 2147483648, 'LINUX_ENGINE_RESOURCE')
                                image = strict_json(health.require(health.command(['image', 'inspect', IMAGE]))['out'])
                                require(type(image) is list and len(image) == 1 and image[0].get('Id') == IMAGE,
                                        'FIXED_IMAGE_NOT_AVAILABLE')
                            finally:
                                put(health_dir / 'management-index.json', {'commands': health.index, 'unknown_helper': health.unknown})
                            validate_helpers(health_dir, success_required=True)
                        checked_method(scope)
                        directory = out / 'projects' / project['name']
                        request, job = prepare_job(directory, project, scope, install, rules)
                        put(directory / 'launch-intent.json', {'scope_sha256': result['scope_sha256'],
                            'task_id': request['id'], 'request_ref': ref(directory / 'request.json'),
                            'execution_confirmation': False})
                        dispatched.append((directory, request))
                        native_container.execute(ROOT, directory, composition, request, cancel=threading.Event())
                        observed = validate_project(directory, project, scope, request, job, install)
                        put(directory / 'execution-result.json', observed)
                        result['projects'].append(observed)
                checked_method(scope)
                result.update(passed=len(result['projects']) == 2, status='execution_completed_not_accuracy_verdict')
    except PriorProjectHeld as error:
        held_proofs.append({**error.proof, 'directory': str(error.directory.resolve()),
                            'state': 'prior_project_execution_held'})
        result.update(passed=False, status='prior_project_held', error_type=type(error).__name__, error=str(error))
    except Exception as error:
        result.update(passed=False, status='failed', error_type=type(error).__name__, error=str(error)[:400])
    except BaseException as error:
        interrupted = True
        result.update(passed=False, status='interrupted', error_type=type(error).__name__)
    finally:
        # 故障原件和未知责任均保留，不在此处删除材料或另派容器补结论。
        result['resources'] = reused_proofs + held_proofs + [release_proof(directory, request) for directory, request in dispatched]
        try:
            if health is not None:
                validate_helpers(health_dir, success_required=False)
            result['health_helpers_released'] = health is None or not health.unknown
        except Exception:
            result['health_helpers_released'] = False
        result['resources_released'] = result['health_helpers_released'] and all(row['released'] for row in result['resources'])
        result['Docker_commands_D134_cumulative'] = docker_count()
        if not result['resources_released']:
            result.update(passed=False, status='resource_unknown')
        put(out / 'result.json', result)
    if interrupted:
        raise KeyboardInterrupt('D134 interrupted; exact result and resource state retained')
    return result
