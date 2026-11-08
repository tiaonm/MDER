"""Fixed-source project checks: upstream tests plus defensive dependency review.

This is a separately versioned external executor. It has no arbitrary URL,
command, target, plugin or credential input and never writes a native Run.
"""
from __future__ import annotations

import argparse
import base64
from collections import Counter
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import uuid
import zipfile

HERE = Path(__file__).resolve().parent
DOCKER = r'D:\Docker\Desktop\resources\bin\docker.exe'
VERSION = '0.1.0rc2'


def utc():
    return datetime.now(timezone.utc).isoformat()


def stamp():
    return datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8]


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('utf-8')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(value if isinstance(value, bytes) else encoded(value))


def read(path):
    return json.loads(path.read_bytes())


def command(argv, *, timeout=60, cwd=None, accepted=(0,)):
    value = subprocess.run([str(s) for s in argv], cwd=cwd, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, check=False)
    if value.returncode not in accepted:
        raise RuntimeError('COMMAND_FAILED ' + str(argv[:3]) + ': ' + value.stderr.decode('utf-8', errors='replace')[:2000])
    return value


def docker(*args, **kwargs):
    return command([DOCKER, *args], **kwargs)


def files(path):
    return {p.relative_to(path).as_posix(): sha(p.read_bytes()) for p in sorted(path.rglob('*'))
            if p.is_file() and '__pycache__' not in p.parts and p.suffix != '.pyc'}


def prepare(root):
    profile = read(HERE / 'profile.json')
    repo = root / '_work/d13/flask'
    commit = command(['git', '-C', repo, 'rev-parse', 'HEAD']).stdout.decode().strip()
    if commit != profile['revision']:
        raise ValueError('FIXED_UPSTREAM_COMMIT_REQUIRED')
    folder = root / 'runtime/d13/preparation' / stamp()
    context = folder / 'context'
    source = context / 'source'
    source.mkdir(parents=True)
    entries = command(['git', '-C', repo, 'ls-tree', '-r', 'HEAD', profile['subdirectory']]).stdout.decode().splitlines()
    for entry in entries:
        meta, name = entry.split('\t', 1)
        if meta.split()[0] not in {'100644', '100755'}:
            raise ValueError('UPSTREAM_LINK_OR_SPECIAL_FILE_DENIED')
        relative = Path(name).relative_to(profile['subdirectory'])
        save(source / relative, command(['git', '-C', repo, 'show', 'HEAD:' + name]).stdout)
    source_inventory = files(source)
    for name in ('container_entry.py', 'Dockerfile.prepare', 'Dockerfile.test'):
        shutil.copyfile(HERE / name, context / name)
    prefix = 'd13-flaskr-' + folder.name.lower()
    dependency_tag, test_tag = prefix + ':dependencies', prefix + ':tests'
    for phase, args in (
            ('dependencies', ['build', '--pull=false', '-t', dependency_tag, '-f', str(context / 'Dockerfile.prepare'), str(context)]),
            ('test-image', ['build', '--pull=false', '--network=none', '--build-arg', 'PREPARED_IMAGE=' + dependency_tag,
                            '-t', test_tag, '-f', str(context / 'Dockerfile.test'), str(context)])):
        started = utc()
        result = docker(*args, timeout=600, accepted=(0, 1))
        save(folder / (phase + '.stdout.log'), result.stdout)
        save(folder / (phase + '.stderr.log'), result.stderr)
        save(folder / (phase + '.json'), {'argv': [DOCKER, *args], 'started_at': started,
                                         'finished_at': utc(), 'exit_code': result.returncode})
        if result.returncode != 0:
            raise RuntimeError('PREPARATION_FAILED ' + str(folder))
    image = json.loads(docker('image', 'inspect', test_tag).stdout)[0]
    save(folder / 'image.json', image)
    value = {'schema': 'd13-prepared-input/v1', 'created_at': utc(), 'source_revision': commit,
             'source_root': source.relative_to(root).as_posix(), 'source_files': source_inventory,
             'source_sha256': sha(encoded(source_inventory)), 'image_id': image['Id'], 'image_tag': test_tag,
             'profile_sha256': sha((HERE / 'profile.json').read_bytes()),
             'container_entry_sha256': sha((HERE / 'container_entry.py').read_bytes()),
             'base_image': profile['base_image'], 'build_domain_network': 'PyPI dependency preparation only; no project code executed'}
    save(folder / 'prepared.json', value)
    print(json.dumps({'prepared': str(folder / 'prepared.json'), 'image_id': image['Id'],
                      'source_file_count': len(source_inventory)}, ensure_ascii=False))


def verify_tool(root):
    name = 'd13-project-checks-' + VERSION
    baseline_path = root / 'runtime/d13/baselines' / (name + '.json')
    raw = baseline_path.read_bytes()
    baseline = json.loads(raw)
    recorded = Path(str(baseline_path) + '.sha256').read_text(encoding='ascii').strip()
    if (recorded != sha(raw) + '  ' + baseline_path.name or baseline.get('schema') != 'd13-release-baseline/v1'
            or baseline.get('version') != VERSION or baseline.get('release_root') != 'releases/' + name
            or not baseline.get('files')):
        raise ValueError('D13_BASELINE_SCHEMA_OR_DIGEST_MISMATCH')
    actual = {'tools/d13_project_checks/' + key: value for key, value in files(HERE).items()}
    released = files(root / baseline['release_root'] / 'tools/d13_project_checks')
    if actual != baseline['files'] or actual != {'tools/d13_project_checks/' + key: value for key, value in released.items()}:
        raise ValueError('D13_COMPLETE_EXECUTOR_FILE_SET_CHANGED')
    for relative, expected in baseline['files'].items():
        if sha((root / relative).read_bytes()) != expected or sha((root / baseline['release_root'] / relative).read_bytes()) != expected:
            raise ValueError('FROZEN_D13_EXECUTOR_REQUIRED')
    return baseline_path


def junit_observer(root):
    path = root / 'releases/platform-0.4.0rc7/src/quality_platform/d4_junit.py'
    if sha(path.read_bytes()) != read(HERE / 'profile.json')['junit_parser_sha256']:
        raise ValueError('FROZEN_JUNIT_PARSER_CHANGED')
    spec = importlib.util.spec_from_file_location('d13_frozen_junit', path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _tests(root, folder, prepared, profile, receipt):
    name = 'd13-flaskr-' + folder.name.lower()
    args = ['create', '--name', name, '--label', 'project.d13=' + folder.name,
            '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
            '--cpus', '1', '--memory', '512m', '--pids-limit', '64', '--user', '65532:65532', '--init',
            '--log-driver', 'json-file', '--log-opt', 'max-size=8m', '--log-opt', 'max-file=2',
            '--log-opt', 'compress=false',
            '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=67108864,mode=1777',
            '--tmpfs', '/work/instance:rw,nosuid,nodev,noexec,size=16777216,uid=65532,gid=65532,mode=0700',
            prepared['image_id']]
    created = docker(*args)
    cid = created.stdout.decode().strip()
    receipt.update(container_id=cid, create_argv=[DOCKER, *args])
    save(folder / 'original/tests/lifecycle/created.json', receipt)
    initial = json.loads(docker('inspect', cid).stdout)[0]
    save(folder / 'original/tests/container-created.json', initial)
    config, host = initial['Config'], initial['HostConfig']
    if (config['User'] != '65532:65532' or not host['ReadonlyRootfs'] or host['NetworkMode'] != 'none'
            or host['CapDrop'] != ['ALL'] or host['Privileged'] or host['Binds'] or host['PortBindings']
            or host['Memory'] != 512 * 1024 * 1024 or host['PidsLimit'] != 64
            or host['NanoCpus'] != 1_000_000_000 or host['Init'] is not True
            or set(host.get('Tmpfs', {})) != {'/tmp', '/work/instance'}
            or config['Entrypoint'] != ['python', '-I', '-B', '/opt/d13_entry.py']
            or any(m.get('Type') != 'tmpfs' or m.get('Destination') not in {'/tmp', '/work/instance'}
                   for m in initial['Mounts'])
            or 'no-new-privileges:true' not in host['SecurityOpt']):
        raise ValueError('ACTUAL_CONTAINER_BOUNDARY_MISMATCH ' + cid)
    docker('start', cid)
    try:
        waited = docker('wait', cid, timeout=profile['container_seconds'])
        receipt['container_exit_code'] = int(waited.stdout.strip())
    except subprocess.TimeoutExpired:
        receipt['deadline_exceeded'] = True
        docker('kill', '--signal', 'SIGTERM', cid, accepted=(0, 1))
        try:
            waited = docker('wait', cid, timeout=20)
            receipt['container_exit_code'] = int(waited.stdout.strip())
        except subprocess.TimeoutExpired:
            save(folder / 'original/tests/container-receipt.json', receipt)
            raise RuntimeError('CONTAINER_EXIT_UNKNOWN_RESPONSIBILITY_RETAINED ' + cid)
    logs = docker('logs', cid)
    save(folder / 'original/tests/container.stdout', logs.stdout)
    save(folder / 'original/tests/container.stderr', logs.stderr)
    final = json.loads(docker('inspect', cid).stdout)[0]
    save(folder / 'original/tests/container-exited.json', final)
    if final['State']['Running'] or final['State']['Pid'] != 0 or final['State']['Status'] != 'exited':
        raise RuntimeError('CONTAINER_EXIT_NOT_CONFIRMED ' + cid)
    if final['State']['ExitCode'] != receipt['container_exit_code']:
        raise ValueError('CONTAINER_EXIT_CODE_OBSERVATION_MISMATCH')
    receipt.update(exit_confirmed=True, actual_pid_after_exit=final['State']['Pid'],
                   actual_status=final['State']['Status'], network_mode=host['NetworkMode'],
                   no_host_mounts=not bool(host['Binds']) and all(m.get('Type') == 'tmpfs' for m in initial['Mounts']),
                   no_published_ports=not bool(host['PortBindings']))
    docker('rm', cid)
    absent = docker('inspect', cid, accepted=(0, 1))
    receipt.update(removed=absent.returncode == 1 and b'no such' in absent.stderr.lower() and cid.encode() in absent.stderr,
                   finished_at=utc())
    receipt['cleanup_state'] = 'cleaned' if receipt['removed'] else 'unknown'
    save(folder / 'original/tests/container-absence.json', {'exit_code': absent.returncode,
         'stderr': absent.stderr.decode('utf-8', errors='replace')})
    save(folder / 'original/tests/container-receipt.json', receipt)
    if receipt['cleanup_state'] != 'cleaned':
        raise RuntimeError('CONTAINER_REMOVAL_NOT_CONFIRMED')
    raw = json.loads(logs.stdout)
    save(folder / 'original/tests/upstream-receipt.json', raw)
    for phase in ('collection', 'test'):
        record = raw[phase]
        prefix = 'original/tests/' + ('collection-' if phase == 'collection' else '')
        save(folder / (prefix + 'stdout.log'), base64.b64decode(record['stdout_b64'], validate=True))
        save(folder / (prefix + 'stderr.log'), base64.b64decode(record['stderr_b64'], validate=True))
    xml = base64.b64decode(raw['junit_b64'], validate=True)
    save(folder / 'original/tests/junit.xml', xml)
    save(folder / 'original/inputs/installed-environment.json', raw['distributions'])
    save(folder / 'original/inputs/pypi-install-report.json', base64.b64decode(raw['install_report_b64'], validate=True))
    if (raw['source_before'] != prepared['source_files'] or raw['source_after'] != prepared['source_files']
            or raw['uid'] != 65532 or raw['gid'] != 65532):
        raise ValueError('UPSTREAM_SOURCE_CHANGED')
    reason = ('container_error' if receipt.get('deadline_exceeded') or final['State'].get('OOMKilled')
              or receipt['container_exit_code'] != raw['test']['exit_code']
              or raw['collection']['exit_code'] != 0 else 'exited')
    observed = junit_observer(root).observe_pytest(raw['test']['exit_code'], xml, exit_reason=reason)
    save(folder / 'original/tests/observation.json', observed)
    counts = (observed['junit'] or {}).get('counts', {})
    summary = {key: counts.get(key, 0) for key in ('passed', 'failed', 'errors', 'skipped')}
    summary['total'] = sum(summary.values())
    status = {'observed_consistent': 'passed', 'test_failures': 'failed',
              'no_tests': 'not_executed', 'all_skipped': 'not_executed'}.get(observed['tool_status'], 'error')
    return {'method': 'upstream-pytest', 'status': status, 'counts': summary,
            'exit_code': raw['test']['exit_code'], 'junit_ref': 'original/tests/junit.xml',
            'exit_reason': reason,
            'log_ref': 'original/tests/stdout.log', 'collection_exit_code': raw['collection']['exit_code'],
            'observation_ref': 'original/tests/observation.json', 'container_receipt_ref': 'original/tests/container-receipt.json'}, raw


def tests(root, folder, prepared, profile):
    receipt = {'schema': 'd13-container-receipt/v1', 'started_at': utc(), 'image_id': prepared['image_id'],
               'container_name': 'd13-flaskr-' + folder.name.lower(), 'cleanup_state': 'unknown',
               'native_platform_run': False}
    save(folder / 'original/tests/lifecycle/intent.json', receipt)
    try:
        return _tests(root, folder, prepared, profile, receipt)
    except BaseException as exc:
        save(folder / ('original/tests/lifecycle/failure-' + stamp() + '.json'),
             {**receipt, 'failure_type': type(exc).__name__, 'failure_message': str(exc)[:2048],
              'recorded_at': utc(), 'responsibility_retained': receipt['cleanup_state'] != 'cleaned'})
        raise


def dependencies(root, folder, distributions, profile):
    release = root / 'releases/d6-advisory-0.1.0rc4'
    baseline = read(root / 'runtime/d6/baselines/d6-advisory-0.1.0rc4.json')
    if sha((root / 'runtime/d6/baselines/d6-advisory-0.1.0rc4.json').read_bytes()) != profile['d6_baseline_sha256']:
        raise ValueError('D6_BASELINE_DIGEST_CHANGED')
    expected = baseline['files']
    if files(release) != expected:
        raise ValueError('FROZEN_D6_FILES_CHANGED')
    sys.path.insert(0, str(release / 'src'))
    from d6_advisory.analysis import analyze_component
    oracle = read(release / 'oracles/django-initial-v1.json')
    end = time.monotonic() + profile['advisory_seconds']
    base = folder / 'original/security'
    base.mkdir(parents=True)
    (base / 'advisories').mkdir()
    gate_folder = base / 'positive'
    gate_folder.mkdir()
    (gate_folder / 'advisories').mkdir()
    row = {'component_id': 'gate-django', 'name': oracle['package']['name'], 'version': oracle['package']['version']}
    exchanges, expected_detail = analyze_component(gate_folder, row, end, oracle['expected_advisory_id'])
    positive = (row.get('query_complete') is True and expected_detail is not None
                and expected_detail['evaluation']['status'] == 'match'
                and any(x['id'] == oracle['expected_advisory_id'] and x['evaluation']['status'] == 'match'
                        for x in row.get('advisories', [])))
    save(base / 'positive.json', {'established': positive, 'oracle': oracle, 'component': row, 'exchanges': exchanges,
                                 'credit_toward_project_components': False})
    if len(distributions) > profile['component_limit']:
        raise ValueError('COMPONENT_BUDGET_EXCEEDED')
    rows, all_exchanges, halted = [], list(exchanges), not positive
    for distribution in distributions:
        item = {**distribution, 'component_id': sha((distribution['name'] + '==' + distribution['version']).encode())[:20]}
        if halted or time.monotonic() >= end:
            item.update(status='not_executed', reasons=['POSITIVE_OR_SOURCE_GATE_NOT_READY'])
        elif not re.fullmatch(r'[0-9]+(?:\.[0-9]+)*', item['version']):
            item.update(status='inconclusive', reasons=['VERSION_OUTSIDE_FROZEN_NUMERIC_RULE'])
        else:
            observations, _ = analyze_component(base, item, end)
            all_exchanges.extend(observations)
            item['status'] = {'命中': 'matched', '未命中': 'not_matched', '无法判定': 'inconclusive', '未执行': 'not_executed'}[item['conclusion']]
            halted = bool(item.get('source_failures'))
        rows.append(item)
    counter = Counter(item['status'] for item in rows)
    result = {'method': 'project-dependency-advisory', 'counts': {k: counter[k] for k in
              ('matched', 'not_matched', 'inconclusive', 'not_executed')}, 'components': rows,
              'positive_established': positive, 'source_requests': len(all_exchanges),
              'roles': {role: sum(role in x['roles'] for x in rows) for role in ('runtime', 'test', 'tooling')},
              'source_review': read(HERE / 'review.json')['observations'],
              'source_review_kind': 'read_only_source_observations_not_dynamic_confirmation',
              'original_declaration': 'Unpinned flask dependency; conclusions bind this exact prepared environment only.',
              'reused_rule_version': 'd6-advisory-0.1.0rc4', 'finished_at': utc()}
    save(base / 'analysis.json', result)
    all_exited = all(item.get('helper', {}).get('exit_confirmed') is True for item in all_exchanges)
    save(base / 'source-process-receipt.json', {'schema': 'd13-source-process-receipt/v1',
         'all_helpers_exit_confirmed': all_exited, 'cleanup_state': 'cleaned' if all_exited else 'unknown',
         'responsibility_retained': not all_exited, 'exchanges': all_exchanges, 'recorded_at': utc()})
    if not all_exited:
        raise RuntimeError('SOURCE_HELPER_EXIT_UNKNOWN_RESPONSIBILITY_RETAINED')
    return result


def report(folder, value):
    q, s, target = value['quality'], value['security'], value['target']
    lines = ['# Flaskr 项目测试与安全检查报告', '',
             '本次已运行官方应用原有测试，并检查固定测试环境依赖的已知安全公告及应用源码中的部署防线。', '',
             f"来源：[Pallets Flask]({target['repository']}/tree/{target['revision']}/{target['subdirectory']})；标签3.1.3；教程应用版本1.0.0。", '',
             '## 项目已有测试', '',
             f"状态：{q['status']}；通过{q['counts']['passed']}，失败{q['counts']['failed']}，错误{q['counts']['errors']}，跳过{q['counts']['skipped']}，共{q['counts']['total']}条JUnit记录。", '',
             '测试范围为原应用的认证、文章、数据库与应用工厂四个模块，原有测试未修改。', '',
             '[原始JUnit](original/tests/junit.xml) · [测试日志](original/tests/stdout.log) · [收集日志](original/tests/collection-stdout.log) · [退出与收尾](original/tests/container-receipt.json)', '',
             '## 精确依赖的公告检查', '',
             f"命中{s['counts']['matched']}，未命中{s['counts']['not_matched']}，无法判定{s['counts']['inconclusive']}，未执行{s['counts']['not_executed']}；共{len(s['components'])}个实际安装组件。", '',
             '原项目仅声明未锁版本的Flask；本次结论绑定已准备镜像中的精确版本，不推断其他部署环境。运行依赖、测试依赖和工具链分列；构建后端未执行。公告未命中不表示项目整体安全。', '',
             '| 组件 | 精确版本 | 用途 | 公告结果 |', '| --- | --- | --- | --- |']
    labels = {'matched': '命中', 'not_matched': '未命中', 'inconclusive': '无法判定', 'not_executed': '未执行'}
    for row in s['components']:
        lines.append(f"| {row['name']} | {row['version']} | {', '.join(row['roles'])} | {labels[row['status']]} |")
    lines += ['', '[逐组件与公告原件索引](original/security/analysis.json) · [本次正例](original/security/positive.json) · [安装来源与摘要](original/inputs/pypi-install-report.json)', '',
              '## 源码中需要部署者处理的事项', '',
              '以下为教学应用的源码观察和部署条件风险；未进行利用验证，不计为运行时已确认漏洞。', '']
    for row in s['source_review']:
        lines += [f"### {row['id']} {row['title']}", '', row['observation'], '',
                  '**建议：** ' + row['recommendation'], '',
                  '依据：' + '；'.join(f"[{ref['path']}](original/source/{ref['path']}) 第{ref['line']}行" for ref in row['references']), '']
    lines += ['## 已观察到的防线与边界', '',
              '源码使用SQL参数绑定、密码哈希API和服务端作者校验；已有测试包含访问控制的普通回归。这些防线不能替代全面安全评估。', '',
              '本次未覆盖公网部署、TLS/代理配置、实际生产密钥、主动黑盒检测、前端依赖、系统镜像漏洞和独立复核。', '',
              '结果由本轮外部执行器产生并接入控制台；导入动作没有新增执行，也没有创建平台原生Run或正式Evaluation。', '',
              '[完整结果](delivery.json) · [源码来源与摘要](original/inputs/source-binding.json) · [执行器基线](original/inputs/executor-baseline.json) · [文件清单](manifest.json)', '']
    save(folder / 'report.md', '\n'.join(lines).encode('utf-8'))


def execute(root, prepared_path):
    baseline_path = verify_tool(root)
    profile = read(HERE / 'profile.json')
    for name, expected in profile['project_config_sha256'].items():
        if sha((root / 'project-configs/d13-flaskr' / name).read_bytes()) != expected:
            raise ValueError('FROZEN_PROJECT_DECLARATION_CHANGED')
    prepared_path = prepared_path.resolve()
    prepared_path.relative_to((root / 'runtime/d13/preparation').resolve())
    prepared = read(prepared_path)
    if (prepared['profile_sha256'] != sha((HERE / 'profile.json').read_bytes())
            or prepared['container_entry_sha256'] != sha((HERE / 'container_entry.py').read_bytes())
            or prepared['source_revision'] != profile['revision']):
        raise ValueError('PREPARATION_BINDING_MISMATCH')
    source = root / prepared['source_root']
    if files(source) != prepared['source_files'] or sha(encoded(prepared['source_files'])) != prepared['source_sha256']:
        raise ValueError('SOURCE_SNAPSHOT_CHANGED')
    image = json.loads(docker('image', 'inspect', prepared['image_id']).stdout)[0]
    if image['Id'] != prepared['image_id']:
        raise ValueError('IMAGE_CHANGED')
    started = utc()
    folder = root / 'runtime/d13/runs' / ('d13-' + stamp())
    folder.mkdir(parents=True)
    shutil.copytree(source, folder / 'original/source')
    save(folder / 'original/inputs/source-binding.json', prepared)
    save(folder / 'original/inputs/executor-baseline.json', baseline_path.read_bytes())
    save(folder / 'original/inputs/profile.json', (HERE / 'profile.json').read_bytes())
    save(folder / 'original/inputs/source-review.json', (HERE / 'review.json').read_bytes())
    for name in ('startup.yaml', 'business_rules.yaml', 'identity_data.yaml'):
        save(folder / 'original/inputs' / name, (root / 'project-configs/d13-flaskr' / name).read_bytes())
    quality, upstream = tests(root, folder, prepared, profile)
    security = dependencies(root, folder, upstream['distributions'], profile)
    value = {'schema': 'project-check-delivery/v1', 'batch_id': folder.name, 'started_at': started,
             'finished_at': utc(), 'producer_version': VERSION, 'native_platform_run': False, 'formal_verdict': None,
             'target': {'id': profile['target_id'], 'title': profile['target_title'], 'repository': profile['repository'],
                        'revision': profile['revision'], 'subdirectory': profile['subdirectory'], 'source_sha256': prepared['source_sha256']},
             'quality': quality, 'security': security, 'cleanup_state': 'cleaned',
             'limitations': ['限定教学应用与固定提交；结果不外推到实际生产部署。',
                            '测试通过不等于安全；公告未命中不等于没有漏洞。',
                            '源码部署风险未经动态利用验证或独立复核。',
                            '外部执行结果接入；未写平台原生Run、Evaluation或Publication。']}
    save(folder / 'delivery.json', value)
    report(folder, value)
    members = [{'path': p.relative_to(folder).as_posix(), 'bytes': p.stat().st_size, 'sha256': sha(p.read_bytes())}
               for p in sorted(folder.rglob('*')) if p.is_file()]
    save(folder / 'manifest.json', {'schema': 'project-check-manifest/v1', 'files': members,
                                  'file_count': len(members), 'payload_bytes': sum(x['bytes'] for x in members)})
    archive = folder.with_suffix('.zip')
    with zipfile.ZipFile(archive, 'x', compression=zipfile.ZIP_DEFLATED) as bundle:
        for path in sorted(folder.rglob('*')):
            if path.is_file():
                bundle.write(path, path.relative_to(folder).as_posix())
    print(json.dumps({'folder': str(folder), 'zip': str(archive), 'quality': quality['counts'],
                      'security': security['counts'], 'source_observations': len(security['source_review'])}, ensure_ascii=False))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=('prepare', 'execute'))
    parser.add_argument('--root', type=Path, default=Path.cwd())
    parser.add_argument('--prepared', type=Path)
    args = parser.parse_args()
    if args.action == 'prepare':
        prepare(args.root.resolve())
    elif args.prepared:
        execute(args.root.resolve(), args.prepared)
    else:
        parser.error('--prepared required for execute')


if __name__ == '__main__':
    main()
