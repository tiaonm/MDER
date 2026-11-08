"""Export project evidence without internal calibration or host metadata.

The original execution remains an internal, immutable archive. This exporter
never runs a test, contacts a source, or overwrites an existing delivery.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from verification import d13_package_checks as internal
from tools.delivery_guard import scan_public_zip

VERSION = '0.1.0rc1'
SOURCE_HASH = '49bf39dbe4c33d8acc15d5457114246b0ebef225e2e98fb1ac697f0d263b8b10'
BATCH = 'd13-20261026T123827Z-1c9c9b4e'
SUMMARY = 'original/security/positive.json'
ANALYSIS = 'original/security/analysis.json'
PROCESSES = 'original/security/source-process-receipt.json'
BINDING = 'original/inputs/source-binding.json'
CONTAINER = 'original/tests/container-receipt.json'
STATEMENT = '客户包不包含完整校准原件；本摘要仅说明内部方法校准状态，与Flaskr目标结论无关，校准不计入目标覆盖。'
HOST_FILES = {
    'original/tests/container-created.json', 'original/tests/container-exited.json',
    'original/tests/container-absence.json', 'original/tests/upstream-receipt.json',
    'original/tests/container.stdout',
}


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('utf-8')


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def object_at(payload, name):
    value = json.loads(payload[name])
    if not isinstance(value, dict):
        raise ValueError('OBJECT_REQUIRED:' + name)
    return value


def exclusion(name):
    if name.startswith('original/security/positive/'):
        return 'internal_calibration'
    if name == 'manifest.json':
        return 'internal_manifest'
    if name in HOST_FILES or name.startswith('original/tests/lifecycle/'):
        return 'host_management'
    return None


def security_projection(value):
    output = deepcopy(value)
    if output.pop('positive_established', None) is not True:
        raise ValueError('INTERNAL_CALIBRATION_NOT_ESTABLISHED')
    output['source_requests'] = 13
    output['source_request_scope'] = 'target_only'
    output['internal_calibration_summary_ref'] = SUMMARY
    return output


def container_projection(payload):
    raw = object_at(payload, CONTAINER)
    created = object_at(payload, 'original/tests/container-created.json')
    upstream = object_at(payload, 'original/tests/upstream-receipt.json')
    host = created['HostConfig']
    names = ('container_id', 'image_id', 'cleanup_state', 'exit_confirmed', 'actual_pid_after_exit',
             'actual_status', 'removed', 'container_exit_code', 'started_at', 'finished_at',
             'network_mode', 'no_host_mounts', 'no_published_ports')
    value = {name: raw[name] for name in names}
    value.update(schema='customer-container-summary/v1', source_kind='internal_observation_projection',
        runtime_identity={name: upstream[name] for name in ('uid', 'gid')},
        isolation={'user': created['Config']['User'], 'read_only_root': host['ReadonlyRootfs'],
                   'network_mode': host['NetworkMode'], 'cap_drop': host['CapDrop'],
                   'no_new_privileges': 'no-new-privileges:true' in host['SecurityOpt'],
                   'nano_cpus': host['NanoCpus'], 'memory_bytes': host['Memory'], 'pids_limit': host['PidsLimit']},
        source_records={name: digest(payload['original/tests/' + name]) for name in (
            'container-created.json', 'container-exited.json', 'container-receipt.json',
            'container-absence.json', 'upstream-receipt.json')},
        observation_scope='内部原件的交付摘录；客户包不包含宿主管理原件，不构成独立现场核验。')
    return value


def render(value):
    quality, security, target = value['quality'], value['security'], value['target']
    counts = quality['counts']
    labels = {'matched': '命中', 'not_matched': '未命中', 'inconclusive': '无法判定', 'not_executed': '未执行'}
    lines = ['# Flaskr 项目测试与安全检查报告', '',
       f"目标：[Flaskr官方源码]({target['repository']}/tree/{target['revision']}/{target['subdirectory']})，标签3.1.3，提交`{target['revision']}`。", '',
       f"**原有测试：{counts['passed']}通过、{counts['failed']}失败、{counts['errors']}错误、{counts['skipped']}跳过，共{counts['total']}条JUnit记录。**", '',
       '原测试覆盖认证、文章、数据库及应用工厂四个模块，测试和源码未修改。', '',
       '[JUnit原件](original/tests/junit.xml) · [测试日志](original/tests/stdout.log) · [收集日志](original/tests/collection-stdout.log) · [退出观察](original/tests/observation.json)', '',
       '## 项目依赖与环境工具链', '',
       '以下仅统计本次固定测试环境。原项目未锁定Flask版本，本次实际环境精确版本另存；结果不推断生产部署，也不将公告命中视为运行期可利用性确认。', '',
       '| 用途 | 组件数 | 命中 | 未命中 | 无法判定 | 未执行 |', '| --- | --- | --- | --- | --- | --- |']
    for role, label in (('runtime', '应用运行依赖'), ('test', '测试依赖'), ('tooling', '测试环境工具链')):
        rows = [row for row in security['components'] if role in row['roles']]
        lines.append('| ' + ' | '.join([label, str(len(rows)), *[str(sum(row['status'] == key for row in rows))
                          for key in ('matched', 'not_matched', 'inconclusive', 'not_executed')]]) + ' |')
    lines += ['', '**工具链建议：** 本次基础镜像中的pip 25.0.1命中公告范围；它不是Flaskr业务依赖。应按公告修复范围更新测试基础环境，在独立新环境复跑并保留本次结果。', '',
       '| 组件 | 精确版本 | 用途 | 本次公告结果 |', '| --- | --- | --- | --- |']
    for row in security['components']:
        lines.append(f"| {row['name']} | {row['version']} | {', '.join(row['roles'])} | {labels[row['status']]} |")
    lines += ['', f"本项目实际查询{security['source_requests']}次，{len(security['components'])}个组件；内部校准不计入这些分母。公告未命中不表示整体安全。", '',
       '[项目逐组件结果](original/security/analysis.json) · [实际安装环境](original/inputs/installed-environment.json) · [安装来源及摘要](original/inputs/pypi-install-report.json)', '',
       '## 源码中需部署者处理或核实的事项', '',
       '以下是教学应用的源码与部署条件观察，不计为动态确认漏洞；每项都保留来源和防御建议。', '']
    for row in security['source_review']:
        lines += [f"### {row['id']} {row['title']}", '', row['observation'], '',
                  '**建议：** ' + row['recommendation'], '', '依据：' + '；'.join(
                      f"[{ref['path']}](original/source/{ref['path']}) 第{ref['line']}行" for ref in row['references']), '']
    lines += ['## 证据范围与交付处理', '',
       '项目的源码、JUnit、普通测试日志和公告原始网络响应保留原字节；本机路径相关的采集元数据改为有来源摘要的派生摘录，逐文件转换见清单。', '',
       '客户包不包含完整校准原件和宿主管理原件；内部方法校准不属于Flaskr检查结果。完整原件在内部存档，客户包中的摘要不等于原件，不能据摘要独立复核完整校准或原环境收尾。', '',
       '[内部方法自检摘要（不属于目标结果）](original/security/positive.json) · [来源与转换清单](provenance.json) · [源码摘要](original/inputs/source-binding.json) · [收尾摘录](original/tests/container-receipt.json)', '',
       '本次未覆盖真实生产配置、TLS/代理、主动黑盒检测、系统镜像漏洞和独立复核。结果来自原批次的外部执行，重新导出未运行项目或查询公告，也未创建原生Run或正式安全判定。', '',
       '[完整项目结果](delivery.json) · [包内文件清单](manifest.json)', '']
    return '\n'.join(lines).encode('utf-8')


def build(root, source_folder, destination):
    root, source_folder, destination = Path(root).resolve(), Path(source_folder).resolve(), Path(destination).resolve()
    source_folder.relative_to(root / 'runtime/d13')
    destination.relative_to(root / 'runtime/d13')
    if destination.is_relative_to(source_folder) or destination.exists() or destination.with_suffix('.zip').exists():
        raise ValueError('NEW_DERIVATIVE_DIRECTORY_REQUIRED')
    source_archive = source_folder.with_suffix('.zip')
    if source_archive.stat().st_size > 16 * 1024 * 1024 or digest(source_archive.read_bytes()) != SOURCE_HASH:
        raise ValueError('FIXED_INTERNAL_SOURCE_ARCHIVE_REQUIRED')
    # This verifies the original gate, live-response originals and process facts
    # locally. It performs no RPC, target execution or historical mutation.
    internal_result = internal.check(root, source_folder, source_archive)
    source = internal.payload_from_folder(source_folder)
    delivery = object_at(source, 'delivery.json')
    if delivery['batch_id'] != BATCH:
        raise ValueError('FIXED_EXECUTION_BATCH_REQUIRED')
    source_ids = {row['component_id'] for row in delivery['security']['components']}
    calibration_map = {name: digest(raw) for name, raw in sorted(source.items())
                       if name == SUMMARY or name.startswith('original/security/positive/')}
    payload, transformations, excluded = {}, [], defaultdict(dict)
    for name, raw in sorted(source.items()):
        category = exclusion(name)
        if category:
            excluded[category][name] = digest(raw)
            continue
        kind = 'copy'
        removed = None
        if name == 'delivery.json':
            value = deepcopy(delivery)
            value.update(audience='customer', evidence_policy='projected-customer-evidence/v1',
                         security=security_projection(delivery['security']),
                         presentation={'version': VERSION, 'generated_at': datetime.now(timezone.utc).isoformat(),
                            'new_execution': False, 'source_archive_sha256': SOURCE_HASH,
                            'projection_manifest_ref': 'provenance.json', 'source_batch_id': BATCH})
            output, kind, removed = encoded(value), 'json_projection', ['/security/positive_established']
        elif name == ANALYSIS:
            output, kind, removed = encoded(security_projection(object_at(source, name))), 'json_projection', ['/positive_established']
        elif name == SUMMARY:
            output = encoded({'schema': 'internal-calibration-summary/v1', 'established': True,
                'applies_to_target': False, 'target_credit': 0, 'internal_archive_sha256': SOURCE_HASH,
                'original_summary_sha256': digest(raw), 'calibration_evidence_sha256': digest(encoded(calibration_map)),
                'statement': STATEMENT})
            kind = 'calibration_summary'
        elif name == CONTAINER:
            output, kind = encoded(container_projection(source)), 'container_summary'
        elif name == BINDING:
            value = object_at(source, name)
            removed = []
            for field in ('source_root', 'prior_preparation_ref', 'binding_revision_reason'):
                del value[field]
                removed.append('/' + field)
            value['source_location'] = 'original/source'
            output, kind = encoded(value), 'json_projection'
        elif name == PROCESSES:
            value = object_at(source, name)
            value['exchanges'] = [row for row in value['exchanges'] if row['component_id'] in source_ids]
            for row in value['exchanges']:
                del row['helper']['argv']
            value.update(projection_kind='customer_target_only', source_request_scope='target_only')
            output, kind = encoded(value), 'json_projection'
        elif name.startswith('original/security/queries/') and name.endswith('/response.json'):
            value = object_at(source, name)
            del value['helper']['argv']
            output, kind, removed = encoded(value), 'json_projection', ['/helper/argv']
        elif name == 'report.md':
            output, kind = render({**delivery, 'security': security_projection(delivery['security'])}), 'report_projection'
        else:
            output = raw
        payload[name] = output
        row = {'path': name, 'kind': kind, 'source_member': name, 'source_sha256': digest(raw), 'output_sha256': digest(output)}
        if removed is not None:
            row['removed_json_pointers'] = sorted(removed)
        transformations.append(row)
    provenance = {'schema': 'customer-evidence-projection/v1', 'source_archive_sha256': SOURCE_HASH,
        'source_batch_id': BATCH, 'source_archive_members': len(source), 'transformations': transformations,
        'excluded_members': [{'category': category, 'member_count': len(mapping), 'manifest_sha256': digest(encoded(mapping))}
                             for category, mapping in sorted(excluded.items())]}
    payload['provenance.json'] = encoded(provenance)
    members = [{'path': name, 'bytes': len(raw), 'sha256': digest(raw)} for name, raw in sorted(payload.items())]
    payload['manifest.json'] = encoded({'schema': 'project-check-manifest/v1', 'files': members,
        'file_count': len(members), 'payload_bytes': sum(row['bytes'] for row in members)})
    destination.mkdir(parents=True, exist_ok=False)
    for name, raw in payload.items():
        output = destination / name
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open('xb') as stream:
            stream.write(raw)
    archive_path = destination.with_suffix('.zip')
    with zipfile.ZipFile(archive_path, 'x', compression=zipfile.ZIP_DEFLATED) as archive:
        for name, raw in sorted(payload.items()):
            archive.writestr(name, raw)
    scan = scan_public_zip(archive_path)
    result = {'schema': 'd13-customer-export/v1', 'version': VERSION,
        'folder': str(destination), 'archive': str(archive_path), 'archive_sha256': digest(archive_path.read_bytes()),
        'source_archive_sha256': SOURCE_HASH, 'original_source_verified': internal_result['passed'],
        'members': len(payload), 'new_execution': False, 'new_source_queries': 0,
        'portability': scan, 'customer_export_ready': scan['portability_passed'] is True}
    if not result['customer_export_ready']:
        # The candidate stays available as a failed derivative for diagnosis;
        # it is never registered or presented as an approved customer export.
        raise ValueError('CUSTOMER_PORTABILITY_GATE_BLOCKED')
    return result


def verify_frozen(root):
    name = 'd13-customer-delivery-' + VERSION
    path = root / 'runtime/d13/baselines' / (name + '.json')
    raw = path.read_bytes()
    baseline = json.loads(raw)
    sidecar = Path(str(path) + '.sha256').read_text(encoding='ascii').strip()
    if (baseline.get('schema') != 'd13-customer-delivery-baseline/v1'
            or baseline.get('version') != VERSION or baseline.get('source_archive_sha256') != SOURCE_HASH
            or baseline.get('release_root') != 'releases/' + name
            or not baseline.get('files') or sidecar != digest(raw) + '  ' + path.name):
        raise ValueError('FROZEN_CUSTOMER_EXPORT_BASELINE_REQUIRED')
    for name, expected in baseline['files'].items():
        if digest((root / name).read_bytes()) != expected or digest((root / baseline['release_root'] / name).read_bytes()) != expected:
            raise ValueError('CUSTOMER_EXPORT_SOURCE_CHANGED')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path.cwd())
    parser.add_argument('--source', type=Path)
    parser.add_argument('--destination', type=Path)
    args = parser.parse_args()
    root = args.root.resolve()
    verify_frozen(root)
    source = args.source or root / 'runtime/d13/runs' / BATCH
    destination = args.destination or root / 'runtime/d13/deliveries' / (BATCH + '-customer-v1')
    result = build(root, source, destination)
    print(json.dumps({key: result[key] for key in ('archive', 'archive_sha256', 'members', 'new_execution', 'customer_export_ready')}, ensure_ascii=False))


if __name__ == '__main__':
    main()
