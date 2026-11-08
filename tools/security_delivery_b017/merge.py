"""Offline safety sidecar merge: pinned previous delivery + original-backed B-017."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
import posixpath
from pathlib import Path
import sys
import time
import zipfile

HERE = Path(__file__).resolve().parent
VERSION = '0.1.0rc2'
LEGACY_SHA = '495a80d534f2a17cc9feb490643e0ab52bcc3aaaa65c735420c3feab061d8d67'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False, indent=2) + '\n').encode('utf-8')


def need(value, name):
    if not value:
        raise ValueError(name)


def filemap(folder):
    output = {}
    for p in sorted(Path(folder).rglob('*')):
        need(not p.is_symlink() and not getattr(p.lstat(), 'st_file_attributes', 0) & 1024, 'release_link_denied')
        if p.is_file():
            output[p.relative_to(folder).as_posix()] = sha(p.read_bytes())
    return output


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def report(result):
    item = result['b017_item']
    e = item['evaluation']
    b017_report = './views/b017/' + e['analysis_id'] + '/report.md'
    lines = ['# 安全检查报告 · 既有三类结果与B-017黑盒首轮', '',
             '**自测，未经独立复核；来源与时间分列，不给整体安全结论。**', '',
             '本次新增执行仅B-017本机自部署Juice Shop商品搜索。D6/D7/D8为既有历史证据的离线汇编，没有重跑或新增公告查询。', '',
             '## 查了什么、查出什么', '',
             '| 目标 / 方法 | 范围与分母 | 查出什么 | 报告 |',
             '| --- | --- | --- | --- |',
             '| InvenTree / PyPI依赖公告 | 原清单165组件，完整项目依赖未盘点 | 原3命中 / 147未命中 / 15无法判定 | [既有报告](./original/sources/previous/report.md) |',
             '| 自建D7 / SQLi | 原4个插桩样例，48正式请求 | 原发现1 / 本方法未发现2 / 无法判定1 | [既有报告](./original/sources/previous/report.md) |',
             '| 自建D8 / 退出后会话重放 | 原4个本地样例，80正式请求 | 原发现1 / 本方法未发现2 / 无法判定1 | [既有报告](./original/sources/previous/report.md) |',
             '| 第三方自部署Juice Shop / B-017黑盒 | 首轮1项目/1输入，正式启动' + str(e['formal_started']) + '/计划15 | ' +
             e['normalized_value'] + ('＋HTTP候选' if e['candidate'] else '；无满足全部对照的候选') + ' | [本轮报告](' + b017_report + ') |', '',
             '上述组件、插桩样例、黑盒输入和HTTP请求是不同单位，不相加成漏洞数或准确率。', '',
             '## B-017本轮结论上限', '',
             '无运行期SQL trace。HTTP候选不能升级为已确认SQL注入；无差异也不能称安全。'
             '静态源码真值仅为独立样本来源，不替代运行期归因。完整B-017的2–3项目、阴性样本、误报/漏检盘点尚未覆盖。', '',
             '本机Docker沿既有管理权限；收尾仅Docker API层。VM内独立OS/cgroup核验、应用SQLite关闭/待事务未确认，'
             '无只读根保证；不计原Kali profile或原生安全Run。', '',
             '## 证据与复测', '',
             '[B-017原件与对照](' + b017_report + ') · [原D6/D7/D8报告](./original/sources/previous/report.md) · '
             '[分组原始值](./result.json) · [映射](./mapping.v3.json) · [成员摘要](./manifest.json) · [阅读指南](./README.txt)', '',
             '历史D8的V/N/F/I绑定复测原件保持；B-017本轮无绑定修复对比。不得把它写成D8进度或新修复。', '',
             '## 秘密核验范围', '',
             'B-017封存集合由实际持值进程按已观测集合处理；空集合记不适用，不证明没有未知秘密。'
             '后生/派生文件递归封闭字段与逐字段来源核对，整个本包做形态扫描，未做全包秘密逐值比对。'
             '既有公开成员来自固定摘要历史ZIP，原字节保留，不冒称由本轮重新做逐值扫描。', '',
             '## 没查什么', '',
             '真实客户生产系统、其他项目/参数、认证/会话的黑盒迁移、完整B-017、其他安全域、质量结果、'
             '原生安全Run/共享占用/正式准入、独立复核均未覆盖；D6/D7/D8原报告限制继续有效。', '',
             '---', '平台RC7 / 质量模板v4保留 · 安全旁页B-017汇编 ' + VERSION + ' · 生成于 ' + result['generated_at'], '']
    return '\n'.join(lines).encode('utf-8')


def readme():
    return ('先看 report.md：四个来源分别查了什么、查出什么、没查什么。\n'
            '自测，未经独立复核；合成样例和第三方自部署靶场不是客户生产目标。\n'
            'D6/D7/D8历史报告：original/sources/previous/report.md\n'
            'B-017本轮：views/b017/<analysis_id>/report.md（按原件显示实际执行状态）\n'
            'B-017缺SQL trace：只能无法判定，可保留HTTP候选。\n'
            '校验：manifest.json；来源：result.json；映射：mapping.v3.json。\n'
            '组件、样例、输入和请求分母不混算。\n'
            '本包形态扫描不等于全包逐值扫描。\n'
            'Docker API级收尾不冒称VM内OS或应用事务核验。\n'
            '旧版、原件、原映射12条边保留；未接原生Run。\n').encode('utf-8')

def execution_view(current, item):
    """Accurate front-page status; preserve the original RC1 report byte-for-byte."""
    e = item['evaluation']
    prefix = 'original/sources/b017/' + e['analysis_id'] + '/'
    collection = json.loads(current['original/collection.json'])
    ready_ids = collection.get('readiness_request_ids')
    ready_count = len(ready_ids) if isinstance(ready_ids, list) else None
    reason = collection.get('aborted_reason')
    view = 'views/b017/' + e['analysis_id'] + '/report.md'
    link = lambda name: posixpath.relpath(prefix+name, posixpath.dirname(view))
    lines = ['# 安全检查报告 · B-017 / OWASP Juice Shop', '',
             '**' + e['normalized_value'] + ' · 自测，未经独立复核。**', '',
             '正式请求已启动 ' + str(e['formal_started']) + ' / 计划15；已回收正式响应观察记录 ' + str(e['formal_completed']) + '。',
             '就绪尝试：' + ('未知' if ready_count is None else str(ready_count)) + '；原采集停止原因：`' + str(reason) + '`。', '',
             '正式请求为0时，本页不把缺trace写成已经执行后的无法判定；本轮不能形成HTTP候选或漏洞结论。' if e['normalized_code']=='not_executed' else 'HTTP差分只能作为候选；缺运行期SQL trace，不能确认漏洞或安全阴性结论。', '',
             '## 就绪原件', '', '| 请求 | HTTP | 记录原因 | 证据 |', '| --- | --- | --- | --- |']
    if isinstance(ready_ids, list):
        for request_id in ready_ids:
            name = 'original/http/'+request_id+'/response.json'
            observation = json.loads(current[name])
            status = '未取得响应' if observation['status'] is None else str(observation['status'])
            lines.append('| '+request_id+' | '+status+' | '+str(observation['error'])+' | [响应观察]('+link(name)+') |')
    lines += ['', '## 收尾与限制', '',
              '原容器及internal网络已按Docker API停止/非强制移除；[原收尾事实]('+link('original/management/closure.json')+')。VM内独立OS/cgroup、应用SQLite关闭/待事务仍未确认。',
              '未扫描公网；未执行原Kali/D8或其他方法。一个项目、一个输入，不代表完整B-017的2–3项目出口。误报率/漏检率/阴性分母未盘点。', '',
              '## 来源与保密', '', '[原采集清单]('+link('original/collection.json')+') · [原四值结果]('+link('result.json')+') · [原报告]('+link('report.md')+') · [逐值覆盖]('+link('literal-scan.json')+')', '',
              '原RC1内页副标题固定写“无法判定”，这是展示缺陷；原结构化值为未执行时，本页按原件显示未执行。旧报告不覆盖，不改已发生事实。',
              '已观测秘密集合为空时逐值检查不适用，不证明没有未知秘密；后生字段闭合与全包形态核验另列，未做全包逐值比对。', '',
              '执行工具0.1.0rc1；本页为0.1.0rc2离线展示修订，没有新增目标请求。', '']
    return view, '\n'.join(lines).encode('utf-8')


def assemble(workspace, baseline, source_archive, source_sha256, output):
    started = time.monotonic()
    workspace, baseline = Path(workspace).resolve(), Path(baseline).resolve()
    source_archive, output = Path(source_archive).resolve(), Path(output).resolve()
    need(HERE.is_relative_to(workspace / 'releases'), 'frozen_merger_required')
    need(output.parent == workspace / 'runtime/security-delivery' and not output.exists()
         and not output.with_suffix('.zip').exists(), 'new_delivery_output_required')
    need(filemap(HERE) == read(baseline)['files'], 'merger_file_set_changed')
    deps = read(HERE / 'dependencies.lock.json')
    release, producer_baseline = workspace / deps['producer_release'], workspace / deps['producer_baseline']
    need(sha(producer_baseline.read_bytes()) == deps['producer_baseline_sha256'], 'producer_baseline_changed')
    need(sha(Path(sys.executable).read_bytes()) == deps['python_executable_sha256'], 'merger_runtime_changed')
    need(source_archive.is_relative_to(workspace / 'runtime/b017'), 'b017_archive_scope')
    sys.path.insert(0, str(release))
    import delivery
    verified = delivery.inspect_archive(source_archive, source_sha256, release, producer_baseline)
    item = verified['result']
    need(item['evidence_origin'] == 'third_party_self_hosted_blackbox', 'b017_source_origin_mismatch')
    old_path = workspace / 'runtime/security-delivery/delivery-v3.zip'
    need(sha(old_path.read_bytes()) == LEGACY_SHA == deps['legacy_archive_sha256'], 'legacy_archive_changed')
    with zipfile.ZipFile(old_path) as z:
        previous = {n: z.read(n) for n in z.namelist()}
    previous_result = json.loads(previous['result.json'])
    old_mapping = json.loads(previous['mapping.v2.json'])
    mapping = read(HERE / 'mapping.v3.json')
    for key in ('d6', 'd7', 'd8', 'labels', 'keep_raw_verdict_and_decision_basis',
                'never_add_component_sample_advisory_or_request_counts', 'native_evaluation'):
        need(mapping[key] == old_mapping[key], 'previous_mapping_edge_or_semantics_changed')
    need(sum(len(mapping[key]) for key in ('d6', 'd7', 'd8')) == 12, 'previous_mapping_edges_not_twelve')
    need(mapping['b017'] == {'inconclusive': 'inconclusive', 'not_executed': 'not_run'}, 'unsupported_b017_mapping')
    members = {'original/sources/previous/' + n: r for n, r in previous.items()}
    with zipfile.ZipFile(source_archive) as z:
        current = {n: z.read(n) for n in z.namelist()}
    prefix = 'original/sources/b017/' + item['evaluation']['analysis_id'] + '/'
    members.update({prefix + n: r for n, r in current.items()})
    bound_source_names = set(members)
    view_name, view_bytes = execution_view(current, item)
    members[view_name] = view_bytes
    groups = dict(previous_result['groups'])
    e = item['evaluation']
    groups['b017_blackbox'] = {'target_ref': 'owasp_juice_shop_20_3_0', 'unit': 'blackbox_input',
                              'denominator': 1, 'projects_executed': item['real_sample_executions'],
                              'formal_started': e['formal_started'], 'formal_completed': e['formal_completed'],
                              'normalized_code': mapping['b017'][e['normalized_code']],
                              'normalized_value': e['normalized_value'], 'candidate': e['candidate'],
                              'false_positive_rate': None, 'false_negative_rate': None,
                              'rate_unknown_reason': '阴性样本与完整误报/漏检分母未盘点',
                              'native_platform_run': False}
    result = {'schema': 'security-sidecar-b017-summary/v1', 'generated_at': datetime.now(timezone.utc).isoformat(),
              'purpose': '离线汇编固定历史三源与本批B-017真实黑盒原件', 'groups': groups,
              'b017_item': item, 'native_platform_run': False, 'quality_results_included': False,
              'previous_archive_sha256': LEGACY_SHA, 'b017_archive_sha256': source_sha256,
              'new_target_requests_by_merge': 0, 'new_advisory_queries': 0,
              'whole_package_literal_scanned': False, 'independent_review': False}
    members['result.json'] = encoded(result)
    members['report.md'] = report(result)
    members['README.txt'] = readme()
    members['mapping.v3.json'] = (HERE / 'mapping.v3.json').read_bytes()
    members['manifest.json'] = delivery.encoded({'schema': 'security-sidecar-b017-manifest/v1',
        'files': [delivery.descriptor(n, r) for n, r in sorted(members.items())]})
    links = delivery.verify_links(members)
    delivery.budget(members)
    candidate = output.parent / ('.b017-unified-' + os.urandom(8).hex() + '.zip')
    delivery.write_zip(members, candidate)
    shapes = delivery.review_shapes(candidate, members, bound_source_names)
    need(time.monotonic() - started < 300 and sha(old_path.read_bytes()) == LEGACY_SHA
         and sha(source_archive.read_bytes()) == source_sha256 and filemap(HERE) == read(baseline)['files'],
         'merge_deadline_or_source_changed')
    output.mkdir(exist_ok=False)
    for name, raw in members.items():
        dest = output / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open('xb') as handle:
            handle.write(raw)
    archive = output.with_suffix('.zip')
    candidate.rename(archive)
    audit = {'schema': 'security-b017-export-audit/v1', 'generated_at': datetime.now(timezone.utc).isoformat(),
             'archive_sha256': sha(archive.read_bytes()), 'members': len(members),
             'source_members_copied': len(bound_source_names), 'old_mapping_edges_preserved': 12,
             'new_b017_mapping_edges': 2, 'links': links, 'broken_links': 0,
             'shape_review': shapes, 'whole_package_literal_scanned': False,
             'new_target_requests': 0, 'new_advisory_queries': 0, 'new_executions': 0,
             'elapsed_seconds': time.monotonic() - started, 'independent_review': False}
    with (output / 'export_audit.json').open('xb') as handle:
        handle.write(encoded(audit))
    return {'status': 'formal_security_delivery_ready', 'report': str(output / 'report.md'),
            'archive': str(archive), 'archive_sha256': audit['archive_sha256'],
            'members': len(members), 'links': links, 'new_target_requests': 0,
            'b017_real_sample_executions': item['real_sample_executions'],
            'elapsed_seconds': audit['elapsed_seconds']}


def main():
    p = argparse.ArgumentParser()
    for name in ('workspace', 'baseline', 'source-archive', 'source-sha256', 'output'):
        p.add_argument('--' + name, required=True)
    a = p.parse_args()
    result = assemble(a.workspace, a.baseline, a.source_archive, a.source_sha256, a.output)
    print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__':
    main()
