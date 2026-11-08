"""Bounded B-017 export. Recompute from sealed originals; never promote HTTP to SQL proof."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
import fnmatch
import hashlib
import io
import json
import math
import os
import posixpath
import re
import stat
import struct
import sys
import tempfile
import zipfile

from evaluate import evaluate_case, strict_json
import shape_scan

MAX_BYTES = 16 * 1024 * 1024
MAX_MEMBER = 4 * 1024 * 1024
MAX_MEMBERS = 4096
HEX = re.compile(r'^[0-9a-f]{64}$')
EXIT_FIELDS = {'schema', 'analysis_id', 'pid', 'start_token', 'executable_sha256', 'exit_code',
               'original_gone', 'streams_closed', 'observed_at'}
IDENTITY_FIELDS = {'schema', 'analysis_id', 'pid', 'start_token', 'executable_sha256'}
INDEX_FIELDS = {'schema', 'analysis_id', 'files'}
SCAN_FIELDS = {'schema', 'analysis_id', 'status', 'observed_secret_values',
               'known_secret_values_retained_until_scan', 'sealed_files',
               'private_material_found', 'passed', 'observed_at'}
GENERATED = {'result.json', 'manifest.json', 'report.md', 'README.txt'}


class ExportRefused(ValueError):
    pass


def need(value, name):
    if not value:
        raise ExportRefused(name)


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, indent=2) + '\n').encode('utf-8')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def descriptor(name, raw):
    return {'path': name, 'sha256': sha(raw), 'size_bytes': len(raw)}


def closed(value, fields, code):
    need(isinstance(value, dict) and set(value) == set(fields), code)


def relative(name):
    need(isinstance(name, str) and name and not name.startswith('/') and '\\' not in name and ':' not in name,
         'invalid_member_path')
    need(all(p not in {'', '.', '..'} and not p.endswith((' ', '.')) for p in name.split('/'))
         and not any(ord(c) < 32 for c in name), 'invalid_member_component')
    return name


def read_files(folder):
    folder = Path(folder)
    need(folder.is_dir() and not folder.is_symlink() and not getattr(folder.stat(), 'st_file_attributes', 0) & 1024,
         'unsafe_source_directory')
    output = {}
    folded = set()
    for path in sorted(folder.rglob('*')):
        need(not path.is_symlink() and not getattr(path.lstat(), 'st_file_attributes', 0) & 1024,
             'source_link_or_reparse_denied')
        if path.is_dir():
            continue
        need(path.is_file(), 'source_nonordinary_member')
        name = relative(path.relative_to(folder).as_posix())
        need(name.casefold() not in folded, 'source_casefold_collision')
        folded.add(name.casefold())
        need(path.stat().st_size <= MAX_MEMBER, 'source_member_budget')
        output[name] = path.read_bytes()
    budget(output)
    return output


def budget(members):
    need(1 <= len(members) <= MAX_MEMBERS and sum(map(len, members.values())) <= MAX_BYTES
         and max(map(len, members.values())) <= MAX_MEMBER, 'evidence_budget')


def filemap(folder):
    return {name: sha(raw) for name, raw in read_files(folder).items()}


def producer(release, baseline):
    release, baseline = Path(release).resolve(), Path(baseline).resolve()
    base = strict_json(baseline.read_bytes())
    need(filemap(release) == base['files'], 'producer_file_set_or_digest_changed')
    runtime = base.get('runtime', {})
    expected = runtime.get('executable_sha256', runtime.get('python_executable_sha256'))
    need(expected == sha(Path(sys.executable).read_bytes()), 'producer_runtime_changed')
    return release, baseline, base


def validate_rule(value, rule):
    """Every object, including nested ones, has an explicit frozen field set."""
    need(isinstance(rule, dict), 'invalid_frozen_rule')
    if 'oneOf' in rule:
        successes = 0
        for candidate in rule['oneOf']:
            try:
                validate_rule(value, candidate)
                successes += 1
            except ExportRefused:
                pass
        need(successes >= 1, 'public_union_shape_denied')
        return
    kind = rule.get('type')
    if kind == 'object':
        fields, optional = rule.get('fields'), set(rule.get('optional', []))
        need(isinstance(fields, dict) and optional <= set(fields), 'object_rule_not_closed')
        need(isinstance(value, dict) and not set(value) - set(fields) and set(fields) - optional <= set(value),
             'unknown_or_missing_public_field')
        for name, item in value.items():
            validate_rule(item, fields[name])
    elif kind == 'array':
        need(isinstance(value, list) and 'items' in rule, 'public_array_shape_denied')
        if 'maxItems' in rule:
            need(len(value) <= rule['maxItems'], 'public_array_budget')
        for item in value:
            validate_rule(item, rule['items'])
    elif kind == 'string':
        need(isinstance(value, str), 'public_string_shape_denied')
        if 'pattern' in rule:
            need(re.fullmatch(rule['pattern'], value) is not None, 'public_string_pattern_denied')
    elif kind == 'integer':
        need(type(value) is int, 'public_integer_shape_denied')
    elif kind == 'number':
        need(type(value) in {int, float} and math.isfinite(value), 'public_number_shape_denied')
    elif kind == 'boolean':
        need(type(value) is bool, 'public_boolean_shape_denied')
    elif kind == 'null':
        need(value is None, 'public_null_shape_denied')
    else:
        raise ExportRefused('unknown_frozen_rule_type')
    if 'enum' in rule:
        need(value in rule['enum'], 'public_value_not_in_frozen_enum')


def validate_originals(members, release, baseline):
    contracts = strict_json((release / 'public-contract.json').read_bytes())
    need(contracts.get('schema') == 'b017-public-fields/v1' and isinstance(contracts.get('paths'), list),
         'missing_frozen_public_contract')
    input_names = {'startup.yaml', 'business_rules.yaml', 'identity_data.yaml', 'source-binding.json', 'oracle.json'}
    for name, raw in members.items():
        if not name.startswith('original/'):
            continue
        tail = name[len('original/inputs/'):] if name.startswith('original/inputs/') else None
        if tail == 'tool-baseline.json':
            need(raw == baseline.read_bytes(), 'input_baseline_bytes_changed')
            continue
        if tail in input_names:
            need(raw == (release / tail).read_bytes(), 'frozen_input_bytes_changed')
            continue
        if name == 'original/management/collector-exit.json':
            value = strict_json(raw)
            closed(value, EXIT_FIELDS, 'unknown_collector_exit_field')
            need(value['schema'] == 'b017-collector-exit/v1' and value['exit_code'] == 0
                 and value['original_gone'] is True and value['streams_closed'] is True,
                 'collector_exit_not_confirmed')
            need(type(value['pid']) is int and value['pid'] > 0 and type(value['exit_code']) is int
                 and isinstance(value['start_token'], str) and value['start_token'].isdecimal()
                 and isinstance(value['observed_at'], str) and HEX.fullmatch(value['executable_sha256']),
                 'collector_exit_identity_invalid')
            continue
        # '*' names exactly one component; it must not admit nested hidden paths.
        def matches(pattern):
            actual, expected = name.split('/'), pattern.split('/')
            return len(actual) == len(expected) and all(fnmatch.fnmatchcase(a, p) for a, p in zip(actual, expected))
        rules = [entry['rule'] for entry in contracts['paths'] if matches(entry['pattern'])]
        need(len(rules) == 1, 'unclassified_or_ambiguous_public_member')
        if name.endswith('.jsonl'):
            need(raw.endswith(b'\n'), 'partial_public_journal')
            for line in raw.splitlines():
                validate_rule(strict_json(line), rules[0])
        elif name.endswith(('.json', '.yaml')):
            validate_rule(strict_json(raw), rules[0])
        else:
            raise ExportRefused('unclassified_public_encoding')


def binding(case, release, baseline):
    members = read_files(case)
    need(set(members) - set(GENERATED) == {n for n in members if n.startswith('original/')}
         | {'capture-index.json', 'literal-scan.json'}, 'unclassified_case_member')
    need('original/management/collector-exit.json' in members, 'collector_exit_fact_missing')
    required = {'original/scope.json', 'original/collection.json', 'original/management/closure.json',
                'original/management/collector-identity.json', 'original/management/secret-observation.json',
                'original/inputs/tool-baseline.json', 'original/inputs/startup.yaml',
                'original/inputs/business_rules.yaml', 'original/inputs/identity_data.yaml',
                'original/inputs/source-binding.json', 'original/inputs/oracle.json'}
    need(required <= set(members), 'required_public_original_missing')
    index, scan = strict_json(members['capture-index.json']), strict_json(members['literal-scan.json'])
    closed(index, INDEX_FIELDS, 'unknown_capture_index_field')
    closed(scan, SCAN_FIELDS, 'unknown_literal_scan_field')
    need(index['schema'] == 'b017-sealed-index/v1' and scan['schema'] == 'b017-literal-scan/v1', 'seal_schema_invalid')
    sealed = {n: r for n, r in members.items() if n.startswith('original/') and n != 'original/management/collector-exit.json'}
    descriptors = [descriptor(n, r) for n, r in sorted(sealed.items())]
    need(index['files'] == descriptors, 'sealed_original_set_or_bytes_changed')
    scanned = dict(sealed, **{'capture-index.json': members['capture-index.json']})
    need(scan['sealed_files'] == [descriptor(n, r) for n, r in sorted(scanned.items())], 'literal_scan_coverage_not_exact')
    count = scan['observed_secret_values']
    need(type(count) is int and count >= 0 and scan['private_material_found'] is False and scan['passed'] is True,
         'literal_scan_not_admissible')
    if count:
        need(scan['status'] == 'scanned' and scan['known_secret_values_retained_until_scan'] is True,
             'secret_holder_or_scan_missing')
    else:
        need(scan['status'] == 'not_applicable_empty_observed_set', 'empty_scan_misrepresented_as_secret_proof')
    validate_originals(sealed | {'original/management/collector-exit.json': members['original/management/collector-exit.json']}, release, baseline)
    scope = strict_json(members['original/scope.json'])
    source = strict_json((release / 'source-binding.json').read_bytes())
    identity = strict_json((release / 'identity_data.yaml').read_bytes())
    need(scope.get('source_binding_sha256') == sha((release / 'source-binding.json').read_bytes())
         and scope.get('tool_baseline_sha256') == sha(baseline.read_bytes()), 'scope_producer_or_source_binding_changed')
    need(scope.get('schema') == 'b017-scope/v1' and scope.get('profile_id') == 'b017-desktop-sqli-v1'
         and scope.get('formal_expected') == 15 and scope.get('trace_delivery') == 'absent', 'scope_method_profile_invalid')
    need(scope.get('authority_ref') == identity['authority_ref'] and scope.get('target_ref') == source['target_ref']
         and scope.get('version') == source['version'] and scope.get('evidence_origin') == 'controlled_run',
         'scope_authority_target_or_origin_mismatch')
    collection = strict_json(members['original/collection.json'])
    formal_ids, ready_ids = collection['formal_request_ids'], collection.get('readiness_request_ids', [])
    need(isinstance(formal_ids, list) and isinstance(ready_ids, list)
         and all(isinstance(r, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,119}', r)
                 for r in formal_ids + ready_ids)
         and len(set(formal_ids + ready_ids)) == len(formal_ids + ready_ids), 'http_request_set_ambiguous')
    expected_http = {'original/http/' + rid + '/' + filename for rid in formal_ids + ready_ids
                     for filename in ('request.json', 'response.json', 'body.json')}
    need({n for n in members if n.startswith('original/http/')} == expected_http,
         'unclassified_or_missing_http_member')
    if 'formal_requests_started' in collection:
        need(collection['formal_requests_started'] == len(formal_ids)
             and collection['formal_responses_completed'] == len(formal_ids)
             and collection['readiness_requests_started'] == len(ready_ids)
             and collection['readiness_responses_completed'] == len(ready_ids), 'collection_count_mismatch')
    result = evaluate_case(Path(case))
    need(result['analysis_id'] == index['analysis_id'] == scan['analysis_id'], 'case_identity_not_bound')
    need(result['normalized_code'] in {'inconclusive', 'not_executed'}, 'unsupported_finding_escalation')
    exit_fact = strict_json(members['original/management/collector-exit.json'])
    need(exit_fact['analysis_id'] == result['analysis_id'], 'collector_exit_case_binding')
    holder = strict_json(members['original/management/collector-identity.json'])
    closed(holder, IDENTITY_FIELDS, 'unknown_collector_identity_field')
    need(holder['schema'] == 'b017-collector-identity/v1' and holder['analysis_id'] == result['analysis_id']
         and all(holder[key] == exit_fact[key] for key in ('pid', 'start_token', 'executable_sha256'))
         and holder['executable_sha256'] == sha(Path(sys.executable).read_bytes()),
         'postscan_collector_identity_source_mismatch')
    secret_observation = strict_json(members['original/management/secret-observation.json'])
    need(secret_observation['analysis_id'] == result['analysis_id']
         and secret_observation['observed_distinct_scan_values'] == count
         and secret_observation['first_disk_handling'] == 'sensitive_header_values_never_written'
         and secret_observation['body_policy'] == 'closed_product_fields_known_value_and_shape_refusal',
         'secret_observed_set_or_handling_not_bound')
    closure = strict_json(members['original/management/closure.json'])
    need(closure.get('analysis_id') == result['analysis_id'] and closure.get('status') == 'confirmed'
         and all(closure.get(k) is True for k in ('container_removed', 'network_removed',
                    'container_inspect_not_found', 'network_inspect_not_found', 'published_endpoint_absent')),
         'cleanup_unknown_or_removal_unconfirmed')
    need(closure.get('os_independent_verified') is False
         and closure.get('application_database_closed') is None
         and closure.get('application_pending_transaction') is None,
         'unsupported_OS_or_application_transaction_claim')
    state = closure.get('exit_state')
    need(isinstance(state, dict) and state.get('running') is False and state.get('pid') == 0
         and state.get('status') == 'exited', 'container_exit_fact_unconfirmed')
    return members, result, scan, closure


def project_result(evaluation, scan, closure, generated_at):
    return {'schema': 'b017-export-result/v1', 'generated_at': generated_at,
            'evaluation': evaluation, 'evidence_origin': 'third_party_self_hosted_blackbox',
            'real_sample_executions': None if evaluation['formal_started'] is None else
                                      (1 if evaluation['formal_started'] else 0),
            'secret_verification': {'sealed_files_covered': len(scan['sealed_files']),
                'observed_secret_values': scan['observed_secret_values'], 'literal_status': scan['status'],
                'postscan_closed_and_source_bound': 1, 'whole_package_literal_scanned': False},
            'cleanup': closure, 'review': '自测，未经独立复核',
            'native_platform_run': False, 'new_detection_by_export': False}


def render(result):
    e = result['evaluation']
    candidate = '有HTTP候选' if e['candidate'] else '无满足全部对照的HTTP候选'
    lines = ['# 安全检查报告 · OWASP Juice Shop / B-017首轮', '',
             '**自测，未经独立复核。无法判定：缺运行期SQL执行trace。**', '',
             '目标：OWASP Juice Shop v20.3.0 / 本机受控副本；一个商品搜索输入。',
             '本次为B-017独立黑盒演练，不是D8重跑，也不是客户生产目标。', '',
             '## 查了什么、查出什么', '',
             '3轮布尔差分及字面对照；正式请求已启动 ' + str(e['formal_started']) +
             ' / 计划15，已回收响应观察记录 ' + str(e['formal_completed']) + '。响应记录包含错误情形，HTTP有效性另见逐轮对照。', '',
             '**' + e['normalized_value'] + ' · ' + candidate + '**。HTTP差异不升级成SQL注入确认或安全阴性结论。', '',
             '| 轮次 | 正常前后稳定 | 字面对照有效 | 布尔差分候选 | 请求证据 |',
             '| --- | --- | --- | --- | --- |']
    for row in e['rounds']:
        refs = []
        for role, obs in row['requests'].items():
            if obs['request_id']:
                refs.append('[' + role + '](' + obs['response'] + ')')
        lines.append('| ' + str(row['round']) + ' | ' + str(row['baseline_stable']) + ' | ' +
                     str(row['controls_valid']) + ' | ' + str(row['candidate']) + ' | ' + ' · '.join(refs) + ' |')
    lines += ['', '## 证据与摘要', '',
              '[范围](./original/scope.json) · [集合与实际数量](./original/collection.json) · '
              '[封存清单/证据文件摘要](./capture-index.json) · [逐值范围收据](./literal-scan.json) · '
              '[Docker收尾事实](./original/management/closure.json) · [采集器退出](./original/management/collector-exit.json)', '',
              '响应正文摘要取各response.json的body_sha256；证据文件摘要见capture-index/manifest，二者语义不同。'
              'HTTP为首次落盘前保密处理观察，非完整raw报文。', '',
              '## 没查什么', '',
              '没有SQL trace，确认漏洞与安全阴性结论均不开放。仅一个具名阳性目标，阴性样本、误报/漏检分母尚未盘点，不能写0%。'
              '未测认证、其他接口、其他项目或公网目标；完整B-017要求2–3项目，尚未覆盖。', '',
              '收尾仅Docker API层事实；VM内独立OS/cgroup核验、应用SQLite关闭/待事务保持未知。无只读根保证。', '',
              '## 秘密核验范围', '',
              '封存集合覆盖 ' + str(result['secret_verification']['sealed_files_covered']) + ' 文件；已观测待扫值 ' +
              str(result['secret_verification']['observed_secret_values']) + '；状态 ' + result['secret_verification']['literal_status'] +
              '。空集合不证明没有未知秘密；后生采集器退出记录按封闭字段和来源核对；整个公开ZIP另做形态扫描，未做全包逐值比对。', '',
              '## 复测对比', '', '本轮首个B-017目标，无绑定修复对比。', '',
              '[结构化结果](./result.json) · [成员摘要](./manifest.json) · [阅读指南](./README.txt)', '',
              '---', '平台RC7 / 质量模板v4保留 · B-017旁页v1 · 生成于 ' + result['generated_at'], '']
    return '\n'.join(lines).encode('utf-8')


def readme():
    return ('先看 report.md：查了什么、查出什么、没查什么。\n'
            '本包为B-017首轮，自测，未经独立复核。\n'
            '目标为本机自部署的第三方开源Juice Shop，不是客户生产系统。\n'
            'HTTP候选不等于已确认SQL注入；缺trace保持无法判定。\n'
            '原件：original/inputs、original/http、original/management。\n'
            '校验：manifest.json；封存范围：capture-index.json。\n'
            '秘密范围：literal-scan.json，空已知集合不是秘密保密证明。\n'
            '资源收尾仅Docker API层，OS/cgroup和应用事务证据未覆盖。\n').encode('utf-8')


def write_zip(members, path):
    budget(members)
    with zipfile.ZipFile(path, 'x', compression=zipfile.ZIP_STORED, allowZip64=False) as z:
        for name, raw in sorted(members.items()):
            relative(name)
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            info.compress_type = zipfile.ZIP_STORED
            z.writestr(info, raw)


def verify_links(members):
    count = 0
    for name, raw in members.items():
        if not name.endswith('.md'):
            continue
        for ref in re.findall(r'\]\(([^)]+)\)', raw.decode('utf-8')):
            if re.match(r'^(?:https?://|#)', ref):
                continue
            from urllib.parse import unquote
            ref = unquote(ref.split('#')[0])
            need(not re.match(r'^(?:[A-Za-z]:|/|\\)', ref), 'absolute_report_link')
            target = posixpath.normpath(posixpath.join(posixpath.dirname(name), ref))
            need(not target.startswith('../') and target in members, 'broken_report_link')
            count += 1
    return count


def _shape_allowed_values(members, bound_source_names):
    # Exact producer-policy constant, also checked against the original record.
    values = {b'closed_product_fields_known_value_and_shape_refusal'}
    for name, raw in members.items():
        values.add(sha(raw).encode('ascii'))
        # Canonical, classified members are the only admissible relative
        # evidence destinations. Long path fragments are not credential values.
        for candidate_name in (name, './' + name):
            for kind, pattern in shape_scan.PATTERNS:
                if kind in {'lowercase_hex_64', 'long_base64'}:
                    values.update(match.group() for match in pattern.finditer(candidate_name.encode('utf-8')))
        if name.startswith('original/inputs/'):
            # validate_originals proved these complete bytes equal the frozen
            # producer inputs/baseline. They may contain the producer's filemap.
            for kind, pattern in shape_scan.PATTERNS:
                if kind in {'lowercase_hex_64', 'long_base64'}:
                    values.update(match.group() for match in pattern.finditer(raw))
        if name in bound_source_names:
            for _, pattern in shape_scan.PATTERNS:
                values.update(match.group() for match in pattern.finditer(raw))
            continue
        if name.endswith('.json'):
            try:
                value = strict_json(raw)
            except ValueError:
                continue
            def visit(item, key=''):
                if isinstance(item, dict):
                    for k, v in item.items():
                        # This helper is reached only after recursive schema or exact-byte
                        # derived validation. Field names are code-bound public constants.
                        values.add(k.encode('utf-8'))
                        visit(v, k)
                elif isinstance(item, list):
                    for v in item:
                        visit(v, key)
                elif isinstance(item, str) and (key.endswith(('_sha256', '_digest')) or key in
                         {'sha256', 'digest', 'container_id', 'network_id', 'image_id', 'id', 'Id', 'ID',
                          'endpoint_ids', 'endpoints'}):
                    token = item.removeprefix('sha256:')
                    if HEX.fullmatch(token):
                        values.add(token.encode('ascii'))
            visit(value)
    return values


def review_shapes(path, members, bound_source_names=()):
    """Bound source exemption is only for already pinned legacy archives, never new HTTP."""
    scan = shape_scan.scan_public_zip(path)
    allowed = _shape_allowed_values(members, set(bound_source_names))
    names = sorted(members)
    raw = Path(path).read_bytes()
    with zipfile.ZipFile(path) as z:
        infos = z.infolist()
    explanations = []
    ranges = []
    for info in infos:
        start = info.header_offset
        need(raw[start:start + 4] == b'PK\x03\x04', 'noncanonical_zip_local_header')
        nlen, xlen = struct.unpack_from('<HH', raw, start + 26)
        ranges.append((start + 30, start + 30 + nlen, start + 30 + nlen + xlen,
                       start + 30 + nlen + xlen + info.file_size))
    central_names = []
    central = raw.find(b'PK\x01\x02', ranges[-1][3])
    for info in infos:
        need(central >= 0 and raw[central:central + 4] == b'PK\x01\x02', 'canonical_directory_missing')
        nlen, xlen, clen = struct.unpack_from('<HHH', raw, central + 28)
        central_names.append((central + 46, central + 46 + nlen))
        central += 46 + nlen + xlen + clen
    for hit in scan['shape_hits']:
        index, location, offset = hit['member_index'], hit['location'], hit['byte_offset']
        if location == 'archive_raw_bytes':
            mapped = None
            for i, (nstart, nend, bstart, bend) in enumerate(ranges):
                if nstart <= offset and offset + hit['byte_length'] <= nend:
                    mapped = (i, 'member_name', offset - nstart)
                    break
                if bstart <= offset and offset + hit['byte_length'] <= bend:
                    mapped = (i, 'member_body', offset - bstart)
                    break
            if mapped is None:
                for i, (nstart, nend) in enumerate(central_names):
                    if nstart <= offset and offset + hit['byte_length'] <= nend:
                        mapped = (i, 'member_name', offset - nstart)
                        break
            need(mapped is not None, 'unclassified_zip_metadata_shape')
            index, location, offset = mapped
        need(index is not None and index < len(names), 'unclassified_shape_location')
        name = names[index]
        if location == 'member_name':
            token = name.encode('utf-8')[offset:offset + hit['byte_length']]
            need(hit['kind'] in {'lowercase_hex_64', 'long_base64'}, 'unsafe_shape_in_member_name')
            basis = 'canonical-bound-member-name'
        elif location == 'member_body':
            token = members[name][offset:offset + hit['byte_length']]
            if name in bound_source_names:
                basis = 'byte-identical-member-from-pinned-verified-legacy-archive'
            else:
                need(hit['kind'] in {'lowercase_hex_64', 'long_base64'} and token in allowed,
                     'unexplained_public_secret_shape')
                basis = 'source-bound-public-constant-digest-or-relative-path'
        else:
            raise ExportRefused('noncanonical_shape_metadata')
        need(hit['kind'] != 'private_key_marker', 'private_key_material_denied')
        explanations.append({**hit, 'basis': basis})
    return {'scan': scan, 'explanations': explanations, 'unexplained_shape_hits': 0}


def _members(case, release, baseline, generated_at):
    original, evaluation, scan, closure = binding(case, release, baseline)
    source = {n: r for n, r in original.items() if n not in GENERATED}
    result = project_result(evaluation, scan, closure, generated_at)
    members = dict(source)
    members['result.json'] = encoded(result)
    members['report.md'] = render(result)
    members['README.txt'] = readme()
    members['manifest.json'] = encoded({'schema': 'b017-evidence-manifest/v1',
                                      'files': [descriptor(n, r) for n, r in sorted(members.items())]})
    return members, result


def deliver(case, output, producer_release, producer_baseline):
    release, baseline, _ = producer(producer_release, producer_baseline)
    case, output = Path(case).resolve(), Path(output).resolve()
    need(not output.exists() and not output.with_suffix('.zip').exists(), 'refuse_historical_overwrite')
    members, result = _members(case, release, baseline, datetime.now(timezone.utc).isoformat())
    links = verify_links(members)
    output.parent.mkdir(parents=True, exist_ok=True)
    candidate = output.parent / ('.b017-candidate-' + os.urandom(8).hex() + '.zip')
    write_zip(members, candidate)
    shapes = review_shapes(candidate, members)
    need(filemap(release) == strict_json(baseline.read_bytes())['files'], 'producer_changed_during_export')
    source_after = read_files(case)
    need(all(source_after.get(n) == r for n, r in members.items() if n not in GENERATED), 'source_changed_during_export')
    output.mkdir(exist_ok=False)
    for name, raw in members.items():
        destination = output / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open('xb') as handle:
            handle.write(raw)
    archive = output.with_suffix('.zip')
    candidate.rename(archive)
    audit = {'schema': 'b017-export-audit/v1', 'archive_sha256': sha(archive.read_bytes()),
             'members': len(members), 'links': links, 'broken_links': 0,
             'whole_package_literal_scanned': False, 'shape_review': shapes,
             'new_target_requests': 0, 'independent_review': False}
    with (output / 'export_audit.json').open('xb') as handle:
        handle.write(encoded(audit))
    return {'schema': 'b017-export-receipt/v1', 'status': 'exported',
            'analysis_id': result['evaluation']['analysis_id'], 'report': str(output / 'report.md'),
            'archive': str(archive), 'archive_sha256': audit['archive_sha256'],
            'members': len(members), 'links': links, 'normalized_code': result['evaluation']['normalized_code']}


def inspect_archive(path, expected_sha256, producer_release, producer_baseline):
    release, baseline, _ = producer(producer_release, producer_baseline)
    path = Path(path)
    need(path.is_file() and not path.is_symlink() and sha(path.read_bytes()) == expected_sha256,
         'import_archive_digest_mismatch')
    shape_scan.scan_public_zip(path)
    with zipfile.ZipFile(path) as z:
        infos, names = z.infolist(), z.namelist()
        need(names == sorted(names) and len(set(names)) == len(names) and not z.comment
             and all(i.compress_type == zipfile.ZIP_STORED and not i.extra and not i.comment for i in infos),
             'noncanonical_import_archive')
        members = {n: z.read(n) for n in names}
    manifest = strict_json(members['manifest.json'])
    closed(manifest, {'schema', 'files'}, 'unknown_manifest_field')
    need(manifest['schema'] == 'b017-evidence-manifest/v1' and manifest['files'] ==
         [descriptor(n, r) for n, r in sorted(members.items()) if n != 'manifest.json'], 'manifest_set_or_digest_mismatch')
    saved = strict_json(members['result.json'])
    # Keep disposable import bytes beside the supplied local archive instead of
    # depending on a sandbox's potentially non-writable system TEMP.
    with tempfile.TemporaryDirectory(prefix='b017-import-', dir=path.parent) as name:
        folder = Path(name)
        for n, r in members.items():
            relative(n)
            if n in GENERATED:
                continue
            target = folder / n
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(r)
        expected, result = _members(folder, release, baseline, saved['generated_at'])
        need(expected == members, 'saved_result_report_or_unclassified_member_cannot_override_originals')
        shapes = review_shapes(path, members)
    return {'schema': 'b017-import-verification/v1', 'archive_sha256': expected_sha256,
            'members': len(members), 'links': verify_links(members), 'result': result,
            'originals_recomputed': True, 'shape_hits_explained': len(shapes['explanations']),
            'new_target_requests': 0}
