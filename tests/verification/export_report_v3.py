# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Read-only export of the three historical RC2 runs with frozen template v1.

The default mode is prepare-only. --execute requires the already available
local database and never starts a database, service, target, or new Run.
--check validates existing deliveries offline. Old reports are never replaced.
ZIP is the delivery artifact; directories are checked build outputs.
"""
from __future__ import annotations
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

import argparse
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import sys
import tomllib
from uuid import uuid4

import export_report_v2 as previous

ROOT, RC2_RESULT, SCENARIOS = previous.ROOT, previous.RC2_RESULT, previous.SCENARIOS
ExportError = previous.ExportError
regular, read, sha, now = previous.regular, previous.read, previous.sha, previous.now
write_new, json_bytes = previous.write_new, previous.json_bytes


def historical_execution_source(result_path, result, summary_path):
    """Resolve old execution version from verified local acceptance records.

    The old Run manifest did not carry a platform version. This mapping is
    explicitly local acceptance provenance, never claimed as a signed field.
    """
    sys.path.insert(0, str(working_path(ROOT, 'platform/src')))
    from quality_platform.release import verify_release
    summary_path = regular(summary_path)
    summary = read(summary_path)
    result_path = regular(result_path)
    version = summary.get('release')
    if (summary.get('kind') != 'd2_delivery_summary' or summary.get('passed') is not True
            or not isinstance(version, str) or not re.fullmatch(r'\d+\.\d+\.\d+(?:rc\d+)?', version)
            or regular(summary.get('d2_acceptance_path', '')) != result_path
            or summary.get('d2_acceptance_sha256') != sha(result_path)):
        raise ExportError('REPORT_HISTORICAL_ACCEPTANCE_MAPPING_INVALID')
    runs = {item['run_id'] for item in result['runs']}
    references = summary.get('final_references', [])
    if (len(references) != 3 or {item.get('run_id') for item in references} != runs
            or any(item.get('available') is not True for item in references)):
        raise ExportError('REPORT_HISTORICAL_RUN_MAPPING_INVALID')
    baseline_path = regular(ROOT / ('runtime/d2/baselines/platform-' + version + '.json'))
    archive = regular(ROOT / ('releases/platform-' + version), directory=True)
    checked = verify_release(archive, baseline_path)
    # Corroborate the delivery mapping with the original pre-execution check.
    release_checks = [check.get('observation', {}).get('release')
        for group in result.get('groups', []) for check in group.get('checks', [])
        if check.get('check') == 'real_postgresql16_and_locked_dependencies']
    metadata = tomllib.loads((archive / 'pyproject.toml').read_text(encoding='utf-8'))
    if (summary.get('baseline_sha256') != checked['baseline_sha256']
            or checked['platform_files_checked'] != 23 or release_checks != [checked]
            or metadata.get('project', {}).get('version') != version):
        raise ExportError('REPORT_HISTORICAL_RELEASE_BINDING_INVALID')
    source_hashes = {str(summary_path): sha(summary_path), str(baseline_path): sha(baseline_path)}
    source_hashes.update({str(path): sha(path) for path in archive.rglob('*') if path.is_file()})
    return {'version': version, 'source_kind': 'local_acceptance_record_mapping',
        'source_label': '本机 D2 验收结果 ' + sha(result_path) + ' / 原始基线 '
            + checked['baseline_sha256'] + '，已核对本 Run 归属（原运行 manifest 未记录版本字段）',
        'acceptance_sha256': sha(result_path), 'baseline_sha256': checked['baseline_sha256'],
        'archived_files_checked': checked['platform_files_checked'], 'run_ids': sorted(runs)}, source_hashes


def prior_report_hashes():
    root = regular(ROOT / 'runtime/d2/report-v2', directory=True)
    previous.check_export(root)
    return {str(path): sha(path) for path in root.rglob('*') if path.is_file()}


def report_metadata(markdown):
    footer = markdown.rsplit('\n---\n', 1)[-1]
    match = re.search(r'^执行平台 (\S+) · 报告生成器 (\S+) · 报告模板 (\S+) · 生成于 (\S+)$', footer, re.MULTILINE)
    digest = re.search(r'^模板文件摘要（SHA256）：([0-9a-f]{64})$', footer, re.MULTILINE)
    if not match or not digest:
        raise ExportError('REPORT_SELF_METADATA_REQUIRED')
    try:
        parsed = datetime.fromisoformat(match[4])
        if not match[4].endswith('Z') or parsed.utcoffset() is None:
            raise ValueError
    except ValueError:
        raise ExportError('REPORT_GENERATION_UTC_REQUIRED') from None
    return {'execution_platform_version': match[1], 'generator_version': match[2],
            'template_version': match[3], 'generated_at': match[4], 'template_sha256': digest[1]}


def verify_bundle(package, expected, metadata):
    checked = previous.verify_bundle(package, expected)
    markdown = (package / 'report.md').read_text(encoding='utf-8')
    if report_metadata(markdown) != metadata:
        raise ExportError('REPORT_SELF_METADATA_MISMATCH')
    if ('本报告执行 1 项 / 当前已实现 1 项（当前已实现 HTTP 检查能力）' not in markdown
            or '状态码与所列字段全部相等，且本次实例绑定已核实；不做业务正确性判断。' not in markdown
            or '判定值固定为：观察一致 / 观察不一致 / 错误 / 未执行。' not in markdown):
        raise ExportError('REPORT_V3_CUSTOMER_CONTRACT_REQUIRED')
    return {**checked, 'self_metadata_verified': True, 'coverage_and_verdict_contract_verified': True}


def execute(result_path, output_root, settings_path, client_path, summary_path):
    sys.path.insert(0, str(working_path(ROOT, 'platform/src')))
    from quality_platform.d2_common import fingerprint
    from quality_platform.d2_control import Repository
    from quality_platform.d2_evidence import render_report, report_template_metadata
    result, source_hashes = previous.inspect_inputs(result_path)
    historical, frozen_hashes = historical_execution_source(result_path, result, summary_path)
    source_hashes.update(frozen_hashes)
    source_hashes.update(prior_report_hashes())
    output_root = regular(output_root, directory=True, missing=True)
    regular(output_root.parent, directory=True)
    if output_root.exists() and any(output_root.iterdir()):
        raise ExportError('REPORT_EXPORT_DIRECTORY_NOT_EMPTY')
    output_root.mkdir(exist_ok=True)
    stage = output_root / ('.staging-' + uuid4().hex)
    stage.mkdir()
    audit = {'kind': 'd2_report_v3_template_v1_export', 'started_at': now(), 'passed': False,
        'new_execution': False, 'runtime_AVs_executed': 0, 'attestations_issued': 0,
        'D3_execution_started_by_export': False, 'delivery_artifact': 'zip',
        'directories_are': 'checked build outputs; ZIP is immutable delivery',
        'historical_execution_source': historical, 'template': report_template_metadata(),
        'packages': [], 'original_sources': source_hashes,
        'preserved_evidence_may_contain_historical_os_paths': True}
    try:
        settings, client = read(settings_path), read(client_path)
        repo, operator = Repository(settings), fingerprint(client['cert'])
        before = previous.database_counts(repo, operator)
        audit['database_entity_counts_before'] = before
        for item in result['runs']:
            scenario, run_id = item['scenario'], item['run_id']
            view = repo.report(operator, run_id)
            if (view.get('observation') is None or view['observation'].get('observation_id') != item['observation_id']
                    or view.get('verification', {}).get('available') is not True
                    or not isinstance(view.get('run', {}).get('report_context'), dict)):
                raise ExportError('REPORT_AUTHORIZED_COMMITTED_CONTEXT_REQUIRED')
            context = view['run']['report_context']
            context['execution_platform_version'] = historical['version']
            context['execution_platform_version_source'] = historical['source_label']
            coverage = context.get('coverage', {})
            if (coverage.get('implemented_check_count') != 1 or not coverage.get('source_ref')
                    or coverage.get('scope') != '当前已实现 HTTP 检查能力'):
                raise ExportError('REPORT_REGISTERED_CAPABILITY_COVERAGE_REQUIRED')
            # Re-render after the independently verified historical mapping.
            markdown = render_report(view['run'], view['observation'], view['verification'])
            own_metadata = report_metadata(markdown)
            template = audit['template']
            if (own_metadata['execution_platform_version'] != 'v' + historical['version']
                    or own_metadata['generator_version'] != 'v' + template['generator_version']
                    or own_metadata['template_version'] != template['version']
                    or own_metadata['template_sha256'] != template['sha256']):
                raise ExportError('REPORT_RENDERER_OR_HISTORY_METADATA_MISMATCH')
            with repo.connect() as c:
                ws, scope = repo.principal(c, operator, 'operator')
                index = c.execute('SELECT i.reference FROM d2.observation_index i JOIN d2.runs r USING(run_id) WHERE r.run_id=%s AND r.workspace_id=%s AND r.scope_id=%s', (run_id, ws, scope)).fetchone()
            if not index:
                raise ExportError('REPORT_COMMITTED_REFERENCE_MISSING')
            reference = index['reference']
            verified = repo.store.verify(reference)
            if verified.get('available') is not True:
                raise ExportError('REPORT_SOURCE_BYTES_UNAVAILABLE')
            source = regular(verified['evidence_directory'], directory=True)
            expected = previous.expected_evidence(reference, source)
            package = stage / scenario
            package.mkdir()
            for name, values in expected.items():
                inside = PurePosixPath(name).relative_to('evidence/' + run_id)
                source_path = regular(source.joinpath(*inside.parts))
                raw = source_path.read_bytes()
                if len(raw) != values['size_bytes'] or hashlib.sha256(raw).hexdigest() != values['sha256']:
                    raise ExportError('REPORT_SOURCE_CHANGED_DURING_COPY')
                source_hashes[str(source_path)] = values['sha256']
                destination = package / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                write_new(destination, raw)
            raw = markdown.encode('utf-8')
            write_new(package / 'report.md', raw)
            expected['report.md'] = {'sha256': hashlib.sha256(raw).hexdigest(), 'size_bytes': len(raw)}
            checked = verify_bundle(package, expected, own_metadata)
            archive = stage / (scenario + '.zip')
            previous.make_zip(package, archive, expected)
            relocation = previous.migration_check(package, archive, expected)
            final, final_archive = output_root / scenario, output_root / (scenario + '.zip')
            if final.exists() or final_archive.exists():
                raise ExportError('REPORT_EXPORT_OVERWRITE_DENIED')
            os.rename(package, final)
            os.rename(archive, final_archive)
            audit['packages'].append({'scenario': scenario, 'run_id': run_id,
                'observation_id': item['observation_id'], 'directory': str(final), 'zip': str(final_archive),
                'zip_sha256': sha(final_archive), 'expected_files': expected, 'report_metadata': own_metadata,
                'validation': checked, 'relocation': relocation, 'report_context': context,
                'source_statement': 'Authorized historical DB Observation/reference and reverified original bytes; no new execution'})
        after = previous.database_counts(repo, operator)
        audit['database_entity_counts_after'] = after
        audit['database_entities_unchanged'] = before == after
        audit['original_sources'] = source_hashes
        audit['original_reports_evidence_and_releases_unchanged'] = all(sha(Path(path)) == value for path, value in source_hashes.items())
        audit['navigation_paths_are_relative'] = all(p['validation']['passed'] for p in audit['packages'])
        audit['passed'] = (len(audit['packages']) == 3 and audit['database_entities_unchanged']
            and audit['original_reports_evidence_and_releases_unchanged'] and audit['navigation_paths_are_relative'])
        if not audit['passed']:
            raise ExportError('REPORT_EXPORT_FINAL_CHECK_FAILED')
        stage.rmdir()
    except Exception as exc:
        audit['failure'] = {'code': getattr(exc, 'code', 'REPORT_EXPORT_FAILED'), 'type': type(exc).__name__}
        audit['retained_staging'] = str(stage)
        raise
    finally:
        audit['finished_at'] = now()
        write_new(output_root / 'export_audit.json', json_bytes(audit))
    return audit


def check_export(output_root):
    output_root = regular(output_root, directory=True)
    audit = read(output_root / 'export_audit.json')
    if audit.get('passed') is not True or len(audit.get('packages', [])) != 3:
        raise ExportError('REPORT_COMPLETED_EXPORT_REQUIRED')
    checked = []
    for item in audit['packages']:
        if item['scenario'] not in SCENARIOS:
            raise ExportError('REPORT_SCENARIO_INVALID')
        package = output_root / item['scenario']
        archive = output_root / (item['scenario'] + '.zip')
        verified = verify_bundle(package, item['expected_files'], item['report_metadata'])
        if sha(archive) != item['zip_sha256']:
            raise ExportError('REPORT_ZIP_CHANGED')
        checked.append({'scenario': item['scenario'], 'validation': verified,
            'relocation': previous.migration_check(package, archive, item['expected_files'])})
    return {'checked': True, 'passed': True, 'database_contacted': False,
            'services_started': False, 'packages': checked}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--execute', action='store_true')
    mode.add_argument('--check', action='store_true')
    parser.add_argument('--result', type=Path, default=RC2_RESULT)
    parser.add_argument('--output-root', type=Path, default=ROOT / 'runtime/d2/report-v3')
    parser.add_argument('--settings', type=Path, default=ROOT / 'runtime/d2/control-secrets/settings.json')
    parser.add_argument('--client', type=Path, default=ROOT / 'runtime/d2/client-secrets/settings.json')
    parser.add_argument('--delivery-summary', type=Path, default=ROOT / 'runtime/d2/delivery_summary.json')
    args = parser.parse_args(argv)
    try:
        if args.execute:
            audit = execute(args.result, args.output_root, args.settings, args.client, args.delivery_summary)
            output = {'passed': audit['passed'], 'packages': len(audit['packages']), 'new_execution': False,
                      'audit': str(args.output_root / 'export_audit.json')}
        elif args.check:
            output = check_export(args.output_root)
        else:
            result, _hashes = previous.inspect_inputs(args.result)
            historical, _hashes = historical_execution_source(args.result, result, args.delivery_summary)
            output = {'mode': 'prepare-only', 'source_runs': len(result['runs']),
                'execution_platform_version': historical['version'], 'archived_files_checked': historical['archived_files_checked'],
                'database_contacted': False, 'services_started': False, 'target_executed': False,
                'output_exists': args.output_root.exists()}
        print(json.dumps(output, ensure_ascii=True))
        return 0
    except Exception as exc:
        print(json.dumps({'passed': False, 'error': getattr(exc, 'code', 'REPORT_EXPORT_FAILED'),
                                  'error_type': type(exc).__name__}, ensure_ascii=True))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
