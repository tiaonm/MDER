# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Read-only D22 before/after/restart acceptance with immutable receipts.

Reads the existing local console, workspace-scoped command/audit hashes and
original files. It never creates a delivery, starts services or runs targets.
"""
from datetime import datetime, timezone
from html.parser import HTMLParser
from io import BytesIO
import argparse
import json
from pathlib import Path
import posixpath
import re
import subprocess
import sys
from urllib.parse import unquote, urlsplit
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from product_console import __version__, imported_tests as it, imported_test_runtime as rt, local_projects as lp
from product_console.joint_delivery import JointDeliveryRepository, TYPE
from product_console.store import Store
from verification.d19_live_acceptance import snapshot, digest
from verification.d13_product_checks import Client, fingerprint, quoted, write_new
from tools.delivery_guard import scan_archive_bytes

VERSION = '0.14.0rc1'
PROJECT = '0dd38570-a37b-514b-abdb-c613c987c050'
ASSET = '489e50fb-a059-47a6-83b1-e713c6622c1c'
JOB = 'd18-501c189592d74128baea77ed8a051997'
COMPARISON = 'fc-0b51c656ca1a471cb3eca928dd154404'
PLATFORM_NOTE = 'fr-91f7b98853254e03bf17d23a4e025c93'
MATERIAL_NOTE = 'fr-f110cbbbd15349af892aeaac64ec2747'
PROTECTED = ('runtime/d15/imports', 'runtime/d16/environments', 'runtime/d17/planning',
             'runtime/d18/jobs', 'runtime/d20/supplemental')


def database_snapshot(store):
    """Keep only digest maps and minimal record identity, never payloads/secrets."""
    with store.connect() as db:
        db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
        commands = db.execute('SELECT key,fingerprint,response FROM commands WHERE workspace=%s ORDER BY key', (store.workspace,)).fetchall()
        audits = db.execute('SELECT id,actor,action,subject,recorded_at FROM audit WHERE workspace=%s ORDER BY id', (store.workspace,)).fetchall()
    existing, deliveries, types = {}, {}, {}
    for row in commands:
        response = row['response']
        record_type = response.get('record_type', '(legacy)')
        identity = digest(row['key'].encode('utf-8'))
        item = {'row_sha256': fingerprint(row), 'record_id': response.get('id'), 'record_type': record_type}
        (deliveries if record_type == TYPE else existing)[identity] = item
        types[record_type] = types.get(record_type, 0) + 1
    return {'commands_other': existing, 'commands_joint': deliveries, 'record_type_counts': types,
        'audit': {str(row['id']): {'row_sha256': fingerprint(row), 'action': row['action'], 'subject': row['subject']} for row in audits}}


def protected_files():
    return {path.relative_to(ROOT).as_posix(): digest(lp.ordinary(path).read_bytes())
            for relative in PROTECTED for path in lp.ordinary(ROOT / relative).rglob('*') if path.is_file()}


def d21_snapshot(client):
    result, legacy_full, availability = {}, {}, {}
    for subject in (PROJECT, ASSET):
        data = client.request('/api/followups?subject_id=' + quoted(subject))
        # Environment readiness is a current probe, not a D21 saved record.
        # A release switch may legitimately change it without changing evidence.
        saved_projection = {key: item for key, item in data.items() if key != 'retest_availability'}
        result[subject] = {'response_sha256': fingerprint(saved_projection), 'reports': {}}
        for row in data['comparisons']:
            result[subject]['reports'][row['id']] = digest(client.request(row['report_url'], raw=True))
        availability[subject] = data['retest_availability']
        # The first before receipt included this live readiness field. Keep
        # that receipt intact and prove its complete hash using its specific
        # pre-freeze readiness value; all other current fields remain exact.
        historical_projection = dict(data)
        if subject == PROJECT:
            historical_projection['retest_availability'] = {
                'ready': False,
                'reason': '当前执行代码尚未完成独立冻结，或工作文件与冻结基线不一致。'}
        legacy_full[subject] = {'response_sha256': fingerprint(historical_projection),
                                'reports': result[subject]['reports']}
    return result, legacy_full, availability


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.active = [], []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in {'script', 'iframe', 'object', 'embed', 'form'} or any(key.lower().startswith('on') for key in attrs):
            self.active.append(tag)
        if 'href' in attrs:
            self.links.append(attrs['href'])
        if 'src' in attrs:
            self.links.append(attrs['src'])


def resource_observation(folder):
    """Current Docker unavailability is explicitly not proof of absence."""
    source = ROOT / 'runtime/d18/jobs' / JOB
    job = it.event_state(source)[0]
    raw = (source / 'original/tests/container-receipt.json').read_bytes()
    receipt = json.loads(raw)
    result = {'job_id': JOB, 'historical_receipt_sha256': digest(raw), 'historical_cleanup_valid': it._terminal_cleanup(source, job),
        'historical_cleanup': job['cleanup'], 'current_absence_verified': False, 'current_observation': 'unavailable'}
    container_id = receipt['container_id']
    if not isinstance(container_id, str) or not re.fullmatch('[0-9a-f]{64}', container_id):
        raise ValueError('RESOURCE_IDENTITY_INVALID')
    try:
        observed = subprocess.run([str(rt.DOCKER), '--host', rt.DOCKER_HOST, 'container', 'ls', '--all', '--no-trunc',
            '--filter', 'id=' + container_id, '--format', '{{.ID}}'], stdin=subprocess.DEVNULL, capture_output=True, timeout=10,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        for channel, raw_log in (('stdout', observed.stdout), ('stderr', observed.stderr)):
            with (folder / ('resource-absence.' + channel + '.log')).open('xb') as output:
                output.write(raw_log)
        result['returncode'] = observed.returncode
        if observed.returncode == 0:
            result['current_absence_verified'] = not bool(observed.stdout.strip())
            result['current_observation'] = 'confirmed_absent' if result['current_absence_verified'] else 'resource_present'
        else:
            result['reason'] = '当前资源查询不可用；只保留历史清理回执，不宣称当前已独立确认资源缺席。'
    except (OSError, subprocess.TimeoutExpired):
        result['reason'] = '当前资源查询未完成；只保留历史清理回执，不宣称当前已独立确认资源缺席。'
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['before', 'after', 'restart'])
    parser.add_argument('--before', type=Path)
    parser.add_argument('--browser', type=Path)
    parser.add_argument('--prior', type=Path)
    args = parser.parse_args()
    if args.mode != 'before' and (args.before is None or args.browser is None):
        parser.error('after/restart require --before and --browser create receipts')
    if args.mode == 'restart' and args.prior is None:
        parser.error('restart requires --prior from a successful after receipt')
    started = datetime.now(timezone.utc)
    folder = ROOT / 'runtime/d22/acceptance' / (started.strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8])
    folder.mkdir(parents=True, exist_ok=False)
    value = {'schema': 'd22-acceptance/v1', 'mode': args.mode, 'started_at': started.isoformat(), 'passed': False, 'checks': [],
        'limitations': [], 'target_executions': 0, 'database_writes': 0, 'service_starts': 0, 'external_requests': 0,
        'verifier_sha256': digest(Path(__file__).read_bytes())}
    client = Client(readonly=True)

    def check(name, condition):
        value['checks'].append({'name': name, 'passed': bool(condition)})
        if not condition:
            raise AssertionError(name)

    try:
        value['server'] = client.bootstrap()
        store = Store.from_root(ROOT, 'D22只读现场验收')
        check('http_and_database_same_workspace', store.workspace == value['server']['workspace'])
        current = snapshot(client)
        db = database_snapshot(store)
        d21, legacy_d21, current_availability = d21_snapshot(client)
        protected = protected_files()
        if args.mode == 'before':
            value.update(snapshot=current, database=db, d21=d21, protected_files=protected)
            check('existing_d21_service_reachable', value['server']['version'] == '0.13.0rc1' and bool(value['server']['instance_id']))
            check('d21_accepted_run_and_comparison_available', JOB in current['imported_job_details'] and COMPARISON in d21[PROJECT]['reports'])
        else:
            before_raw, browser_raw = args.before.read_bytes(), args.browser.read_bytes()
            before, browser = json.loads(before_raw), json.loads(browser_raw)
            value.update(before_receipt_sha256=digest(before_raw), browser_receipt_sha256=digest(browser_raw))
            check('valid_before_receipt_and_same_workspace', before['schema'] == value['schema'] and before['mode'] == 'before'
                  and before['passed'] is True and before['server']['workspace'] == value['server']['workspace'])
            check('successful_browser_create', browser['schema'] == 'd22-real-browser-acceptance/v1' and browser['mode'] == 'create'
                  and browser['passed'] is True and not browser.get('page_errors', []) and not browser.get('blocked_requests', []))
            record_id = browser['delivery_id']
            check('running_frozen_version', value['server']['version'] == __version__ == VERSION)
            baseline_path = ROOT / 'runtime/d22/baselines' / ('product-console-' + VERSION + '.json')
            raw = baseline_path.read_bytes()
            baseline = json.loads(raw)
            check('frozen_baseline_digest', baseline['version'] == VERSION and Path(str(baseline_path) + '.sha256').read_text(encoding='ascii').strip()
                  == digest(raw) + '  ' + baseline_path.name)
            check('complete_source_and_release_frozen', all(digest((ROOT / name).read_bytes()) == expected
                  and digest((ROOT / baseline['release_root'] / name).read_bytes()) == expected for name, expected in baseline['files'].items()))
            check('all_old_source_and_execution_files_exactly_unchanged', protected == before['protected_files'])
            check('all_old_http_snapshots_unchanged_no_new_target_execution', current == before['snapshot'])
            if before['verifier_sha256'] == 'ad24505d6c7bc82f40131004704c5e1f11991a0cfcd5e5e1f839fca1583b852b':
                check('all_d21_records_and_reports_match_full_legacy_hash_with_prior_readiness', legacy_d21 == before['d21'])
                value['legacy_before_comparison'] = {
                    'prior_verifier_sha256': before['verifier_sha256'],
                    'reconstructed_full_projection': legacy_d21,
                    'current_readiness': current_availability,
                    'adjustment': '仅在比较原before完整摘要时使用原冻结前就绪提示；全部其余字段和报告逐项保持，原before未修改。'}
            else:
                check('all_d21_followup_records_and_reports_unchanged', d21 == before['d21'])
            check('non_delivery_commands_exactly_unchanged', db['commands_other'] == before['database']['commands_other'])
            old_joint = before['database']['commands_joint']
            check('prior_delivery_records_unchanged', all(db['commands_joint'].get(key) == row for key, row in old_joint.items()))
            added = {key: row for key, row in db['commands_joint'].items() if key not in old_joint}
            check('exactly_one_new_joint_record', len(added) == 1 and next(iter(added.values()))['record_id'] == record_id)
            old_audit = before['database']['audit']
            check('old_audit_rows_unchanged', all(db['audit'].get(key) == row for key, row in old_audit.items()))
            new_audit = [row for key, row in db['audit'].items() if key not in old_audit]
            check('exactly_one_new_delivery_audit', len(new_audit) == 1 and new_audit[0]['action'] == 'joint_delivery.create' and new_audit[0]['subject'] == record_id)
            repo = JointDeliveryRepository(ROOT, store)
            saved = repo._record(record_id)
            detail = client.request('/api/joint-deliveries/' + quoted(record_id))
            check('saved_record_and_detail_agree', detail['sha256'] == saved['sha256'] and detail['source_current'] is True)
            projection = saved['projection']
            quality, material = projection['quality'], projection['material']
            check('separate_objects_without_same_target_claim', quality['subject']['id'] == PROJECT and material['subject']['id'] == ASSET
                  and projection['relation']['kind'] == 'separate_objects' and projection['relation']['same_target_verified'] is False)
            check('selected_d21_run_and_report_recovery_comparison', quality['run']['id'] == JOB and quality['run']['summary'] ==
                  {'passed': 27, 'failed': 0, 'errors': 0, 'skipped': 0, 'total': 27} and quality['comparison']['id'] == COMPARISON
                  and quality['comparison']['analysis']['classification'] == 'report_recovered')
            check('exact_d21_handling_records_preserved', [row['id'] for row in quality['repairs']] == [PLATFORM_NOTE]
                  and [row['id'] for row in material['repairs']] == [MATERIAL_NOTE])
            check('project_and_material_gaps_preserved', len(quality['gaps']) == 20 and len(material['gaps']) == 8)
            selection = projection['selection']
            plan, confirmation = material['plan'], material['confirmation']
            check('exact_material_plan_and_selected_confirmation', plan['id'] == selection['material']['plan_id']
                  and confirmation['id'] == selection['material']['confirmation_id'] and confirmation['plan_id'] == plan['id']
                  and confirmation['plan_sha256'] == plan['integrity_sha256'])
            check('material_plan_and_confirmation_match_existing_originals', repo.materials.detail(plan['id']) == plan
                  and confirmation in repo.materials.confirmations(plan['id']))
            artifacts = {kind: client.request(detail[kind + '_url'], raw=True) for kind in ('report', 'package')}
            check('saved_http_and_browser_artifact_digests_agree', all(digest(raw) == saved[kind + '_sha256'] == browser[kind + '_sha256']
                  and raw == repo.artifact(record_id, kind) for kind, raw in artifacts.items()))
            with (folder / 'report.html').open('xb') as output:
                output.write(artifacts['report'])
            with (folder / 'package.zip').open('xb') as output:
                output.write(artifacts['package'])
            check('actual_final_zip_all_json_path_check', scan_archive_bytes(artifacts['package'])['portability_passed'] is True)
            with zipfile.ZipFile(BytesIO(artifacts['package'])) as archive:
                names = archive.namelist()
                manifest = json.loads(archive.read('manifest.json'))
                entries = {row['path']: row for row in manifest['files']}
                check('zip_47_unique_members_and_complete_manifest', len(names) == len(set(names)) == 47 and set(names) == set(entries) | {'manifest.json'})
                check('all_zip_member_bytes_and_digests_exact', all(digest(archive.read(name)) == row['sha256'] and len(archive.read(name)) == row['bytes'] for name, row in entries.items()))
                check('zip_html_and_snapshot_match_saved_record', archive.read('index.html') == artifacts['report']
                      and json.loads(archive.read('delivery.json'))['projection'] == projection)
                with zipfile.ZipFile(ROOT / 'runtime/d18/jobs' / JOB / 'customer.zip') as original:
                    check('all_36_quality_source_members_byte_identical', len(original.namelist()) == 36
                          and all(archive.read('quality/current/' + name) == original.read(name) for name in original.namelist()))
                check('both_material_texts_exact_and_digest_bound', len(plan['materials']) == 2 and all(
                    archive.read(f'material/materials/material-{index:03d}.txt') == row['content'].encode('utf-8')
                    and digest(archive.read(f'material/materials/material-{index:03d}.txt')) == plan['analysis']['material_facts'][index-1]['sha256']
                    for index, row in enumerate(plan['materials'], 1)))
                check('material_choices_and_followups_are_in_package', json.loads(archive.read('material/confirmation.json')) == confirmation
                      and json.loads(archive.read('followup/comparison.json')) == quality['comparison']
                      and json.loads(archive.read('followup/repairs.json')) == {'quality': quality['repairs'], 'material': material['repairs']})
                parser_html = Links()
                parser_html.feed(archive.read('index.html').decode('utf-8'))
                check('report_has_no_active_dynamic_markup', not parser_html.active)
                check('every_html_link_is_relative_and_resolves', bool(parser_html.links) and all(not urlsplit(link).scheme and not urlsplit(link).netloc
                      and not link.startswith('/') and unquote(urlsplit(link).path) in names for link in parser_html.links))
                markdown_links = []
                for document in ('README.md', 'quality/current/report.md', 'quality/baseline/report.md'):
                    if document not in names:
                        continue
                    text_document = archive.read(document).decode('utf-8')
                    for link in re.findall(r'!?\[[^\]]*\]\((<[^>]+>|[^)\s]+)(?:\s+[^)]*)?\)', text_document):
                        link = link[1:-1] if link.startswith('<') else link
                        parsed = urlsplit(link)
                        resolved = posixpath.normpath(posixpath.join(posixpath.dirname(document), unquote(parsed.path)))
                        markdown_links.append(not parsed.scheme and not parsed.netloc and not link.startswith('/') and resolved in names)
                check('all_report_markdown_links_resolve_inside_zip', bool(markdown_links) and all(markdown_links))
                value['resolved_report_links'] = len(parser_html.links) + len(markdown_links)
                text = archive.read('index.html').decode('utf-8')
                check('report_retains_candidate_basis_scope_choice_and_missing_original_boundary', all(value in text for value in
                      ['不同对象', '明确选择的取舍记录', '适用范围候选', '预期候选', '材料提及引用', '明确要求引用', '范围描述引用',
                       '不能作为目标业务缺陷已修复', '内部留存或本包未收录']))
            value.update(delivery_id=record_id, record_sha256=saved['sha256'], projection_sha256=projection['sha256'],
                report_sha256=digest(artifacts['report']), package_sha256=digest(artifacts['package']), baseline_sha256=digest(raw),
                snapshot_sha256=fingerprint(current), database_sha256=fingerprint(db), d21_sha256=fingerprint(d21),
                protected_files_sha256=fingerprint(protected), instance_id=value['server']['instance_id'])
            check('browser_saved_downloads_are_exact_same_bytes', (args.browser.parent / 'report.html').read_bytes() == artifacts['report']
                  and (args.browser.parent / 'package.zip').read_bytes() == artifacts['package'])
            if args.mode == 'restart':
                prior_raw = args.prior.read_bytes()
                prior = json.loads(prior_raw)
                value['prior_receipt_sha256'] = digest(prior_raw)
                check('successful_prior_after_receipt', prior['schema'] == value['schema'] and prior['mode'] == 'after' and prior['passed'] is True)
                check('new_service_instance_after_normal_restart', value['instance_id'] != prior['instance_id'])
                fields = ('before_receipt_sha256', 'browser_receipt_sha256', 'delivery_id', 'record_sha256', 'projection_sha256',
                    'report_sha256', 'package_sha256', 'baseline_sha256', 'snapshot_sha256', 'database_sha256', 'd21_sha256', 'protected_files_sha256')
                check('same_saved_snapshot_and_artifact_bytes_after_restart', all(value[key] == prior[key] for key in fields))
        value['resource_observation'] = resource_observation(folder)
        check('historical_d21_cleanup_original_still_valid', value['resource_observation']['historical_cleanup_valid'])
        if value['resource_observation']['current_observation'] == 'unavailable':
            value['limitations'].append(value['resource_observation'].get('reason', '当前资源缺席未重新核实，历史清理回执单独保留。'))
        else:
            check('old_resource_current_absence_verified', value['resource_observation']['current_absence_verified'])
        check('all_http_requests_are_get_only', set(client.method_counts) == {'GET'})
        value['passed'] = True
    except Exception as exc:
        value['error'] = type(exc).__name__ + ':' + str(exc)
    value.update(finished_at=datetime.now(timezone.utc).isoformat(), check_count=len(value['checks']), http_methods=dict(client.method_counts))
    destination = folder / 'result.json'
    write_new(destination, value)
    print(json.dumps({'passed': value['passed'], 'checks': value['check_count'], 'result': str(destination),
                      'error': value.get('error'), 'limitations': value['limitations']}, ensure_ascii=False))
    return 0 if value['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
