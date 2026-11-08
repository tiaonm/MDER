"""D125真实HTTP/持久化/页面验收：只重读两份历史项目任务，不运行目标或新分析。"""
from pathlib import Path
import base64
import getpass
import json
import subprocess
import sys
import time
import traceback
import urllib.error
import uuid
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests', 'tests/verification'):
    sys.path.insert(0, str(ROOT / part))
import psutil
from product_console.environment import Environment
from product_console.store import Store
from product_console.security import contracts as c
from verification.d108_platform import WORKSPACE, old_identity
from verification.d115.acceptance import start_server, stop_server, ai_identity

# 固定老任务/原始预期位置，预期不是从本次输出倒推；两项目早已用于开发，不是独立保留集。
SOURCES = (
    ('PyGoat', 'st-110d194d1d855af8993407b9281274a2', 'adeyosemanputra/pygoat',
     'c11e8429349cc05ff38564d3bf7ef09fb2411874',
     [('introduction/views.py', 159, 'native.sql'), ('introduction/views.py', 869, 'native.sql')],
     '实施记录/D110_真实来源绑定与数据流修复任务.md'),
    ('NodeGoat', 'st-2483915bc9f05a898bb5f9549b101142', 'OWASP/NodeGoat',
     '9e35cae25f5c6226c30c7d9b03987005affb2888',
     [('app/data/allocations-dao.js', 87, 'native.nosql'), ('app/data/user-dao.js', 99, 'native.nosql'),
      ('app/data/user-dao.js', 112, 'native.nosql')], '实施记录/D111_NoSQL与模板扩展_验收记录.md'),
)


def put(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(c.encoded(value))


def freeze(out):
    """先保存方法、输入、旧预期和本轮预算，再允许任何服务启动。"""
    groups = []
    for name, tid, repo, revision, cases, reference in SOURCES:
        directory = ROOT / 'runtime/security/v1/tasks' / tid
        request_raw = (directory / 'request.json').read_bytes(); request = json.loads(request_raw)
        refs = {key: {'bytes': len(raw), 'sha256': c.digest(raw)} for key, raw in
                [('request.json', request_raw), ('result.json', (directory / 'result.json').read_bytes())]}
        entries = {row['path']: row for row in request['specification']['inputs']}
        files = []
        for path in sorted({row[0] for row in cases}):
            raw = (directory / 'job/source' / path).read_bytes(); entry = entries[path]
            if len(raw) != entry['bytes'] or c.digest(raw) != entry['sha256']:
                raise ValueError('FROZEN_SOURCE_CHANGED')
            files.append({**entry, 'content_base64': base64.b64encode(raw).decode(), 'origin': {
                'url': 'https://github.com/' + repo + '/blob/' + revision + '/' + path,
                'revision': revision, 'license': '依既存固定源码登记；本轮不重新审核许可。'}})
        # 老文档若更名，必须显式失败，不用标签或其他文档代替既有预期。
        original = (ROOT / reference).read_bytes()
        dataset = {'schema': 'security-engine-evaluation-dataset/1', 'workspace': WORKSPACE,
            'id': 'd125-' + name.lower() + '-review-regression', 'name': name + '历史源码回归提示（非独立真值）',
            'files': files, 'cases': [{'id': name.lower() + '-' + str(line), 'path': path,
                'mechanism': mechanism, 'start_line': line, 'end_line': line, 'expected': 'positive',
                'oracle': {'kind': 'operator_review_required',
                    'reference': reference + ' SHA256=' + c.digest(original),
                    'explanation': '沿历史固定位置保存回归提示；仍需独立源码复核，不因旧候选或本次匹配变成安全真值。'}}
                for path, line, mechanism in cases],
            'separation': {'purpose': 'regression', 'used_for_development': True,
                'declaration': '项目已用于规则/模型开发；不得作独立保留集或跨项目准确率证明。'}}
        put(out / (name.lower() + '-dataset.json'), dataset)
        groups.append({'name': name, 'task_id': tid, 'snapshot_id': request['snapshot']['id'],
            'dataset_path': str(out / (name.lower() + '-dataset.json')), 'refs': refs, 'expected_cases': len(cases)})
    put(out / 'frozen-scope.json', {'schema': 'd125-platform-evaluation-scope/1', 'groups': groups,
        'budget': {'platform_starts': 2, 'browser_invocations': 1, 'new_native_runs': 0, 'new_source_tasks': 0,
                   'Docker_calls': 0, 'target_applications': 0, 'model_calls': 0, 'maximum_seconds': 420},
        'original_native_4GiB_and_5s_criteria': 'unchanged_not_used_for_this_read_only_comparison'})
    return groups


def main():
    out = ROOT / 'runtime/d125' / ('platform-' + time.strftime('%Y%m%d-%H%M%S-') + uuid.uuid4().hex[:6])
    out.mkdir(parents=True)
    env = Environment(ROOT); started = False; server = thread = None
    okay = False; cleanup = {}; checks = []; old_stderr = sys.stderr
    log = (out / 'service.stderr.log').open('x', encoding='utf8')
    def check(name, passed, detail=None):
        row = {'name': name, 'ok': bool(passed), 'detail': detail}; checks.append(row)
        put(out / ('check-%03d.json' % len(checks)), row)
        if not passed: raise AssertionError(name)
    try:
        groups = freeze(out)
        sys.stderr = log
        check('read_only_platform_resource_precheck', psutil.virtual_memory().available >= 1610612736,
              {'available_bytes': psutil.virtual_memory().available, 'native_gate_not_changed': True})
        before = env.status(); put(out / 'database-before.json', before)
        if before['state'] != 'running':
            put(out / 'database-start.json', env.start()); started = True
        normal = Store.from_root(ROOT, getpass.getuser()); normal_before = old_identity(normal)
        store = Store(normal.connection, WORKSPACE, getpass.getuser())
        previous_history = old_identity(store); ai_before = ai_identity(store)
        server, thread, client = start_server(store)
        receipts, browser_groups = [], []
        for group in groups:
            sid, tid, name = group['snapshot_id'], group['task_id'], group['name']
            base = '/projects/' + sid + '/engine-integration'
            view = client.call(base + '?run=' + tid)
            check(name + '_exact_original_task_readable', view['task_id'] == tid and view['available'])
            check(name + '_original_result_identity', view['selected_run']['result_sha256'] == group['refs']['result.json']['sha256'])
            if '--layout-only' in sys.argv:
                browser_groups.append(group | {'project_name': next(p['name'] for p in client.call('/projects')['items'] if p['id'] == sid)})
                continue
            dataset = json.loads(Path(group['dataset_path']).read_bytes())
            body = {'schema': 'security-engine-run-evaluation-request/1', 'task_id': tid,
                    'expected_result_sha256': group['refs']['result.json']['sha256'], 'dataset': dataset}
            key = out.name + '-' + name
            record = client.call(base + '/evaluations', body, key=key); put(out / (name + '-record.json'), record)
            report = record['report']
            check(name + '_candidate_matching_keeps_unknown', report['counts']['unknown'] == group['expected_cases']
                  and report['candidate_observed_count'] >= group['expected_cases'] and report['counts']['tp'] == 0)
            check(name + '_not_independent_not_promoted', not report['metrics']['eligible']
                  and report['metrics']['precision'] is None and not record['production_admission'])
            check(name + '_idempotent_no_new_evaluation', record == client.call(base + '/evaluations', body, key=key))
            raw = client.call(record['download_url'].removeprefix('/api/security/v1'), raw=True)
            check(name + '_exact_record_readable', c.digest(raw) == record['sha256'] and b'content_base64' not in raw)
            try:
                client.call(base + '/evaluations', body | {'observations': []}, key=key + '-forged')
                check(name + '_client_score_rejected', False)
            except urllib.error.HTTPError as exc:
                error = exc.read(); put(out / (name + '-negative.json'), {'status': exc.code, 'body': error.decode('utf8')})
                check(name + '_client_score_rejected', exc.code == 400 and b'FIELDS' in error)
            receipts.append(record)
            browser_groups.append(group | {'project_name': next(p['name'] for p in client.call('/projects')['items'] if p['id'] == sid)})
        put(out / 'browser-target.json', {'origin': server.origin, 'groups': browser_groups})
        with (out / 'browser.stdout').open('xb') as stdout, (out / 'browser.stderr').open('xb') as stderr:
            browser = subprocess.run(['node', str(ROOT / 'tests/verification/d125/browser.mjs'), str(out)] +
                (['--layout-only'] if '--layout-only' in sys.argv else []), cwd=ROOT,
                stdout=stdout, stderr=stderr, timeout=180, creationflags=subprocess.CREATE_NO_WINDOW)
        browser_result = json.loads((out / 'browser-result.json').read_bytes())
        check('actual_browser_two_project_flow', browser.returncode == 0 and browser_result['passed'], browser_result)
        put(out / 'platform-stop-1.json', stop_server(server, thread)); server = thread = None
        server, thread, client = start_server(store)
        for record in receipts:
            raw = client.call(record['download_url'].removeprefix('/api/security/v1'), raw=True)
            check('restart_exact_record_' + record['task_id'], c.digest(raw) == record['sha256'])
        check('same_workspace_old_tasks_sources_unchanged', old_identity(store) == previous_history)
        check('normal_workspace_unchanged', old_identity(normal) == normal_before)
        check('AI_records_unchanged', ai_identity(store) == ai_before)
        okay = True
    except BaseException as exc:
        failure = {'traceback': traceback.format_exc(), 'new_native_runs': 0, 'model_calls': 0}
        if isinstance(exc, urllib.error.HTTPError):
            # HTTP业务拒绝也是失败原件；不能只保存状态码而丢失服务端准确原因。
            failure['http_status'] = exc.code
            failure['response_body'] = exc.read().decode('utf8', errors='replace')
        put(out / 'failure.json', failure)
    finally:
        if server:
            try: cleanup['platform'] = stop_server(server, thread)
            except BaseException: cleanup['platform_error'] = traceback.format_exc(); okay = False
        if started:
            try: cleanup['database'] = env.stop()
            except BaseException: cleanup['database_error'] = traceback.format_exc(); okay = False
        sys.stderr = old_stderr; log.close()
        okay = bool(okay and cleanup.get('platform', {}).get('platform_thread_exited')
                    and cleanup.get('platform', {}).get('requests_drained')
                    and (not started or cleanup.get('database', {}).get('state') == 'stopped'))
        result = {'schema': 'd125-real-platform-evaluation/1', 'passed': okay, 'checks': checks, 'cleanup': cleanup,
                  'scope': 'layout_diagnostic_only' if '--layout-only' in sys.argv else 'full_evaluation_platform',
                  'new_native_runs': 0, 'Docker_calls': 0, 'source_execution': False, 'model_calls': 0}
        put(out / 'result.json', result)
        xml = ET.Element('testsuite', name='D125-real-platform', tests=str(len(checks)),
                         failures=str(sum(not row['ok'] for row in checks)), errors='0' if okay else '1')
        for row in checks:
            case = ET.SubElement(xml, 'testcase', name=row['name'])
            if not row['ok']: ET.SubElement(case, 'failure').text = str(row['detail'])
        if not okay: ET.SubElement(ET.SubElement(xml, 'testcase', name='scope-complete'), 'error').text = 'See failure.json/cleanup.'
        (out / 'junit.xml').write_bytes(ET.tostring(xml, encoding='utf-8', xml_declaration=True))
        (out / 'exit-code.txt').write_text('0\n' if okay else '1\n', encoding='ascii')
    print(json.dumps({'passed': okay, 'result': str(out / 'result.json')}, ensure_ascii=False))
    return 0 if okay else 1


if __name__ == '__main__':
    raise SystemExit(main())
