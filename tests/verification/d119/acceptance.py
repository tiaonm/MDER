"""D119 I2纯核接入验收；只读既有原生结果，不运行E新算法、目标或模型。"""
from pathlib import Path
import getpass
import json
import subprocess
import sys
import time
import traceback
import urllib.error
import urllib.request
import uuid
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests', 'tests/verification'): sys.path.insert(0, str(ROOT / part))
import psutil
from product_console.environment import Environment
from product_console.store import Store
from product_console.security import contracts as c
from product_console.security.ai.routes import manager_for as ai_for
from verification.d108_platform import WORKSPACE, old_identity
from verification.d115.acceptance import start_server, stop_server, ai_identity, states

HOME = ROOT / 'runtime/d119/i2-integration-20261105-v1'
PYGOAT = 'ss-e0706f54959a5ced806fbd53df68145c'


def put(path, value):
    """每份回执只新增，异常也保留在本批独立目录。"""
    with Path(path).open('xb') as stream: stream.write(c.encoded(value))


def run():
    out = HOME / ('run-' + time.strftime('%Y%m%d-%H%M%S') + '-' + uuid.uuid4().hex[:6]); out.mkdir()
    env = Environment(ROOT); started = False; server = thread = None
    checks = []; success = False; cleanup = {}; old_stderr = sys.stderr
    service_log = (out / 'service.stderr.log').open('x', encoding='utf8')
    def check(name, okay, detail=None):
        row = {'name': name, 'ok': bool(okay), 'detail': detail}; checks.append(row)
        put(out / ('check-%03d.json' % len(checks)), row)
        if not okay: raise AssertionError(name)
    def negative(path, body, label, status, code):
        try:
            client.call(path, body, key=out.name + '-' + label); check(label, False)
        except urllib.error.HTTPError as exc:
            value = json.loads(exc.read()); put(out / (label + '.json'), {'status': exc.code, 'body': value})
            check(label, exc.code == status and code in json.dumps(value))
    try:
        sys.stderr = service_log
        check('host_memory_gate_1_5gib', psutil.virtual_memory().available >= 1610612736)
        if env.status()['state'] != 'running': put(out / 'database-start.json', env.start()); started = True
        normal_store = Store.from_root(ROOT, getpass.getuser()); normal = old_identity(normal_store)
        store = Store(normal_store.connection, WORKSPACE, getpass.getuser())
        ai_before = ai_identity(store)
        server, thread, client = start_server(store)
        original_states = states(ai_for(server))
        base = '/projects/' + PYGOAT + '/engine-integration'
        view = client.call(base); put(out / 'view.json', view)
        check('real_registered_history_readable', view['available'] and view['selected_run']['usable'])
        check('get_no_dispatch', not view['dispatch_allowed'] and view['model_calls'] == 0)
        check('exact_rule_model_composition_binding', all(len(view['basis'][k]) == 64 for k in
            ('composition_sha256', 'rule_pack_sha256', 'model_pack_sha256')))
        check('e_i1_identity_not_native_credit', len(view['increments']) >= 1 and
            all(r['identity_verified'] and r['native_acceptance'] == 'pending' and not r['production_admitted'] for r in view['increments']))
        check('independent_materials_not_false_promotion', view['evaluation']['materials'] and
            not view['evaluation']['production_eligible'] and not view['evaluation']['materials'][0]['qualification']['independent_eligible'])
        check('approved_experience_keeps_scope_conditions', view['experience']['eligible_count'] >= 1 and
            all(r['conditions'] and r['exceptions'] and r['review_origin'] for r in view['experience']['items']))
        experience = view['experience']['items'][0]
        kernel_payload = {'schema': 'security-engine-kernel-draft-request/1', 'task_id': view['task_id'],
            'experience_version': experience['id'], 'expected_view_sha256': view['view_sha256'],
            'intent': {'mechanism': 'sql-query-structure', 'language': 'python', 'exception_codes': [], 'targets': []}}
        kd = client.call(base + '/kernel-drafts', kernel_payload, key=out.name + '-kernel'); put(out / 'kernel-draft.json', kd)
        check('actual_E_typed_kernel_consumed_current_experience', kd['result']['draft']['experience_version'] == experience['id'])
        check('missing_mechanism_mapping_is_manual_not_false_learning', kd['result']['draft']['decision'] == 'manual_implementation'
            and kd['result']['draft']['reason'] == 'source_mechanism_mapping_not_approved' and not kd['executable'] and not kd['production_admission'])
        check('typed_kernel_draft_idempotent', kd == client.call(base + '/kernel-drafts', kernel_payload, key=out.name + '-kernel'))
        kd_raw = client.call(kd['download_url'].removeprefix('/api/security/v1'), raw=True)
        check('typed_kernel_draft_exact_original', c.digest(kd_raw) == kd['sha256'])
        negative(base + '/kernel-drafts', {**kernel_payload, 'permit': {'allowed_mechanisms': ['sql-query-structure']}},
            'client_cannot_self_grant_mechanism', 400, 'FIELDS')
        candidate = view['candidates'][0]
        evidence = client.call(candidate['evidence_url'].removeprefix('/api/security/v1')); put(out / 'candidate-evidence.json', evidence)
        check('candidate_evidence_bound_to_exact_run', evidence['task_id'] == view['task_id'] and
            evidence['result_sha256'] == view['selected_run']['result_sha256'] and evidence['basis']['snapshot_id'] == PYGOAT)
        check('source_fragments_are_bound_and_redacted', evidence['sources'] and all(
            x['source']['untrusted_source'] and x['source']['span']['snapshot_id'] == PYGOAT for x in evidence['sources']))
        exact = client.call(base + '?run=' + view['task_id']); check('exact_history_not_latest_alias', exact['view_sha256'] == view['view_sha256'])
        failed = next((r for r in view['runs'] if r['status'] in ('failed', 'cancelled', 'timed_out')), None)
        if failed:
            failure = client.call(base + '?run=' + failed['id']); put(out / 'failed-history-view.json', failure)
            check('failed_history_no_fallback', failure['task_id'] == failed['id'] and not failure['available']
                and failure['experience']['state'] == 'pending_analysis')
        else:
            put(out / 'failed-history-not-executed.json', {'reason': 'No failed historical task in this snapshot; engineering negative cases remain separately tested.'})
        payload = {'schema': 'security-engine-integration-prepare/1', 'task_id': view['task_id'], 'expected_view_sha256': view['view_sha256']}
        prepared = client.call(base + '/prepare', payload, key=out.name + '-prepare'); put(out / 'prepared.json', prepared)
        check('prepare_does_not_run', prepared['prepared'] and not prepared['dispatch_allowed'] and not prepared['request_template']['local_confirmed'])
        check('prepare_idempotent', prepared == client.call(base + '/prepare', payload, key=out.name + '-prepare'))
        # Client使用同一进程认证cookie读取准确原字节，不能以重新序列化对象替代。
        raw = client.call(prepared['download_url'].removeprefix('/api/security/v1'), raw=True)
        check('saved_handoff_original_sha', c.digest(raw) == prepared['sha256'])
        negative(base + '/prepare', {**payload, 'expected_view_sha256': '0' * 64}, 'stale-view-rejected', 409, 'ENGINE_VIEW_CHANGED')
        negative(base + '?run=st-' + '0' * 32, None, 'foreign-run-rejected', 404, 'ENGINE_RUN_SCOPE')
        negative(base + '?run=' + view['task_id'] + '&run=' + view['task_id'], None, 'duplicate-run-query-rejected', 400, 'ENGINE_RUN_QUERY')
        dataset = json.loads((ROOT / 'runtime/d118/independent-materials-20261105-v1/dataset-input.json').read_bytes())
        preflight = client.call(base + '/evaluation-preview', {'dataset': dataset}, key=out.name + '-preflight'); put(out / 'evaluation-preview.json', preflight)
        check('real_material_original_preflight', preflight['file_count'] == 10 and preflight['case_count'] == 13 and
            not preflight['production_eligible'] and not preflight['qualification']['independent_eligible'])
        negative(base + '/evaluation-preview', {'dataset': {**dataset, 'review': {'approved': True}}},
            'client-review-not-trusted', 400, 'FIELDS')
        put(out / 'browser-target.json', {'origin': server.origin, 'snapshot_id': PYGOAT,
            'project_name': next(x['name'] for x in client.call('/projects')['items'] if x['id'] == PYGOAT),
            'task_id': view['task_id'], 'experience_version': experience['id'], 'dataset_path': str(ROOT / 'runtime/d118/independent-materials-20261105-v1/dataset-input.json')})
        with (out / 'browser.stdout').open('xb') as stdout, (out / 'browser.stderr').open('xb') as stderr:
            browser = subprocess.run(['node', str(ROOT / 'tests/verification/d119/browser.mjs'), str(out)], cwd=ROOT,
                stdout=stdout, stderr=stderr, timeout=180, creationflags=subprocess.CREATE_NO_WINDOW)
        browser_result = json.loads((out / 'browser-result.json').read_bytes())
        check('actual_browser_flow', browser.returncode == 0 and browser_result['ok'], browser_result)
        before_restart = client.call(base + '?run=' + view['task_id'])
        put(out / 'platform-stop-1.json', stop_server(server, thread)); server = thread = None
        server, thread, client = start_server(store)
        after_restart = client.call(base + '?run=' + view['task_id'])
        check('restart_same_exact_evidence', before_restart == after_restart)
        original = client.call(prepared['download_url'].removeprefix('/api/security/v1'))
        check('restart_preparation_original_readable', original['id'] == prepared['id'] and not original['dispatch_allowed'])
        check('restart_kernel_draft_readable', client.call(kd['download_url'].removeprefix('/api/security/v1'))['result']['draft'] == kd['result']['draft'])
        check('ai_jobs_events_unchanged', states(ai_for(server)) == original_states and ai_identity(store) == ai_before)
        check('normal_workspace_history_unchanged', old_identity(normal_store) == normal)
        originals = json.loads((ROOT / 'runtime/d117/stage3-completion-20261105-v1/old-originals.json').read_bytes())
        check('old_originals_unchanged', all(c.digest((ROOT / x['path']).read_bytes()) == x['sha256'] for x in originals), len(originals))
        check('installation_not_activated_to_e_i1', json.loads((ROOT / 'runtime/security/native-engine/v1/installation.json').read_bytes())['composition_sha256'] ==
            '2846f323d41de7c24482eaeaf9aa14037a59f65b5e30e7e5c527c9f949fe663d')
        success = True
    except BaseException:
        put(out / 'failure.json', {'traceback': traceback.format_exc(), 'target_started': False, 'model_calls': 0})
    finally:
        if server:
            try: cleanup['platform'] = stop_server(server, thread)
            except BaseException: cleanup['platform_error'] = traceback.format_exc(); success = False
        if started:
            try: cleanup['database'] = env.stop()
            except BaseException: cleanup['database_error'] = traceback.format_exc(); success = False
        cleanup.update(target_started=False, model_calls=0, docker_calls=0)
        put(out / 'cleanup.json', cleanup)
        sys.stderr = old_stderr; service_log.close()
        result = {'schema': 'd119-i2-m-acceptance/1', 'passed': success, 'checks': checks, 'cleanup': cleanup,
                  'source_execution': False, 'model_calls': 0, 'new_engine_native_acceptance': 'not_run'}
        put(out / 'result.json', result)
        suite = ET.Element('testsuite', name='D119-I2-real-platform', tests=str(len(checks)), failures=str(sum(not x['ok'] for x in checks)))
        for item in checks:
            case = ET.SubElement(suite, 'testcase', name=item['name'])
            if not item['ok']: ET.SubElement(case, 'failure').text = json.dumps(item.get('detail'), ensure_ascii=False)
        with (out / 'junit.xml').open('xb') as stream: stream.write(ET.tostring(suite, encoding='utf8', xml_declaration=True))
    print(json.dumps({'passed': success, 'result': str(out / 'result.json')}, ensure_ascii=False))
    return 0 if success else 1


if __name__ == '__main__': raise SystemExit(run())
