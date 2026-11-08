"""D153版本前提修订的平台接线；仅消费本轮已保存的原57区段输出。

旧0.3经验显式派生0.4待复核分支，单独审核后才起草/内部评价/既有PyGoat
只读试用。不取新来源、不调用AI/原生、不执行目标、不发布；旧40仍按原标签
单列。复用D151文件/退出等工具，不修改旧工具或通过运行时别名伪装版本。
"""
import argparse
import getpass
import json
from pathlib import Path
import sys
import time
import traceback
import uuid
from urllib.error import HTTPError

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'src'), str(ROOT / 'tests/verification'), str(Path(__file__).parent)]
from product_console.environment import Environment
from product_console.store import Store
from product_console.security import contracts as c
from product_console.security.ai import recipe_registry as recipes
from product_console.security.ai.rule_lifecycle import RuleLifecycle
from product_console.security.ai.routes import manager_for
from run_chain import WORKSPACE, history, start_server, stop_server
from verify_recipe_browser import browser_check
from verify_deserialization_v3_platform import load, save, local, reference, exited, dataset_rows
import deserialization_v3_regression as frozen_materials

RECIPE_ID = 'python-request-deserialization/0.4.0-rc1'
SOURCE_RECIPE = 'python-request-deserialization/0.3.0-rc1'
SOURCE_EXPERIENCE = 'aix-5e47f473cd6f4899a1a7f8abbeeb100e:2'
SNAPSHOT = 'ss-e0706f54959a5ced806fbd53df68145c'
HOME = ROOT / 'runtime/d153/platform-run'
RUNTIME_STATUSES = {'exact_declared', 'not_provided', 'conflicting_or_incomplete',
    'unsupported_declared', 'invalid_encoding', 'invalid_declaration', 'material_limit'}


def seal():
    """最终冻结前绝不执行；V4、内部语料、driver及借用工具均核实际字节。"""
    path = ROOT / 'runtime/d153/analysis-freeze.json'; freeze = load(path)
    files = freeze['files']
    if type(files) is not list or not files or len({row['path'] for row in files}) != len(files):
        raise RuntimeError('D153_FREEZE_FILE_SET')
    members = {row['path']: row for row in files}
    required = {'tools/ai_chain/verify_deserialization_v4_platform.py',
        'tools/ai_chain/verify_deserialization_v3_platform.py',
        'tools/ai_chain/deserialization_v3_regression.py', 'tools/ai_chain/deserialization_regression.py',
        'tools/ai_chain/deserialization_v4_browser.mjs'}
    if not required.issubset(members):
        raise RuntimeError('D153_DRIVER_DEPENDENCY_NOT_FROZEN')
    for item in files:
        c.relative_path(item['path'])
        if reference(item['path']) != {key: item[key] for key in ('path', 'bytes', 'sha256')}:
            raise RuntimeError('D153_FROZEN_FILE_CHANGED:' + item['path'])
    recipe = recipes.recipe(RECIPE_ID)
    if freeze['recipe_id'] != RECIPE_ID or freeze['engine_sha256'] != recipes.identity(recipe):
        raise RuntimeError('D153_IMPLEMENTATION_CHANGED')
    corpus_ref = recipes.internal_corpus(recipe)
    if corpus_ref['path'] not in members or reference(corpus_ref['path']) != members[corpus_ref['path']]:
        raise RuntimeError('D153_INTERNAL_CORPUS_NOT_FROZEN')
    corpus = load(ROOT / corpus_ref['path'])
    if type(corpus['cases']) is not list or not corpus['cases']:
        raise RuntimeError('D153_INTERNAL_CORPUS_EMPTY')
    return freeze, recipe, reference(path), corpus, corpus_ref


def regression_gate(result_path, recipe, engine_sha):
    """回读D153实际输出重算原断言；不再分析源码，也不改变原材料或预期。

    源材料仍使用D151的prepare helper，显示名因此仍是D151-development-N。
    批次身份由D153目录、准确V4实现、冻结输入和本次结果决定，不靠显示名。
    """
    path = local(result_path); folder = path.parent
    if path.name != 'result.json' or folder.parent != (ROOT / 'runtime/d153/regression').resolve() or not folder.name.startswith('run-'):
        raise RuntimeError('D153_REGRESSION_SCOPE')
    refs = []

    def read(item):
        refs.append(reference(item)); return load(item)

    result = read(path); implementation = read(folder / 'implementation.json')
    if (result.get('passed') is not True or result.get('targeted_passed') != 3
            or result.get('engine_sha256') != engine_sha or implementation['engine_sha256'] != engine_sha
            or implementation['recipe'] != recipe or result.get('new_unseen_test_executed') is not False):
        raise RuntimeError('D153_REGRESSION_NOT_EXACT_V4')
    _, baseline = frozen_materials.frozen(frozen_materials.BASELINE_BINDING, frozen_materials.BASELINE_BINDING_SHA)
    _, oracle = frozen_materials.frozen(frozen_materials.HOLDOUT_ORACLE, frozen_materials.HOLDOUT_ORACLE_SHA)
    originals = {row['path']: row for row in baseline['payloads']}
    originals.update({row['dataset']['path']: row['dataset'] for row in oracle['datasets']})
    names = frozen_materials.BASELINES + oracle['dataset_inputs']
    if len(names) != 6 or len(set(names)) != 6 or set(names) != set(originals):
        raise RuntimeError('D153_ORIGINAL_MATERIAL_SET')
    source_refs, evaluations, targets = [], [], []
    for number, name in enumerate(names, 1):
        ref = originals[name]; raw, original = frozen_materials.frozen(name, ref['sha256'], ref['bytes'])
        payload = read(folder / ('group-' + str(number) + '.json'))
        expected = {**original, 'name': 'D151-development-' + str(number),
            'recipe_sha256': c.digest(c.encoded(recipe))}
        if c.encoded(payload) != c.encoded(expected):
            raise RuntimeError('D153_ORACLE_OR_RUNTIME_MATERIAL_CHANGED:' + name)
        project = read(folder / ('project-' + str(number) + '.json'))
        check_runtime(project['runtime_evidence'], [{'path': row['path'],
            'runtime_resolution': row['runtime_resolution']} for row in project['files']],
            [point for row in project['files'] for point in row['type_evidence']],
            [point for row in project['files'] for point in row['binding_error_evidence']])
        actual = frozen_materials.evaluate_regions(payload, project)
        layer = 'D149-real18' if number < 3 else 'D150-real39'
        evaluations.append({'layer': layer, 'group': str(number), **actual})
        cases = [row for row in payload['cases'] if row['id'] in frozen_materials.TARGETS]
        if cases:
            targets.extend(frozen_materials.evaluate_regions({**payload, 'cases': cases}, project)['results'])
        source_refs.append({'path': name, 'sha256': c.digest(raw), 'bytes': len(raw),
            'original_source_case_oracle_sha256': c.digest(c.encoded({key: original.get(key)
                for key in ('files', 'cases', 'dependency_files')}))})
    binding = {'role': 'development_regression_not_unseen', 'source_refs': source_refs, 'original_cases': 57,
        'target_case_ids': sorted(frozen_materials.TARGETS), 'model_calls': 0, 'new_source_fetches': 0,
        'expectations_modified': False}
    target_result = {'results': targets, 'passed': len(targets) == 3 and all(row['passed'] for row in targets)}
    if (read(folder / 'material-binding.json') != binding
            or read(folder / 'unified-real-source-evaluations.json') != evaluations
            or read(folder / 'targeted.json') != target_result or not target_result['passed']
            or {row['id'] for row in targets} != frozen_materials.TARGETS):
        raise RuntimeError('D153_PERSISTED_REGION_RESULTS_CHANGED')
    layers = {}
    for layer, total in (('D149-real18', 18), ('D150-real39', 39)):
        rows = [row for group in evaluations if group['layer'] == layer for row in group['results']]
        if (len(rows) != total or not all(row['passed'] is True for row in rows)
                or result['layers'][layer]['total'] != total or result['layers'][layer]['passed'] != total):
            raise RuntimeError('D153_REGRESSION_EFFECT_FAILED:' + layer)
        layers[layer] = {'total': total, 'passed': total}
    comparison = read(folder / 'unchanged-legacy40-comparison.json')
    old = load(ROOT / 'rules/python-request-deserialization/0.2.0-rc1/corpus.json')
    if len(comparison['cases']) != 40 or len(old['cases']) != 40 or comparison['expectations_modified'] is not False:
        raise RuntimeError('D153_OLD40_ORACLE_DENOMINATOR')
    compared = []
    for original, row in zip(old['cases'], comparison['cases'], strict=True):
        actual = row['actual']; hits, gaps = actual['candidates'], actual['gaps']
        if (row['id'] != original['id'] or row['expected'] != original['expected']
                or row['source_sha256'] != c.digest(original['source'].encode('utf8'))
                or type(hits) is not list or type(gaps) is not list):
            raise RuntimeError('D153_OLD40_CHANGED_OR_UNKNOWN')
        passed = {'candidate': bool(hits), 'no_candidate': not hits and not gaps,
            'gap': not hits and bool(gaps)}[original['expected']]
        if row['passed'] is not passed:
            raise RuntimeError('D153_OLD40_FALSE_PASSED')
        compared.append({'id': row['id'], 'expected': row['expected'], 'passed': passed})
    equal = all(row['passed'] for row in compared)
    if comparison['passed'] is not equal:
        raise RuntimeError('D153_OLD40_FALSE_SUMMARY')
    return {'result': reference(path), 'files': refs, 'local_effect_passed': True, 'targeted_passed': 3,
        'layers': layers, 'legacy40_equal': equal, 'legacy40': {'total': 40,
            'passed': sum(row['passed'] for row in compared), 'differences': [row for row in compared if not row['passed']]},
        'unseen_executed': False, 'overall_release_ready': False}


def check_runtime(materials, rows, typed, binding_errors):
    """版本声明不是实装证明；未知/3.14不能借宿主3.12给fromhex确定异常。"""
    if any(type(value) is not list for value in (materials, rows, typed, binding_errors)):
        raise RuntimeError('D153_RUNTIME_EVIDENCE_UNKNOWN')
    by_path = {}
    for row in rows:
        path, value = row['path'], row['runtime_resolution']
        if path in by_path or value['schema'] != 'python-runtime-declaration/1' or value['status'] not in RUNTIME_STATUSES:
            raise RuntimeError('D153_RUNTIME_RESOLUTION_INVALID')
        if value['installed'] is not False or value['deployment_verified'] is not False or type(value['evidence']) is not list:
            raise RuntimeError('D153_RUNTIME_NOT_DEPLOYMENT_PROOF')
        if value['status'] == 'exact_declared':
            if value['minor'] not in {'3.12', '3.14'} or not value['evidence']:
                raise RuntimeError('D153_RUNTIME_EXACT_WITHOUT_DECLARATION')
        elif value['minor'] is not None:
            raise RuntimeError('D153_UNKNOWN_RUNTIME_BORROWS_MINOR')
        by_path[path] = value
    material_shas = {}
    for material in materials:
        if (material['role'] != 'runtime_declaration_material' or Path(material['path']).name != '.python-version'
                or material['installed'] is not False):
            raise RuntimeError('D153_RUNTIME_MATERIAL_NOT_EXACT')
        c.sha(material['source_sha256'])
        if type(material['bytes']) is not int or material['bytes'] < 0 or material['path'] in material_shas:
            raise RuntimeError('D153_RUNTIME_MATERIAL_IDENTITY')
        material_shas[material['path']] = material['source_sha256']
    for value in by_path.values():
        for point in value['evidence']:
            if (point['role'] != 'declared_python_runtime' or point['installed'] is not False
                    or material_shas.get(point['path']) != point['source_sha256']):
                raise RuntimeError('D153_RUNTIME_DECLARATION_WITHOUT_MATERIAL')
    for point in typed:
        if point.get('role') == 'definite_exception' and point.get('reason', '').startswith('fromhex_requires_text'):
            resolved = by_path.get(point.get('path'))
            if resolved is None or resolved['status'] != 'exact_declared' or resolved['minor'] != '3.12':
                raise RuntimeError('D153_FROMHEX_DEFINITE_WITHOUT_EXACT_312')
    for point in binding_errors:
        if (point['role'] != 'definite_argument_binding_error' or point['exception'] != 'TypeError'
                or point['api'] not in {'pickle.loads', 'builtins.bytes.fromhex'}
                or point['runtime_resolution'] != by_path.get(point['path'])):
            raise RuntimeError('D153_SIGNATURE_EVIDENCE_NOT_BOUND_TO_RUNTIME')
    return {'source_files': len(rows), 'declaration_materials': len(materials),
        'exact_declared': sum(row['status'] == 'exact_declared' for row in by_path.values()),
        'unknown_or_unsupported': sum(row['status'] != 'exact_declared' for row in by_path.values()),
        'binding_errors': len(binding_errors), 'installed': False, 'deployment_verified': False}


class ActionJournal:
    """仅五个批准动作；规范请求SHA及PG事务回执共同约束准确接续。"""
    def __init__(self, store, client, out):
        self.store, self.client, self.out = store, client, out

    def post(self, path, body, label, action):
        if label not in {'scope-proposal', 'scope-approved', 'draft', 'internal', 'pygoat-trial'}:
            raise RuntimeError('D153_ACTION_SCOPE')
        sha = c.digest(c.encoded({'path': path, 'body': body})); key = 'd153-v4:' + sha
        fingerprint = c.digest(c.encoded({'action': action, 'payload': body}))
        intent_path = HOME / 'actions' / (label + '.intent.json'); cache_path = HOME / 'actions' / (sha + '.json')
        intent = {'path': path, 'request_sha256': sha, 'key': key, 'action': action, 'fingerprint': fingerprint}
        exists = intent_path.exists()
        if exists and load(intent_path) != intent:
            raise RuntimeError('D153_ACTION_REQUEST_CHANGED:' + label)
        with self.store.connect() as db:
            committed = db.execute('SELECT fingerprint,response FROM commands WHERE workspace=%s AND key=%s',
                (self.store.workspace, key)).fetchone()
        if committed is not None:
            if committed['fingerprint'] != fingerprint:
                raise RuntimeError('D153_COMMAND_FINGERPRINT_CHANGED:' + label)
            response = committed['response']
            receipt = {'request_sha256': sha, 'response_sha256': c.digest(c.encoded(response)), 'result': response}
            if cache_path.exists() and load(cache_path) != receipt:
                raise RuntimeError('D153_ACTION_RECEIPT_CHANGED:' + label)
            if not cache_path.exists():
                save(cache_path, receipt)
            save(self.out / ('reused-' + label + '.json'), {'request_sha256': sha, 'id': response.get('id')})
            return response
        if exists or cache_path.exists():
            raise RuntimeError('D153_UNCOMMITTED_ACTION_NO_REDISPATCH:' + label)
        save(intent_path, intent)
        try:
            response = self.client.call(path, body, key=key)
        except HTTPError as exc:
            raw = exc.read(); (self.out / ('http-error-' + label + '.bin')).write_bytes(raw)
            raise RuntimeError('D153_HTTP_' + str(exc.code) + ':' + raw.decode('utf8', 'replace')[:500]) from exc
        except Exception:
            (self.out / ('request-error-' + label + '.txt')).write_text(traceback.format_exc(), encoding='utf8')
            raise
        save(cache_path, {'request_sha256': sha, 'response_sha256': c.digest(c.encoded(response)), 'result': response})
        return response


def capture(store, broker, client):
    """只读取保护身份；不复制旧结果正文或创建来源、任务和数据集。"""
    return {'records': history(store), 'datasets': dataset_rows(store),
        'sources': client.call('/projects')['items'], 'tasks': client.call('/tasks')['items'],
        'ai_jobs': broker.repo.list('job'), 'channels': client.call('/ai/rules')['channels'],
        'source_family': broker.repo.list('experience', SOURCE_EXPERIENCE.rsplit(':', 1)[0])}


def main():
    """最终冻结后才能执行；owned服务清理和原件保护失败均不能输出工作流成功。"""
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--execute', action='store_true'); mode.add_argument('--resume', action='store_true')
    parser.add_argument('--regression', required=True); args = parser.parse_args()
    if args.execute:
        HOME.mkdir(exist_ok=False); (HOME / 'actions').mkdir()
    elif not (HOME / 'actions').is_dir():
        raise RuntimeError('D153_NO_RESUME_STATE')
    out = HOME / ('attempt-' + time.strftime('%Y%m%d-%H%M%S') + '-' + uuid.uuid4().hex[:6]); out.mkdir()
    result = {'schema': 'd153-v4-platform-result/1', 'workflow_passed': False, 'local_effect_passed': False,
        'legacy40_equal': None, 'unseen_executed': False, 'new_unseen_test_executed': False,
        'overall_release_ready': False, 'model_calls': 0, 'native_calls': 0, 'docker_calls': 0,
        'source_imports': 0, 'target_started': False, 'production_published': False, 'old_chain_rerun': False}
    env = Environment(ROOT); started = False; store = server = thread = client = baseline = None
    checks, cleanup = [], {}; old_stderr = sys.stderr; log = (out / 'service.stderr.log').open('x', encoding='utf8')
    begun = time.monotonic()

    def check(name, value, detail=None):
        row = {'name': name, 'passed': bool(value), 'detail': detail}; checks.append(row)
        save(out / ('check-%03d.json' % len(checks)), row)
        if not value:
            raise AssertionError(name)

    try:
        binding, recipe, freeze_ref, corpus, corpus_ref = seal(); save(out / 'analysis-seal.json', binding)
        gate = regression_gate(args.regression, recipe, binding['engine_sha256']); save(out / 'regression-readback.json', gate)
        result.update(local_effect_passed=True, legacy40_equal=gate['legacy40_equal'], legacy40=gate['legacy40'], regression=gate['result'])
        run_binding = {'freeze': freeze_ref, 'regression': gate['result'], 'recipe_id': RECIPE_ID,
            'engine_sha256': binding['engine_sha256'], 'snapshot_id': SNAPSHOT,
            'source_experience_version': SOURCE_EXPERIENCE, 'corpus': corpus_ref, 'corpus_cases': len(corpus['cases'])}
        run_path = HOME / 'run-binding.json'
        if run_path.exists():
            check('resume_exact_frozen_inputs', load(run_path) == run_binding)
        else:
            save(run_path, run_binding)
        state = env.status(); save(out / 'database-before.json', state)
        if state['state'] != 'running':
            if state['state'] != 'stopped':
                raise RuntimeError('D153_EXISTING_DATABASE_REQUIRED')
            started = True; save(out / 'database-start.json', env.start())
        base = Store.from_root(ROOT, getpass.getuser()); store = Store(base.connection, WORKSPACE, getpass.getuser())
        sys.stderr = log; server, thread, client = start_server(store); broker = manager_for(server); rules = RuleLifecycle(broker)
        source = broker.repo.get('experience', SOURCE_EXPERIENCE); detail = broker.detail(source['source_job'])
        check('exact_v3_approved_source_remains_valid', source['status'] == 'approved'
            and recipes.experience_scope(source) == [SOURCE_RECIPE] and detail['state']['state'] == 'completed'
            and detail['state']['manifest']['artifacts']['result.json']['sha256'] == source['source_result_sha256'])
        current = capture(store, broker, client); before_path = HOME / 'preservation-before.json'
        if before_path.exists():
            baseline = load(before_path)
        else:
            save(before_path, current); baseline = current
        check('unchanged_inputs_before_any_new_action', all(current[key] == baseline[key]
            for key in ('datasets', 'sources', 'tasks', 'ai_jobs', 'channels', 'source_family')))
        check('existing_pygoat_snapshot_not_reimported', any(row['id'] == SNAPSHOT for row in current['sources']))
        post = ActionJournal(store, client, out).post; family = source['experience_id']; recipe_sha = c.digest(c.encoded(recipe))
        pending = post('/ai/experiences/' + family + '/derive-recipe-scope', {'expected_previous_id': SOURCE_EXPERIENCE,
            'recipe_id': RECIPE_ID, 'expected_recipe_sha256': recipe_sha, 'confirm_derivation': True},
            'scope-proposal', 'ai.experience.derive-recipe-scope:' + family)
        check('new_v4_branch_pending_not_inherited', pending['experience_id'] != family and pending['status'] == 'pending'
            and pending['revision'] == 1 and pending['derived_from_experience_version'] == SOURCE_EXPERIENCE
            and pending['requested_recipe_id'] == RECIPE_ID and pending['new_model_inference'] is False
            and 'rule_recipe_ids' not in pending)
        reviewed = post('/ai/experiences/' + pending['experience_id'] + '/review', {
            'expected_previous_id': pending['id'], 'status': 'approved', 'origin': 'delegated_source_review', 'days': 90,
            'note': 'D153同机制0.4新版本的受托复核：loads位置专用签名、准确Python minor声明和fromhex分支；'
                '复用旧AI来源，不是新推理、独立人工或新未见评价；旧0.3批准范围不扩大。',
            'refinement': {'kind': 'risk_pattern', 'recipe_ids': [RECIPE_ID],
                'conditions': ['只依准确来源、类型、签名和固定版本语义定位条件候选。',
                    '.python-version只是批准原件中的声明；最近祖先、冲突和未知分别保存，不代表安装或部署。',
                    '复用E纯参数/返回边界，不冒充native或正式前端验收。'],
                'exceptions': ['未知minor不得按宿主3.12给fromhex确定异常；3.14字节转换仍有有效输入条件。',
                    '旧40原标签不改，原57已经是开发回归，新未见支线未执行。',
                    '候选不是确认漏洞；缺口和其他语言限制不删除，不据此正式发布。']}},
            'scope-approved', 'ai.experience.revise:' + pending['experience_id'])
        check('review_scope_is_only_v4', reviewed['rule_recipe_ids'] == [RECIPE_ID] and reviewed['status'] == 'approved'
            and reviewed['review_origin'] == 'delegated_source_review')
        draft = post('/ai/rules/drafts', {'experience_version': reviewed['id'], 'recipe_id': RECIPE_ID,
            'expected_recipe_sha256': recipe_sha}, 'draft', 'rule.create')
        check('draft_uses_exact_v4_and_review', draft['recipe'] == recipe and draft['experience_version'] == reviewed['id']
            and draft['engine_sha256'] == binding['engine_sha256'])
        internal = post('/ai/rules/drafts/' + draft['id'] + '/evaluate', {'expected_draft_sha256': draft['sha256']},
            'internal', 'rule.evaluate:' + draft['id'])
        expected_count = len(corpus['cases'])
        check('internal_exact_frozen_corpus_not_old_38', internal['passed'] is True
            and internal['counts']['total'] == expected_count and internal['counts']['passed'] == expected_count
            and internal['dataset_id'] == corpus['id'] and internal['dataset_sha256'] == corpus_ref['sha256']
            and internal['draft_id'] == draft['id'] and internal['engine_sha256'] == binding['engine_sha256']
            and internal['independent_external'] is False and internal['promotion_eligible'] is False, internal['counts'])
        trial = post('/ai/rules/drafts/' + draft['id'] + '/trial', {'snapshot_id': SNAPSHOT,
            'expected_draft_sha256': draft['sha256']}, 'pygoat-trial', 'rule.trial:' + draft['id'])
        hits = {(row['path'], row['start_line'], row['destination']) for row in trial['candidates']}
        check('pygoat_original_211_551_retained', ('introduction/views.py', 211, 'pickle.loads') in hits
            and ('introduction/views.py', 551, 'yaml.load') in hits, sorted(hits))
        runtime = check_runtime(trial['runtime_evidence'], trial['runtime_resolution'], trial['type_evidence'],
            trial['binding_error_evidence'])
        check('trial_exact_v4_not_native_or_execution', trial['recipe_id'] == RECIPE_ID and trial['snapshot_id'] == SNAPSHOT
            and trial['draft_id'] == draft['id'] and trial['draft_sha256'] == draft['sha256']
            and trial['engine_sha256'] == binding['engine_sha256'] and trial['engine_reuse']['native'] is False
            and type(trial['e_summary_evidence']) is list and trial['source_execution'] is False
            and trial['model_calls'] == 0 and trial['security_confirmation'] is False and trial['trial_only'] is True, runtime)
        saved = {'pending': pending, 'reviewed': reviewed, 'draft': draft, 'evaluation': internal, 'trial': trial}
        save(out / 'v4-records.json', saved)
        check('exact_new_records_persist_all_runtime_type_and_e_fields', broker.repo.get('experience', pending['id']) == pending
            and broker.repo.get('experience', reviewed['id']) == reviewed and rules.repo.get('draft', draft['id']) == draft
            and rules.repo.get('evaluation', internal['id']) == internal and rules.repo.get('run', trial['id']) == trial)
        save(out / 'browser-target.json', {'origin': server.origin,
            'project_name': next(row['name'] for row in current['sources'] if row['id'] == SNAPSHOT),
            'recipe_id': RECIPE_ID, 'draft_id': draft['id'], 'experience_version': reviewed['id'],
            'source_experience_version': SOURCE_EXPERIENCE, 'evaluation_id': internal['id'],
            'internal_total': internal['counts']['total'], 'trial_id': trial['id']})
        browser = browser_check(out, script=Path(__file__).with_name('deserialization_v4_browser.mjs'))
        check('actual_v4_pages_show_runtime_and_version_boundary', browser['passed'] is True, browser)
        if seal()[2] != freeze_ref:
            raise RuntimeError('D153_FREEZE_CHANGED_DURING_WORKFLOW')
        view = client.call('/ai/rules'); save(out / 'before-restart.json', view)
        stopped = stop_server(server, thread); save(out / 'first-stop.json', stopped)
        check('first_owned_service_exited', exited(stopped)); server = thread = None
        server, thread, client = start_server(store); broker = manager_for(server); rules = RuleLifecycle(broker)
        check('restart_exact_readback_no_auto_execution', client.call('/ai/rules') == view
            and broker.repo.get('experience', reviewed['id']) == reviewed
            and rules.repo.get('evaluation', internal['id']) == internal and rules.repo.get('run', trial['id']) == trial)
        result.update(workflow_passed=True, status='known_effect_and_v4_workflow_complete_unseen_not_executed',
            experience_version=reviewed['id'], source_experience_version=SOURCE_EXPERIENCE, draft_id=draft['id'],
            evaluation_id=internal['id'], trial_id=trial['id'], internal_counts=internal['counts'],
            pygoat_candidates=sorted(hits), pygoat_method_gaps=len(trial['gaps']),
            pygoat_other_limits=len(trial['coverage_limitations']), type_evidence_count=len(trial['type_evidence']),
            e_summary_evidence_count=len(trial['e_summary_evidence']), runtime=runtime, engine_reuse=trial['engine_reuse'])
    except Exception as exc:
        result.update(status='failed', error_type=type(exc).__name__, error=str(exc))
        (out / 'failure.traceback.txt').write_text(traceback.format_exc(), encoding='utf8')
    finally:
        if baseline is not None and store is not None:
            try:
                if server is None or client is None:
                    raise RuntimeError('D153_PRESERVATION_READBACK_UNAVAILABLE')
                after = capture(store, manager_for(server), client); save(out / 'preservation-after.json', after)
                check('old_record_ids_and_hashes_retained', all(all(row in after['records'][kind] for row in rows)
                    for kind, rows in baseline['records'].items()))
                check('datasets_sources_tasks_aijobs_channels_and_old_family_unchanged', all(after[key] == baseline[key]
                    for key in ('datasets', 'sources', 'tasks', 'ai_jobs', 'channels', 'source_family')))
            except Exception as exc:
                cleanup['preservation_error'] = repr(exc); result['workflow_passed'] = False
        if server is not None:
            try:
                cleanup['server'] = stop_server(server, thread)
                if not exited(cleanup['server']): result['workflow_passed'] = False
            except Exception as exc:
                cleanup['server_error'] = repr(exc); result['workflow_passed'] = False
        if started:
            try:
                cleanup['database'] = env.stop()
                if cleanup['database'].get('state') != 'stopped' or cleanup['database'].get('data_preserved') is not True:
                    result['workflow_passed'] = False
            except Exception as exc:
                cleanup['database_error'] = repr(exc); result['workflow_passed'] = False
        log.flush(); sys.stderr = old_stderr; log.close()
        result.update(checks=checks, seconds=time.monotonic() - begun,
            result_path=(out / 'result.json').relative_to(ROOT).as_posix())
        save(out / 'cleanup.json', cleanup); save(out / 'result.json', result)
    print(json.dumps({key: result[key] for key in ('workflow_passed', 'local_effect_passed', 'legacy40_equal',
        'unseen_executed', 'overall_release_ready', 'result_path')}, ensure_ascii=False))
    return 0 if result['workflow_passed'] and result['local_effect_passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
