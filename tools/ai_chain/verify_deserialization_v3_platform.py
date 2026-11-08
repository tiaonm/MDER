"""D151本地V3接线：旧经验显式版本复核→内部评价→既有PyGoat只读试用。

只在最终analysis-freeze及真实3/3、18/18、39/39原件核验后执行。不取新
源码、不调用模型/原生、不启动目标、不发布；未见支线仍未执行。旧40差异
单列，工作流成功不能冒充整体发布就绪。动作回读准确事务回执，不盲目重派。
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
from product_console.security.ai.routes import manager_for
from product_console.security.ai.rule_lifecycle import RuleLifecycle
from run_chain import start_server, stop_server, history, WORKSPACE
from verify_recipe_browser import browser_check
import deserialization_v3_regression as regression


SNAPSHOT = 'ss-e0706f54959a5ced806fbd53df68145c'
SOURCE_EXPERIENCE = 'aix-f4699ca78b1159c2a7373b4f8c232be8:2'
HOME = ROOT / 'runtime/d151/platform-run'


def load(path):
    """只读本地JSON；原件中的URL不触发外部请求。"""
    return json.loads(Path(path).read_bytes())


def save(path, value):
    """独占追加证据，任何失败和前次回执都不覆盖。"""
    with Path(path).open('xb') as stream:
        stream.write(c.encoded(value))


def local(path):
    """所有输入必须是当前工作区实际文件，不跟随越界链接读取资料。"""
    path = Path(path)
    absolute = (ROOT / path).resolve(strict=True) if not path.is_absolute() else path.resolve(strict=True)
    if not absolute.is_relative_to(ROOT.resolve()) or not absolute.is_file():
        raise RuntimeError('D151_LOCAL_REFERENCE_SCOPE')
    return absolute


def reference(path):
    path = local(path); raw = path.read_bytes()
    return {'path': path.relative_to(ROOT.resolve()).as_posix(), 'sha256': c.digest(raw), 'bytes': len(raw)}


def seal():
    """必须先有M最终冻结；逐文件原字节及实际V3身份同时成立才允许接线。"""
    freeze_path = ROOT / 'runtime/d151/analysis-freeze.json'
    freeze = load(freeze_path); files = freeze['files']
    if type(files) is not list or not files or len({item['path'] for item in files}) != len(files):
        raise RuntimeError('D151_ANALYSIS_FREEZE_FILE_SET')
    for item in files:
        c.relative_path(item['path']); actual = reference(item['path'])
        if actual != {key: item[key] for key in ('path', 'sha256', 'bytes')}:
            raise RuntimeError('D151_ANALYSIS_FREEZE_CHANGED:' + item['path'])
    recipe = recipes.recipe(recipes.DESERIALIZATION_V3_ID)
    if freeze['engine_sha256'] != recipes.identity(recipe):
        raise RuntimeError('D151_IMPLEMENTATION_CHANGED')
    return freeze, recipe, reference(freeze_path)


def regression_gate(result_path, recipe, engine_sha):
    """从原项目输出重新计算判定，不拿摘要passed或旧标签补成当前成功。

    这里只读已完成分析，调用纯判定器；不会重新运行检测器、准备新来源或
    把转开发的18/39区段改称独立未见。原40也只比较原标签和保存结果。
    """
    result_path = local(result_path); folder = result_path.parent
    relative = result_path.relative_to(ROOT.resolve()).as_posix()
    if (result_path.name != 'result.json' or not relative.startswith('runtime/d151/regression/run-')
            or folder.parent != (ROOT / 'runtime/d151/regression').resolve()):
        raise RuntimeError('D151_REGRESSION_REFERENCE_SCOPE')
    refs = []

    def read(path):
        refs.append(reference(path)); return load(path)

    result = read(result_path); implementation = read(folder / 'implementation.json')
    if (result.get('passed') is not True or result.get('targeted_passed') != 3
            or result.get('engine_sha256') != engine_sha
            or implementation['engine_sha256'] != engine_sha or implementation['recipe'] != recipe
            or result.get('new_unseen_test_executed') is not False):
        raise RuntimeError('D151_REGRESSION_NOT_CURRENT_COMPLETE')
    # 先核不可重算代替的旧封存身份，再按原manifest核每份实际输入字节。
    _, baseline = regression.frozen(regression.BASELINE_BINDING, regression.BASELINE_BINDING_SHA)
    _, oracle = regression.frozen(regression.HOLDOUT_ORACLE, regression.HOLDOUT_ORACLE_SHA)
    sources = {row['path']: row for row in baseline['payloads']}
    sources.update({row['dataset']['path']: row['dataset'] for row in oracle['datasets']})
    names = regression.BASELINES + oracle['dataset_inputs']
    if len(names) != 6 or len(set(names)) != 6 or set(names) != set(sources):
        raise RuntimeError('D151_REGRESSION_ORIGINAL_SET')
    evaluations, target_rows, source_refs = [], [], []
    for number, name in enumerate(names, 1):
        source_ref = sources[name]
        raw, before = regression.frozen(name, source_ref['sha256'], source_ref['bytes'])
        payload = read(folder / ('group-' + str(number) + '.json'))
        expected = {**before, 'name': 'D151-development-' + str(number),
            'recipe_sha256': c.digest(c.encoded(recipe))}
        if c.encoded(payload) != c.encoded(expected):
            raise RuntimeError('D151_REGRESSION_ORACLE_CHANGED:' + name)
        project = read(folder / ('project-' + str(number) + '.json'))
        evaluated = regression.evaluate_regions(payload, project)
        layer = 'D149-real18' if number < 3 else 'D150-real39'
        evaluations.append({'layer': layer, 'group': str(number), **evaluated})
        cases = [row for row in payload['cases'] if row['id'] in regression.TARGETS]
        if cases:
            target_rows.extend(regression.evaluate_regions({**payload, 'cases': cases}, project)['results'])
        source_refs.append({'path': name, 'sha256': c.digest(raw), 'bytes': len(raw),
            'original_source_case_oracle_sha256': c.digest(c.encoded({key: before.get(key)
                for key in ('files', 'cases', 'dependency_files')}))})
    actual_binding = read(folder / 'material-binding.json')
    expected_binding = {'role': 'development_regression_not_unseen', 'source_refs': source_refs,
        'original_cases': 57, 'target_case_ids': sorted(regression.TARGETS), 'model_calls': 0,
        'new_source_fetches': 0, 'expectations_modified': False}
    if actual_binding != expected_binding or read(folder / 'unified-real-source-evaluations.json') != evaluations:
        raise RuntimeError('D151_REGRESSION_PERSISTED_RESULTS_CHANGED')
    targeted = {'results': target_rows, 'passed': len(target_rows) == 3 and all(row['passed'] for row in target_rows)}
    if (not targeted['passed'] or {row['id'] for row in target_rows} != regression.TARGETS
            or read(folder / 'targeted.json') != targeted):
        raise RuntimeError('D151_REGRESSION_TARGETS_NOT_3_OF_3')
    layers = {}
    for layer, total in (('D149-real18', 18), ('D150-real39', 39)):
        rows = [row for item in evaluations if item['layer'] == layer for row in item['results']]
        if len(rows) != total or not all(row['passed'] is True for row in rows):
            raise RuntimeError('D151_REGRESSION_EFFECT_FAILED:' + layer)
        stated = result['layers'][layer]
        if stated['total'] != total or stated['passed'] != total:
            raise RuntimeError('D151_REGRESSION_COUNTS_MISMATCH:' + layer)
        layers[layer] = {'total': total, 'passed': total}
    comparison = read(folder / 'unchanged-legacy40-comparison.json')
    corpus = load(ROOT / 'rules/python-request-deserialization/0.2.0-rc1/corpus.json')
    if len(comparison['cases']) != 40 or len(corpus['cases']) != 40 or comparison['expectations_modified'] is not False:
        raise RuntimeError('D151_LEGACY40_DENOMINATOR_CHANGED')
    legacy = []
    for old, row in zip(corpus['cases'], comparison['cases'], strict=True):
        if (row['id'] != old['id'] or row['expected'] != old['expected']
                or row['source_sha256'] != c.digest(old['source'].encode('utf8'))):
            raise RuntimeError('D151_LEGACY40_ORACLE_CHANGED')
        actual = row['actual']; hits, gaps = actual['candidates'], actual['gaps']
        if type(hits) is not list or type(gaps) is not list:
            raise RuntimeError('D151_LEGACY40_OUTPUT_UNKNOWN')
        passed = {'candidate': bool(hits), 'no_candidate': not hits and not gaps,
            'gap': not hits and bool(gaps)}[old['expected']]
        if row['passed'] is not passed:
            raise RuntimeError('D151_LEGACY40_FALSE_PASSED')
        legacy.append({'id': old['id'], 'expected': old['expected'], 'passed': passed})
    equal = all(row['passed'] for row in legacy)
    if comparison['passed'] is not equal:
        raise RuntimeError('D151_LEGACY40_SUMMARY_CHANGED')
    return {'result': reference(result_path), 'files': refs, 'targeted_passed': 3,
        'layers': layers, 'local_effect_passed': True, 'legacy40_equal': equal,
        'legacy40': {'total': 40, 'passed': sum(row['passed'] for row in legacy),
            'differences': [row for row in legacy if not row['passed']]},
        'unseen_executed': False, 'overall_release_ready': False}


def exited(state):
    """停止ACK不算退出；自有线程、请求与监听必须逐项确认。"""
    return (state.get('ai_threads_exited') is True and state.get('ai_active') is False
        and state.get('platform_thread_exited') is True and state.get('requests_drained') is True
        and state.get('listener_closed') is True)


def dataset_rows(store):
    with store.connect() as db:
        return db.execute('SELECT workspace,id,payload_sha256 FROM security_rule_dataset_records ORDER BY workspace,id').fetchall()


def main():
    """执行一轮或准确接续；未提交动作失败不会自动重试，已提交只回读事务回执。"""
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--execute', action='store_true'); mode.add_argument('--resume', action='store_true')
    parser.add_argument('--regression', required=True)
    args = parser.parse_args()
    if args.execute:
        HOME.mkdir(exist_ok=False); (HOME / 'actions').mkdir()
    elif not (HOME / 'actions').is_dir():
        raise RuntimeError('D151_NO_PLATFORM_RESUME_STATE')
    out = HOME / ('attempt-' + time.strftime('%Y%m%d-%H%M%S') + '-' + uuid.uuid4().hex[:6]); out.mkdir()
    result = {'schema': 'd151-v3-platform-result/1', 'workflow_passed': False,
        'local_effect_passed': False, 'legacy40_equal': None, 'unseen_executed': False,
        'new_unseen_test_executed': False, 'overall_release_ready': False, 'target_started': False,
        'model_calls': 0, 'native_calls': 0, 'docker_calls': 0, 'source_imports': 0,
        'production_published': False, 'old_chain_rerun': False}
    env = Environment(ROOT); started = False; store = server = thread = client = None
    baseline = None; checks = []; cleanup = {}; old_stderr = sys.stderr
    log = (out / 'service.stderr.log').open('x', encoding='utf8'); begun = time.monotonic()

    def check(name, condition, detail=None):
        row = {'name': name, 'passed': bool(condition), 'detail': detail}; checks.append(row)
        save(out / ('check-%03d.json' % len(checks)), row)
        if not condition:
            raise AssertionError(name)

    def post(path, body, label, action):
        """请求按规范SHA缓存；接续读PG准确回执，不重新派发已提交或未知动作。"""
        request_sha = c.digest(c.encoded({'path': path, 'body': body}))
        key = 'd151-platform:' + request_sha
        fingerprint = c.digest(c.encoded({'action': action, 'payload': body}))
        intent_path = HOME / 'actions' / (label + '.intent.json')
        cached_path = HOME / 'actions' / (request_sha + '.json')
        intent = {'label': label, 'path': path, 'request_sha256': request_sha,
            'idempotency_key': key, 'action': action, 'fingerprint': fingerprint}
        prior_intent = intent_path.exists()
        if prior_intent and load(intent_path) != intent:
            raise RuntimeError('D151_CACHED_ACTION_CHANGED:' + label)
        # PG命令表是事务提交依据；本地receipt不能给不存在的提交补权威。
        with store.connect() as db:
            committed = db.execute('SELECT fingerprint,response FROM commands WHERE workspace=%s AND key=%s',
                (store.workspace, key)).fetchone()
        if committed is not None:
            if committed['fingerprint'] != fingerprint:
                raise RuntimeError('D151_COMMAND_FINGERPRINT_CHANGED:' + label)
            value = committed['response']
            if cached_path.exists():
                cached = load(cached_path)
                if (cached['request_sha256'] != request_sha or cached['response_sha256'] != c.digest(c.encoded(value))
                        or cached['result'] != value):
                    raise RuntimeError('D151_CACHED_RESPONSE_CHANGED:' + label)
            else:
                save(cached_path, {'request_sha256': request_sha, 'response_sha256': c.digest(c.encoded(value)),
                    'result': value, 'recovered_from_committed_command': True})
            save(out / ('reused-' + label + '.json'), {'request_sha256': request_sha, 'id': value.get('id')})
            return value
        if cached_path.exists() or prior_intent:
            raise RuntimeError('D151_ACTION_OUTCOME_UNCOMMITTED_NO_REDISPATCH:' + label)
        save(intent_path, intent)
        try:
            value = client.call(path, body, key=key)
        except HTTPError as exc:
            raw = exc.read(); (out / ('http-error-' + label + '.bin')).write_bytes(raw)
            raise RuntimeError('D151_HTTP_' + str(exc.code) + ':' + raw.decode('utf8', 'replace')[:500]) from exc
        except Exception:
            # 请求可能已提交但回执丢失；留intent供下次只读PG确认，绝不自动重派。
            (out / ('request-error-' + label + '.txt')).write_text(traceback.format_exc(), encoding='utf8')
            raise
        save(cached_path, {'request_sha256': request_sha, 'response_sha256': c.digest(c.encoded(value)), 'result': value})
        return value

    try:
        binding, recipe, freeze_ref = seal(); save(out / 'analysis-seal.json', binding)
        gate = regression_gate(args.regression, recipe, binding['engine_sha256'])
        save(out / 'regression-readback.json', gate)
        result.update(local_effect_passed=gate['local_effect_passed'], legacy40_equal=gate['legacy40_equal'],
            regression=gate['result'], legacy40=gate['legacy40'])
        run_binding = {'freeze': freeze_ref, 'regression': gate['result'],
            'recipe_id': recipes.DESERIALIZATION_V3_ID, 'engine_sha256': binding['engine_sha256'],
            'snapshot_id': SNAPSHOT, 'source_experience_version': SOURCE_EXPERIENCE}
        run_path = HOME / 'run-binding.json'
        if run_path.exists():
            check('resume_exact_frozen_inputs', load(run_path) == run_binding)
        else:
            save(run_path, run_binding)
        state = env.status(); save(out / 'database-before.json', state)
        if state['state'] != 'running':
            if state['state'] != 'stopped':
                raise RuntimeError('D151_EXISTING_DATABASE_REQUIRED')
            started = True; save(out / 'database-start.json', env.start())
        base = Store.from_root(ROOT, getpass.getuser()); store = Store(base.connection, WORKSPACE, getpass.getuser())
        sys.stderr = log; server, thread, client = start_server(store)
        broker = manager_for(server); rules = RuleLifecycle(broker)
        source = broker.repo.get('experience', SOURCE_EXPERIENCE)
        old_family = source['experience_id']; original_family = broker.repo.list('experience', old_family)
        source_detail = broker.detail(source['source_job'])
        check('old_approved_scope_and_real_source_intact', source['status'] == 'approved'
            and recipes.experience_scope(source) == [recipes.DESERIALIZATION_V2_ID]
            and source_detail['state']['state'] == 'completed'
            and source_detail['state']['manifest']['artifacts']['result.json']['sha256'] == source['source_result_sha256'])
        baseline_path = HOME / 'preservation-before.json'
        current = {'records': history(store), 'datasets': dataset_rows(store),
            'sources': client.call('/projects')['items'], 'tasks': client.call('/tasks')['items'],
            'ai_jobs': broker.repo.list('job'), 'channels': client.call('/ai/rules')['channels'],
            'old_experience_family': original_family,
            'old_source_result': {'job_id': source['source_job'], 'sha256': source['source_result_sha256']}}
        if baseline_path.exists():
            baseline = load(baseline_path)
        else:
            save(baseline_path, current); baseline = current
        check('source_registered_without_reimport', any(row['id'] == SNAPSHOT for row in current['sources']))
        check('original_family_not_revised', current['old_experience_family'] == baseline['old_experience_family'])
        check('resume_preserves_non_owned_inputs_before_new_actions', all(current[key] == baseline[key]
            for key in ('datasets', 'sources', 'tasks', 'ai_jobs', 'channels', 'old_source_result')))
        save(out / 'source-ai-reference.json', current['old_source_result'])
        pending = post('/ai/experiences/' + old_family + '/derive-recipe-scope', {
            'expected_previous_id': SOURCE_EXPERIENCE, 'recipe_id': recipes.DESERIALIZATION_V3_ID,
            'expected_recipe_sha256': c.digest(c.encoded(recipe)), 'confirm_derivation': True},
            'v3-scope-proposal', 'ai.experience.derive-recipe-scope:' + old_family)
        check('new_pending_scope_does_not_inherit_approval', pending['status'] == 'pending'
            and pending['experience_id'] != old_family and pending['revision'] == 1
            and pending['derived_from_experience_version'] == SOURCE_EXPERIENCE
            and pending['requested_recipe_id'] == recipes.DESERIALIZATION_V3_ID
            and pending['new_model_inference'] is False and 'rule_recipe_ids' not in pending)
        reviewed = post('/ai/experiences/' + pending['experience_id'] + '/review', {
            'expected_previous_id': pending['id'], 'status': 'approved', 'origin': 'delegated_source_review', 'days': 90,
            'note': 'D151同机制配方新版本的明确受托复核：核Python3 bytes/text、url_for及参数/返回关系；'
                '复用原AI来源，不是新AI意见、独立人工判定或独立未见评价；旧0.2批准不扩大。',
            'refinement': {'kind': 'risk_pattern', 'recipe_ids': [recipes.DESERIALIZATION_V3_ID],
                'conditions': ['只对准确请求来源、值类型、保源转换和危险sink关系输出条件候选。',
                    'E参数/返回组件由M只读AST回调消费，不冒充E原生或正式前端已验收。',
                    '依赖版本仅来自准确声明原件，不是已安装或真实部署证明。'],
                'exceptions': ['未知身份、类型、控制流或解析缺口仍明确保留，不用标签补已确认风险。',
                    '确定Python3类型错误及非请求url_for值不当可达风险；其他语言限制另列。',
                    '本轮18/39已转开发回归；未见支线未执行，不据此批准正式发布。']}},
            'v3-scope-approved', 'ai.experience.revise:' + pending['experience_id'])
        check('review_explicitly_approves_only_v3', reviewed['status'] == 'approved'
            and reviewed['rule_recipe_ids'] == [recipes.DESERIALIZATION_V3_ID]
            and reviewed['review_origin'] == 'delegated_source_review')
        draft = post('/ai/rules/drafts', {'experience_version': reviewed['id'],
            'recipe_id': recipes.DESERIALIZATION_V3_ID, 'expected_recipe_sha256': c.digest(c.encoded(recipe))},
            'v3-draft', 'rule.create')
        check('draft_binds_new_review_and_current_v3_bytes', draft['experience_version'] == reviewed['id']
            and draft['recipe'] == recipe and draft['engine_sha256'] == binding['engine_sha256'])
        internal = post('/ai/rules/drafts/' + draft['id'] + '/evaluate',
            {'expected_draft_sha256': draft['sha256']}, 'v3-internal', 'rule.evaluate:' + draft['id'])
        check('v3_38_internal_actual_and_not_independent', internal['passed'] is True
            and internal['counts']['total'] == 38 and internal['counts']['passed'] == 38
            and internal['draft_id'] == draft['id'] and internal['engine_sha256'] == binding['engine_sha256']
            and internal['independent_external'] is False and internal['promotion_eligible'] is False, internal['counts'])
        trial = post('/ai/rules/drafts/' + draft['id'] + '/trial', {'snapshot_id': SNAPSHOT,
            'expected_draft_sha256': draft['sha256']}, 'v3-registered-pygoat-trial', 'rule.trial:' + draft['id'])
        hits = {(row['path'], row['start_line'], row['destination']) for row in trial['candidates']}
        check('pygoat_pickle211_yaml551_retained', ('introduction/views.py', 211, 'pickle.loads') in hits
            and ('introduction/views.py', 551, 'yaml.load') in hits, sorted(hits))
        check('v3_evidence_is_persisted_without_native_or_target', trial['engine_reuse']['native'] is False
            and type(trial['type_evidence']) is list and type(trial['e_summary_evidence']) is list
            and trial['snapshot_id'] == SNAPSHOT and trial['recipe_id'] == recipes.DESERIALIZATION_V3_ID
            and trial['draft_id'] == draft['id'] and trial['draft_sha256'] == draft['sha256']
            and trial['engine_sha256'] == binding['engine_sha256']
            and trial['source_execution'] is False and trial['model_calls'] == 0
            and trial['trial_only'] is True and trial['security_confirmation'] is False)
        check('new_records_match_exact_originals', broker.repo.get('experience', pending['id']) == pending
            and broker.repo.get('experience', reviewed['id']) == reviewed
            and rules.repo.get('draft', draft['id']) == draft
            and rules.repo.get('evaluation', internal['id']) == internal
            and rules.repo.get('run', trial['id']) == trial)
        save(out / 'v3-records.json', {'pending': pending, 'reviewed': reviewed, 'draft': draft,
            'evaluation': internal, 'trial': trial})
        save(out / 'browser-target.json', {'origin': server.origin,
            'project_name': next(row['name'] for row in current['sources'] if row['id'] == SNAPSHOT),
            'recipe_id': recipes.DESERIALIZATION_V3_ID, 'draft_id': draft['id'],
            'experience_version': reviewed['id'], 'source_experience_version': SOURCE_EXPERIENCE,
            'evaluation_id': internal['id'], 'V3evaluationID': internal['id'], 'trial_id': trial['id']})
        browser = browser_check(out, script=Path(__file__).with_name('deserialization_v3_browser.mjs'))
        check('v3_actual_pages_show_version_lineage_and_evidence', browser['passed'] is True, browser)
        if seal()[2] != freeze_ref:
            raise RuntimeError('D151_FREEZE_CHANGED_DURING_PLATFORM')
        snapshot = client.call('/ai/rules'); save(out / 'before-restart.json', snapshot)
        stopped = stop_server(server, thread); save(out / 'first-stop.json', stopped)
        check('first_owned_service_exited', exited(stopped)); server = thread = None
        server, thread, client = start_server(store)
        check('restart_reads_exact_results_without_execution', client.call('/ai/rules') == snapshot)
        broker = manager_for(server); rules = RuleLifecycle(broker)
        check('restart_preserves_type_and_e_summary_evidence', rules.repo.get('run', trial['id']) == trial
            and broker.repo.get('experience', reviewed['id']) == reviewed
            and rules.repo.get('evaluation', internal['id']) == internal)
        result.update(workflow_passed=True, status='workflow_and_known_local_effect_complete_unseen_not_executed',
            experience_version=reviewed['id'], source_experience_version=SOURCE_EXPERIENCE,
            draft_id=draft['id'], evaluation_id=internal['id'], trial_id=trial['id'], internal_counts=internal['counts'],
            pygoat_candidates=sorted(hits), pygoat_method_gaps=len(trial['gaps']),
            pygoat_other_limits=len(trial['coverage_limitations']), type_evidence_count=len(trial['type_evidence']),
            e_summary_evidence_count=len(trial['e_summary_evidence']), engine_reuse=trial['engine_reuse'])
    except Exception as exc:
        result.update(status='failed', error_type=type(exc).__name__, error=str(exc))
        (out / 'failure.traceback.txt').write_text(traceback.format_exc(), encoding='utf8')
    finally:
        # 服务仍存活时先只读核旧历史/源/任务；检查失败同样走后续自有资源清理。
        if baseline is not None and store is not None:
            try:
                after = history(store); save(out / 'records-after.json', after)
                check('old_record_ids_and_hashes_preserved', all(all(row in after[kind] for row in rows)
                    for kind, rows in baseline['records'].items()))
                check('all_dataset_ids_hashes_unchanged', dataset_rows(store) == baseline['datasets'])
                broker = manager_for(server) if server is not None else None
                if broker is None or client is None:
                    raise RuntimeError('D151_FINAL_READBACK_SERVICE_UNAVAILABLE')
                check('original_experience_family_unchanged', broker.repo.list('experience', SOURCE_EXPERIENCE.rsplit(':', 1)[0])
                    == baseline['old_experience_family'])
                check('no_model_job_native_task_or_source_import', broker.repo.list('job') == baseline['ai_jobs']
                    and client.call('/tasks')['items'] == baseline['tasks']
                    and client.call('/projects')['items'] == baseline['sources'])
                check('release_channels_not_changed', client.call('/ai/rules')['channels'] == baseline['channels'])
            except Exception as exc:
                cleanup['preservation_error'] = repr(exc); result['workflow_passed'] = False
        if server is not None:
            try:
                cleanup['server'] = stop_server(server, thread)
                if not exited(cleanup['server']):
                    result['workflow_passed'] = False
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
    print(json.dumps({'workflow_passed': result['workflow_passed'], 'local_effect_passed': result['local_effect_passed'],
        'legacy40_equal': result['legacy40_equal'], 'unseen_executed': False, 'overall_release_ready': False,
        'result': str(out / 'result.json')}, ensure_ascii=False))
    return 0 if result['workflow_passed'] and result['local_effect_passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
