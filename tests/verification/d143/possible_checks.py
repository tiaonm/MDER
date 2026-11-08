"""D143具名可能风险判据：只回读固定原件，不执行源码或把unknown提升为绑定。"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path

from engine_protocol.rules import validate_span

ROOT = Path(__file__).resolve().parents[3]
METHOD = 'possible-static-acceptance/0.1.0-rc1'
TARGET = 'hypothesis.sequelize.instance.query'
MODEL = 'e-i3.possible-sequelize-query'
PREFIX = '可能接收者身份未证明；'
BINDING_REF = {'path': 'runtime/d142/actual-binding.json', 'bytes': 535358,
    'sha256': 'f2c487eb63baffcb75758739e057477665daebdeef5a8b799e99b81d8df58bae'}
ORIGINAL_SCOPE_REF = {'path': 'runtime/d142/mechanisms/evaluation-scope.json', 'bytes': 17518,
    'sha256': 'df164a263635ec63e5c83d873aa5ee79c9fbcb62f29a75f7a7b146ee7c0a8108'}
ORIGINAL_EXECUTION_REF = {
    'path': 'runtime/d142/phase-state/' + BINDING_REF['sha256'] + '/mechanisms/execution.json',
    'bytes': 71433, 'sha256': '2de22c48b80caa823d3a9294d203a3ecfbcfba3cabd5e3e2fa5bbf92bfa85402'}
IDENTITY = {'engine_revision': 'e0015-i3', 'rule_pack': 'e-development-mechanisms/0.2.3-rc1',
    'composition_sha256': '467279f5711c0b42f4348416b64164580f13eafe6aa39d840bc46bf4dc2fab61',
    'rule_pack_sha256': 'bfd4e31e5fe2c7ce1f306b7987d89a4e91d66af8d8a2301298c640de4c20644e',
    'model_pack_sha256': '93043a61f4ca57a27f60bad8b24ad737c8b9a2c8a8e2a708ae69093625783527'}
LOSS_GAPS = frozenset(('callback_capture_escape', 'capability_invalidated', 'nested_dynamic_member_write',
                       'possible_receiver_identity', 'unmodeled_receiver_call'))
CASES = (
    {'id': 'e0015-js-may_capsule', 'assertion': 'possible_source_path_required',
     'semantic_change': 'required_target_is_supported_hypothesis_not_public_binding', 'call_range': [250, 309]},
    {'id': 'e0015-js-may_normal', 'assertion': 'possible_relation_without_candidate_not_safety',
     'semantic_change': 'required_target_is_supported_hypothesis_not_public_binding', 'call_range': [249, 308]},
    {'id': 'e0015-js-may_query_changed', 'assertion': 'explicit_query_change_guard',
     'semantic_change': 'forbidden_hypothesis_requires_positive_guard_evidence', 'call_range': [250, 309]},
    {'id': 'e0015-js-may_field_changed', 'assertion': 'explicit_field_change_guard',
     'semantic_change': 'forbidden_hypothesis_requires_positive_guard_evidence', 'call_range': [250, 309]},
)


def require(value, code):
    if not value:
        raise ValueError('D143_POSSIBLE_' + code)


def sidecar_document(root=ROOT):
    """返回内存中的显式合同；不改原case的requires/forbidden或原材料字节。"""
    return deepcopy({'schema': 'd143-possible-contracts/1', 'method': METHOD,
        'parent_binding_ref': BINDING_REF, 'original_scope_ref': ORIGINAL_SCOPE_REF,
        'original_execution_ref': ORIGINAL_EXECUTION_REF, 'identity': IDENTITY,
        'semantic_remaps': 2, 'guard_strengthenings': 2, 'ordinary_predicate_unchanged': True,
        'source_or_expectation_bytes_changed': False, 'security_confirmation': False,
        'cases': list(CASES)})


def _json(raw):
    def pairs(items):
        value = {}
        for key, item in items:
            require(key not in value, 'DUPLICATE_JSON_KEY'); value[key] = item
        return value
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: require(False, 'NONFINITE_JSON'))


def _location(root, relative):
    require(type(relative) is str and relative and ':' not in relative and '\\' not in relative
            and not relative.startswith('/') and all(p not in ('', '.', '..') for p in relative.split('/')), 'REF_PATH')
    root = Path(root).resolve(); path = root / relative
    require(path.resolve().is_relative_to(root), 'REF_PATH')
    current = path
    while current != root:
        require(not current.is_symlink(), 'REF_LINK'); current = current.parent
    return path


def read_ref(root, reference):
    """只读根相对原件并核大小/SHA；即使报告里自报passed也不能替代原字节。"""
    require(type(reference) is dict and set(reference) == {'path', 'bytes', 'sha256'}, 'REF_FIELDS')
    require(type(reference['bytes']) is int and 0 <= reference['bytes'] <= 64 * 1024 * 1024
            and type(reference['sha256']) is str and len(reference['sha256']) == 64, 'REF_IDENTITY')
    raw = _location(root, reference['path']).read_bytes()
    require(len(raw) == reference['bytes'] and hashlib.sha256(raw).hexdigest() == reference['sha256'], 'REF_CHANGED')
    return raw


def _point(value, sources, request):
    require(type(value) is dict and value.get('path') in sources, 'POINT_SOURCE')
    entry, body = sources[value['path']]
    span = value.get('span')
    validate_span(span, entry, body)
    require((span['workspace_id'], span['project_id'], span['snapshot_id']) ==
            (request['workspace'], request['specification']['project_id'], request['snapshot']['id']), 'POINT_SCOPE')
    return span


def _check(case, clause, project, request, raw, normalized, analysis, sources):
    """在已核原始产物上增加四个具名条件；普通模型仍交原D140判据。"""
    files = set(sources)
    require(set(case['case_files']) == files and case['path'] in files, 'CASE_FILE_SET')
    require(all(request['specification'].get(key) == value for key, value in IDENTITY.items()), 'METHOD_IDENTITY')
    for key in ('composition_sha256', 'rule_pack_sha256', 'model_pack_sha256'):
        require(raw.get(key) == normalized.get(key) == analysis.get(key) == IDENTITY[key], 'METHOD_IDENTITY')
    require(raw.get('source_execution') is False and raw.get('security_confirmation') is False
            and raw.get('control_stop') is None and analysis.get('source_execution') is False
            and analysis.get('model_calls') == 0 and analysis.get('dispatch_allowed') is False, 'PURPOSE')
    for document in (raw, normalized, analysis):
        require(document.get('task_id') == request['id'] and document.get('snapshot_id') == request['snapshot']['id'],
                'TASK_SCOPE')
    require(raw.get('workspace') == analysis.get('workspace') == request['workspace'], 'TASK_SCOPE')
    require(normalized.get('project_analysis') == analysis, 'ANALYSIS_PROJECTION')
    require([{k: row[k] for k in ('path', 'bytes', 'sha256', 'language')} for row in raw['coverage']] ==
            [{k: row[k] for k in ('path', 'bytes', 'sha256', 'language')} for row in request['specification']['inputs']],
            'COVERAGE_SET')
    require(raw['coverage'] == normalized['file_coverage'] and all(row['state'] in ('complete', 'partial')
            for row in raw['coverage']) and type(normalized.get('gaps')) is list, 'COVERAGE_STATE')
    require(raw.get('analysis_state') == normalized.get('analysis_state') == 'partial'
            and analysis.get('processing_state') == 'partial', 'PARTIAL_RETAINED')
    require(len(raw['observations']) == raw['observation_count'] == normalized['observation_count']
            and [row['id'] for row in raw['observations']] == [row['id'] for row in normalized['observations']],
            'OBSERVATION_PROJECTION')
    calls, gaps = analysis['calls'], analysis['gaps']
    # 明确物料中query调用的完整字节跨度，不能挑同一行外层then调用或另例的未知调用。
    matches = [(i, call) for i, call in enumerate(calls) if call.get('path') == case['path']
        and [call.get('span', {}).get('start_byte'), call.get('span', {}).get('end_byte')] == clause['call_range']]
    require(len(matches) == 1, 'CALL_REQUIRED')
    call_index, call = matches[0]
    entry, body = sources[case['path']]
    validate_span(call['span'], entry, body)
    require((call['span']['workspace_id'], call['span']['project_id'], call['span']['snapshot_id']) ==
            (request['workspace'], request['specification']['project_id'], request['snapshot']['id']), 'CALL_SCOPE')
    require(case['start_line'] <= call['span']['start_line'] <= call['span']['end_line'] <= case['end_line'], 'CALL_RANGE')
    require(call.get('resolution') == 'unknown' and call.get('model_id') is None and call.get('target_api') is None,
            'PUBLIC_IDENTITY_NOT_BOUND')
    plans = [(i, row) for i, row in enumerate(analysis['plans']) if row.get('family') == 'sql']
    require(len(plans) == 1, 'SQL_PLAN_REQUIRED')
    plan_index, plan = plans[0]
    activations = raw['model_activations']
    require({'model': 'e-i3.sequelize-instance', 'target': 'sequelize'} in activations
            and {'model': 'e-i3.express-input', 'target': 'express.request.body.caption'} in activations, 'MODEL_CONTEXT_REQUIRED')
    constructors = [(i, row) for i, row in enumerate(calls) if row.get('path') in files
        and row.get('resolution') == 'model_bound' and row.get('model_id') == 'e-i3.sequelize-instance'
        and row.get('target_api') == 'sequelize']
    require(bool(constructors), 'CONSTRUCTOR_PROOF_REQUIRED')
    for _, constructor in constructors:
        validate_span(constructor['span'], *sources[constructor['path']])
    related = [(i, gap) for i, gap in enumerate(gaps) if gap.get('path') == case['path']]
    call_gaps = [(i, gap) for i, gap in related if gap.get('call_id') == call['id'] and gap.get('span') == call['span']]
    require(bool(call_gaps), 'CALL_GAP_REQUIRED')
    for _, gap in call_gaps: validate_span(gap['span'], entry, body)
    hits = [(i, row) for i, row in enumerate(raw['observations']) if row.get('rule_id') == 'native.sql'
            and row.get('sink_location', {}).get('path') in files]
    is_guard = clause['assertion'].startswith('explicit_')
    hypothesis = {'model': MODEL, 'target': TARGET}
    if not is_guard:
        require(hypothesis in activations and plan.get('status') == 'applicable'
                and plan.get('execution') == 'scheduled_native' and plan.get('rule_ids') == ['native.sql']
                and plan.get('api_calls') == [call['id']], 'SUPPORTED_HYPOTHESIS_REQUIRED')
        require(LOSS_GAPS <= {gap.get('reason') for _, gap in call_gaps}, 'LOSS_GAPS_REQUIRED')
        expected = clause['assertion'] == 'possible_source_path_required'
        require(bool(hits) is expected, 'CANDIDATE_EXPECTATION')
        for _, row in hits:
            require(row.get('sink_model') == {'id': MODEL, 'target': TARGET}
                    and row.get('classification') == 'candidate_only' and row.get('review_required') is True
                    and row.get('summary', '').startswith(PREFIX) and row.get('reason', '').startswith(PREFIX), 'CANDIDATE_PURPOSE')
            require(_point(row['sink_location'], sources, request) == call['span'], 'CANDIDATE_CALL_SPAN')
            evidence = row['evidence']
            require(evidence.get('state') == 'partial_static' and evidence.get('runtime_trace') is False
                    and evidence.get('security_confirmation') is False and LOSS_GAPS <= set(evidence.get('gaps', [])), 'CANDIDATE_GAPS')
            require(row.get('source_token') and row.get('source_model') ==
                    {'id': 'e-i3.express-input', 'target': 'express.request.body.caption'}
                    and type(evidence.get('paths')) is list and evidence['paths'], 'SOURCE_PATH_REQUIRED')
            _point(row['input_location'], sources, request)
            for route in evidence['paths']:
                require(route and route[0].get('operation') == 'rule_source'
                        and route[0].get('location') == row['input_location'], 'SOURCE_PATH_REQUIRED')
                for step in route: _point(step['location'], sources, request)
    else:
        # guard必须有本例的构造、来源、未知调用和明确变更缺口，不能用空bound集合的“不存在”凑通过。
        require(hypothesis not in activations and not hits and plan.get('status') == 'not_observed'
                and plan.get('execution') == 'not_scheduled' and plan.get('rule_ids') == []
                and plan.get('api_calls') == [], 'GUARD_NOT_APPLIED')
        require(any(gap.get('kind') == 'binding_ambiguity' and gap.get('reason') == '绑定不唯一：modified API member'
                    for _, gap in related), 'EXPLICIT_CHANGE_GAP_REQUIRED')
        require(not any(gap.get('reason') == 'possible_receiver_identity' for _, gap in call_gaps), 'GUARD_HYPOTHESIS_LEAK')
    covered = next(row for row in raw['coverage'] if row['path'] == case['path'])
    return {'id': case['id'], 'purpose': case['purpose'], 'rule_id': case['rule_id'], 'mechanism': case['mechanism'],
        'path': case['path'], 'case_files': case['case_files'], 'start_line': case['start_line'], 'end_line': case['end_line'],
        'candidate_observed': bool(hits), 'candidate_ids': [row['id'] for _, row in hits],
        'coverage_state': covered['state'], 'coverage_reasons': covered['reasons'],
        'typed_assertion': clause['assertion'], 'method': METHOD, 'public_receiver_identity': 'unknown',
        'source_gaps': [gap for _, gap in related], 'global_gaps': normalized['gaps'],
        'global_project_gaps': [gap for gap in gaps if gap.get('path') is None],
        'requires_model_target': case.get('requires_model_target'), 'forbidden_model_target': case.get('forbidden_model_target'),
        'model_binding_observations': [], 'possible_relation_observations': [call],
        'formal_outcome': 'unknown', 'security_confirmation': False, 'independent_accuracy_accepted': False,
        '_pointers': ['/project_analysis/calls/' + str(call_index), '/project_analysis/plans/' + str(plan_index),
            '/file_coverage', '/gaps', '/project_analysis/gaps', '/observations'] +
            ['/project_analysis/gaps/' + str(i) for i, _ in related]}


def typed_model_expectations(original, execution, scope, *, root=ROOT, sidecar=None):
    """供D142 isolated_checks逐例调用；精确四例走新合同，其他case原判据原样委托。"""
    cases = [(project, case) for project in scope['projects'] for case in project['model_cases']]
    require(len(cases) == 1 and scope.get('expected_case_count') == 1, 'ONE_ISOLATED_CASE')
    project, case = cases[0]
    clause = next((row for row in CASES if row['id'] == case['id']), None)
    if clause is None:
        require(TARGET not in (case.get('requires_model_target'), case.get('forbidden_model_target')), 'UNDECLARED_HYPOTHESIS_CASE')
        return original(execution, scope)
    require((sidecar if sidecar is not None else sidecar_document(root)) == sidecar_document(root), 'SIDECAR_CHANGED')
    read_ref(root, BINDING_REF)
    frozen_scope = _json(read_ref(root, ORIGINAL_SCOPE_REF))
    frozen_execution = _json(read_ref(root, ORIGINAL_EXECUTION_REF))
    parents = [(group, item) for group in frozen_scope['projects'] for item in group['model_cases'] if item['id'] == case['id']]
    require(len(parents) == 1 and parents[0][1] == case, 'ORIGINAL_CASE_CHANGED')
    group = parents[0][0]
    tag = hashlib.sha256((group['name'] + '\x00' + case['id']).encode('utf-8')).hexdigest()[:16]
    expected_files = [row for row in group['files'] if row['path'] in case['case_files']]
    require(project['name'] == 'case-' + tag and project['files'] == expected_files, 'ORIGINAL_SOURCES_CHANGED')
    current = execution.get('projects')
    require(type(current) is list and len(current) == 1, 'EXECUTION_CASE_SET')
    row = current[0]
    frozen = [item for item in frozen_execution['projects'] if item.get('case_id') == case['id']]
    require(len(frozen) == 1 and all(row.get(key) == frozen[0].get(key) for key in
        ('case_id', 'original_group', 'name', 'directory', 'task_id', 'snapshot_id', 'evidence_refs'))
        and row['original_group'] == group['name'] and row['passed'] is True, 'ORIGINAL_EXECUTION_CHANGED')
    directory = Path(row['directory']).resolve(); require(directory.is_relative_to(Path(root).resolve()), 'EXECUTION_PATH')
    documents = {}
    for name in ('request.json', 'raw.json', 'normalized.json', 'project-analysis.json'):
        reference = row['evidence_refs'][name]
        require(_location(root, reference['path']).resolve() == directory / name, 'CROSS_CASE_REF')
        documents[name] = _json(read_ref(root, reference))
    sources = {}
    for source in expected_files:
        body = read_ref(root, source['source_ref'])
        require(len(body) == source['bytes'] and hashlib.sha256(body).hexdigest() == source['sha256'], 'SOURCE_CHANGED')
        sources[source['path']] = (source, body)
    request = documents['request.json']
    require([{key: row[key] for key in ('path', 'bytes', 'sha256', 'language')} for row in expected_files] ==
            request['specification']['inputs'], 'INPUT_SET')
    result = _check(case, clause, project, request, documents['raw.json'], documents['normalized.json'],
                    documents['project-analysis.json'], sources)
    reference = row['evidence_refs']['normalized.json']
    result['evidence'] = [{**reference, 'pointer': pointer} for pointer in result.pop('_pointers')]
    result['original_raw_ref'] = row['evidence_refs']['raw.json']
    result['source_refs'] = [source['source_ref'] for source in expected_files]
    result['contract_ref_identity'] = {'parent_binding_ref': BINDING_REF, 'original_scope_ref': ORIGINAL_SCOPE_REF}
    return [result]
