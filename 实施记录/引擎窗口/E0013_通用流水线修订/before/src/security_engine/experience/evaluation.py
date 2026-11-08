"""纯评价计算：未知/未跑与正负例分列；不推断独立性，不签正式发布。"""
from dataclasses import asdict
from datetime import datetime, timedelta
import json
import posixpath
from .types import (VERSION, Draft, KernelIdentity, DatasetIdentity, Case, Observation, Thresholds, EvidenceRef,
                    require, text, strings, sha, timestamp, digest_value, ExperiencePermit, mapping_for)


def evaluate(draft, permit, dataset, cases, observations, policy, *, now):
    require(type(draft) is Draft and type(permit) is ExperiencePermit and type(dataset) is DatasetIdentity,
            'typed_evaluation_inputs_required')
    timestamp(now); timestamp(permit.checked_at); timestamp(permit.valid_until)
    require(permit.current_state == 'approved_current_source_verified' and permit.checked_at <= now < permit.valid_until,
            'experience_permit_not_current')
    require(timedelta(0) < permit.valid_until - permit.checked_at <= timedelta(minutes=5), 'source_check_window_invalid')
    require((draft.workspace, draft.experience_version, draft.experience_sha256, draft.source_result_sha256, draft.basis_sha256) ==
            (permit.workspace, permit.experience_version, permit.experience_payload_sha256, permit.source_result_sha256, permit.basis_sha256),
            'evaluation_experience_changed')
    require(type(draft.kernel) is KernelIdentity and draft.kernel.version == VERSION and
            draft.executable is False and draft.production_admission is False, 'draft_not_pure_proposal')
    for value in (draft.kernel.implementation_sha256, draft.experience_sha256, draft.source_result_sha256,
                  draft.basis_sha256, draft.handoff_sha256, permit.source_check_sha256):
        sha(value)
    require(draft.handoff_sha256 == permit.handoff_sha256, 'evaluation_handoff_changed')
    mapping = mapping_for(permit)
    require(draft.mechanism in permit.allowed_mechanisms, 'evaluation_mechanism_mapping_changed')
    strings(draft.conditions); strings(draft.exceptions)
    require(type(draft.references) is tuple and 0 < len(draft.references) <= 64 and
            all(type(r) is EvidenceRef for r in draft.references), 'draft_references_invalid')
    require(draft.decision in ('existing_recipe', 'new_model'), 'manual_implementation_not_evaluable')
    # 重新核草稿自包含身份，冻结dataclass不等同其构造参数天然可信。
    require(type(draft.proposal_json) is str and len(draft.proposal_json.encode()) <= 262144, 'draft_byte_limit')
    try:
        body = json.loads(draft.proposal_json)
    except (ValueError, TypeError, RecursionError) as exc:
        raise ValueError('draft_payload_invalid') from exc
    fields = {'proposal', 'decision', 'reason', 'experience_version', 'experience_sha256', 'source_result_sha256',
              'basis_sha256', 'workspace', 'intent', 'conditions', 'exceptions', 'references', 'kernel',
              'experience_expires_at', 'handoff_sha256', 'source_check_sha256', 'executable',
              'production_admission', 'classification_is_not_technical_approval', 'mechanism_mapping'}
    require(type(body) is dict and body.keys() == fields and type(body['intent']) is dict and
            {'language', 'mechanism'} <= body['intent'].keys() and type(body['experience_expires_at']) is str and
            body['executable'] is False and body['production_admission'] is False and
            body['classification_is_not_technical_approval'] is True, 'draft_payload_shape_invalid')
    sha(body['source_check_sha256'])
    require(body['mechanism_mapping'] == mapping, 'evaluation_mechanism_mapping_changed')
    expires = datetime.fromisoformat(body['experience_expires_at'])
    timestamp(expires)
    require(now < expires, 'experience_expired')
    require(draft.identity == 'draft.' + digest_value(body) and body['kernel'] == asdict(draft.kernel) and
            all(body[k] == getattr(draft, k) for k in ('experience_version', 'experience_sha256',
                'source_result_sha256', 'basis_sha256', 'workspace', 'decision', 'reason', 'handoff_sha256')) and
            body['conditions'] == list(draft.conditions) and body['exceptions'] == list(draft.exceptions) and
            body['references'] == [asdict(x) for x in draft.references] and
            body['intent']['language'] == draft.language and body['intent']['mechanism'] == draft.mechanism,
            'draft_payload_changed')
    require(type(cases) is tuple and len(cases) <= 10000 and type(observations) is tuple and len(observations) <= 10000,
            'evaluation_population_limit')
    text(dataset.identity); sha(dataset.sha256)
    require(dataset.usage in ('development', 'regression', 'heldout'), 'dataset_usage_invalid')
    require(type(policy) is Thresholds, 'typed_policy_required')
    for value in asdict(policy).values():
        require(type(value) is int and value >= 0, 'integer_threshold_required')
    require(policy.minimum_precision_ppm <= 1000000 and policy.minimum_recall_ppm <= 1000000, 'metric_threshold_invalid')
    expected = {}
    for case in cases:
        require(type(case) is Case, 'typed_case_required')
        text(case.identity); text(case.path, limit=512); sha(case.source_sha256)
        require(case.identity not in expected, 'duplicate_case')
        require(case.path != '.' and not case.path.startswith(('/', '\\')) and '\\' not in case.path and ':' not in case.path and
                posixpath.normpath(case.path) == case.path and '..' not in case.path.split('/'), 'case_path_invalid')
        require(case.language == draft.language and type(case.start_line) is int and type(case.end_line) is int and
                1 <= case.start_line <= case.end_line and case.expected in ('candidate', 'normal', 'gap'), 'case_scope_invalid')
        require(type(case.expectation) is EvidenceRef, 'expectation_provenance_required')
        text(case.expectation.identity); sha(case.expectation.sha256)
        expected[case.identity] = case
    observed = {}
    match_population = 0
    for row in observations:
        require(type(row) is Observation, 'typed_observation_required'); text(row.case_id)
        require(row.case_id in expected and row.case_id not in observed, 'unexpected_or_duplicate_observation')
        case = expected[row.case_id]
        require(row.source_sha256 == case.source_sha256 and row.draft_id == draft.identity and
                row.implementation_sha256 == draft.kernel.implementation_sha256, 'observation_binding_changed')
        require(type(row.completed) is bool and type(row.matched_lines) is tuple and len(row.matched_lines) <= 10000 and
                all(type(x) is int and x >= 1 for x in row.matched_lines), 'observation_shape_invalid')
        match_population += len(row.matched_lines)
        require(match_population <= 100000, 'evaluation_match_population_limit')
        strings(row.gap_reasons)
        observed[row.case_id] = row
    counts = {k: 0 for k in ('tp', 'fp', 'fn', 'tn', 'unknown', 'not_run', 'gap_expected', 'gap_matched', 'gap_mismatch', 'outside_range')}
    rows = []
    for key, case in expected.items():
        row = observed.get(key)
        if row is None:
            actual = 'not_run'; counts['not_run'] += 1
        else:
            in_range = any(case.start_line <= line <= case.end_line for line in row.matched_lines)
            counts['outside_range'] += len(set(line for line in row.matched_lines if not case.start_line <= line <= case.end_line))
            # 已观察到候选也不能抹掉同一用例的缺口；保留命中事实，但不冒充完整准确率。
            actual = 'gap' if row.gap_reasons or not row.completed else 'candidate' if in_range else 'normal'
            if actual == 'gap' and case.expected != 'gap':
                counts['unknown'] += 1
        if case.expected == 'gap':
            counts['gap_expected'] += 1
            counts['gap_matched' if actual == 'gap' else 'gap_mismatch'] += 1
        elif actual in ('candidate', 'normal'):
            name = {('candidate', 'candidate'): 'tp', ('normal', 'candidate'): 'fp',
                    ('candidate', 'normal'): 'fn', ('normal', 'normal'): 'tn'}[(case.expected, actual)]
            counts[name] += 1
        rows.append({'case_id': key, 'expected': case.expected, 'actual': actual,
                     'candidate_observed': bool(row and any(case.start_line <= n <= case.end_line for n in row.matched_lines))})
    positives = sum(c.expected == 'candidate' for c in cases)
    normals = sum(c.expected == 'normal' for c in cases)
    pden, rden = counts['tp'] + counts['fp'], counts['tp'] + counts['fn']
    precision = {'numerator': counts['tp'], 'denominator': pden} if pden else None
    recall = {'numerator': counts['tp'], 'denominator': rden} if rden else None
    # 整数交叉相乘避免边界四舍五入；未知/未跑或缺正负分母不补成100%。
    passed = bool(cases and positives >= policy.minimum_candidates and normals >= policy.minimum_normals and
                  not counts['unknown'] and not counts['not_run'] and not counts['gap_mismatch'] and
                  counts['fp'] <= policy.maximum_false_positives and pden and rden and
                  counts['tp'] * 1000000 >= policy.minimum_precision_ppm * pden and
                  counts['tp'] * 1000000 >= policy.minimum_recall_ppm * rden)
    result = {'kernel': asdict(draft.kernel), 'draft_id': draft.identity, 'dataset': asdict(dataset),
        'cases_sha256': digest_value([asdict(c) for c in cases]),
        'observations_sha256': digest_value([asdict(o) for o in observations]),
        'policy': asdict(policy), 'counts': counts, 'precision': precision, 'recall': recall,
        'expected_candidate_count': positives, 'expected_normal_count': normals, 'cases': rows,
        'calculation_passed': passed, 'independence': 'not_assessed_by_engine', 'promotion_eligible': False,
        'source_execution': False, 'model_calls': 0, 'notice': '仅按M提供的预期/观察计算；不是执行回执、预期真值或独立性证明。'}
    result['identity'] = 'evaluation.' + digest_value(result)
    return result
