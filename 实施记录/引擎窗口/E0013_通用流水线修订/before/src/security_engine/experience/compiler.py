"""把获准经验映射到受限数据草稿；从不执行经验文本、生成代码或发布。"""
from dataclasses import asdict
import json
import re
from types import MappingProxyType
from .types import (VERSION, Experience, ExperiencePermit, Intent, KernelIdentity, Draft,
                    require, text, strings, sha, digest_value, permit_for, mapping_for)


# 每个配方的可表达例外单列；未知例外不靠自由文本消除风险来源。
RECIPES = MappingProxyType({
    'request-code-write': ('python-request-code-write/0.1.0-rc1', ('python',),
                           ('constant_payload', 'non_code_suffix', 'readonly_handle', 'plain_buffer'), None, 'always'),
    'sql-query-structure': ('native.sql', ('python', 'javascript'), ('bound_query_parameters', 'literal_query'), 'native.sql', 'query_text'),
    'outbound-destination': ('native.ssrf', ('python', 'javascript'), ('literal_destination',), 'native.ssrf', 'always'),
    'shell-command-text': ('native.command', ('python', 'javascript'), ('shell_false_argv', 'literal_command'), 'native.command', 'shell_true'),
})


def propose(experience, permit, intent, kernel, *, now):
    """分类是表达能力建议，不是经验正确性、技术验证、独立评估或运行批准。"""
    permit_for(experience, permit, now)
    require(type(kernel) is KernelIdentity and kernel.version == VERSION, 'kernel_version_mismatch')
    sha(kernel.implementation_sha256)
    require(intent is None or type(intent) is Intent, 'typed_intent_required')
    if intent is not None:
        text(intent.mechanism, limit=128); strings(intent.exception_codes, 32); strings(intent.targets, 30)
        require(intent.language in experience.languages, 'intent_outside_experience_scope')
        require(len(intent.targets) == len(set(intent.targets)) and all(len(t) <= 200 and re.fullmatch(r'[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)*', t) and
                    all(not p.startswith('__') for p in t.split('.')) for t in intent.targets), 'model_target_not_declarative')
    decision, reason, proposal = 'manual_implementation', 'explicit_mechanism_required', {}
    if intent is not None:
        recipe = RECIPES.get(intent.mechanism)
        if recipe is None or intent.language not in recipe[1]:
            reason = 'mechanism_or_language_not_expressible'
        elif intent.mechanism not in permit.allowed_mechanisms:
            reason = 'source_mechanism_mapping_not_approved'
        elif experience.kind == 'false_positive':
            reason = 'exception_change_requires_technical_review'
        elif set(intent.exception_codes) - set(recipe[2]):
            reason = 'normal_exception_not_expressible'
        elif intent.targets and recipe[3] is None:
            reason = 'new_sink_shape_requires_implementation'
        elif intent.targets:
            decision, reason = 'new_model', 'declared_sink_identity_requires_new_model_and_tests'
            # 数据型模型沿现有Catalogue字段；没有可执行函数或动态导入路径。
            proposal = {'model': {'id': 'e-experience.' + digest_value(asdict(intent))[:24],
                'language': intent.language, 'targets': list(intent.targets), 'match': 'exact',
                'role': 'sink', 'rule': recipe[3], 'argument': 0, 'keywords': [],
                'condition': recipe[4], 'returns_from': [], 'returns_type': 'unknown',
                'returns_class': None, 'sanitizes': [], 'references': []},
                'requires_semantic_model_review': True}
        else:
            decision, reason = 'existing_recipe', 'registered_mechanism_is_expressible_not_automatically_validated'
            proposal = {'recipe_id': recipe[0], 'selected_language': intent.language,
                        'normal_exception_codes': list(intent.exception_codes)}
    # 原自然语言成立条件/例外只保留给审核者，不被解释为任意Python/JS/SQL。
    payload = {'proposal': proposal, 'decision': decision, 'reason': reason,
        'experience_version': experience.version, 'experience_sha256': experience.payload_sha256,
        'source_result_sha256': experience.source_result_sha256, 'basis_sha256': experience.basis_sha256,
        'workspace': experience.workspace, 'intent': asdict(intent) if intent is not None else None,
        'conditions': list(experience.conditions), 'exceptions': list(experience.exceptions),
        'references': [asdict(x) for x in experience.references], 'kernel': asdict(kernel),
        'experience_expires_at': experience.expires_at.isoformat(),
        'handoff_sha256': permit.handoff_sha256, 'source_check_sha256': permit.source_check_sha256,
        'mechanism_mapping': mapping_for(permit),
        'executable': False, 'production_admission': False, 'classification_is_not_technical_approval': True}
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)
    require(len(encoded.encode()) <= 262144, 'draft_byte_limit')
    return Draft('draft.' + digest_value(payload), decision, reason, experience.version,
        experience.payload_sha256, experience.source_result_sha256, experience.basis_sha256,
        experience.workspace, intent.language if intent else '', intent.mechanism if intent else '',
        kernel, encoded, experience.conditions, experience.exceptions, experience.references, permit.handoff_sha256)
