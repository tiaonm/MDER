"""只读消费M已核应用交接；不是重建公共协议或自行访问Broker/数据库。"""
from datetime import datetime
import json
import math
from .types import (Experience, ExperiencePermit, EvidenceRef, require, text, sha, digest_value)


def from_m_handoff(document, version, permit):
    """M须先实时回读来源并签发私有Permit；客户端approved标签/JSON不能替代它。"""
    require(type(permit) is ExperiencePermit and type(document) is dict, 'typed_M_permit_required')
    # 先有界检查JSON树再序列化；外部资料不能用深树/循环或巨型字段拖住纯计算。
    pending, nodes, chars = [(document, frozenset())], 0, 0
    while pending:
        value, ancestors = pending.pop(); nodes += 1
        require(nodes <= 100000 and len(ancestors) <= 32, 'M_handoff_structure_limit')
        if type(value) is str:
            chars += len(value)
            require(len(value) <= 16384 and chars <= 1048576, 'M_handoff_text_limit')
        elif type(value) in (dict, list):
            require(id(value) not in ancestors, 'M_handoff_cycle')
            chain = ancestors | {id(value)}
            if type(value) is dict:
                require(all(type(k) is str for k in value), 'M_handoff_json_keys')
                pending.extend((x, chain) for pair in value.items() for x in pair)
            else:
                pending.extend((x, chain) for x in value)
        else:
            require(value is None or type(value) in (bool, int) or type(value) is float and math.isfinite(value), 'M_handoff_json_value')
    required = {'schema', 'workspace', 'snapshot_id', 'task_id', 'basis', 'languages', 'state', 'schema_ready',
                'items', 'excluded', 'history_count', 'current_count', 'eligible_count', 'model_calls',
                'execution_enabled', 'dispatch_allowed', 'rule_publication', 'confirmed_vulnerabilities',
                'notice', 'handoff_sha256'}
    require(required <= document.keys() and document.keys() <= required | {'lifecycle_schema_ready'}, 'M_handoff_fields_changed')
    require(document['schema'] == 'security-engine-experience-handoff/1' and document['state'] == 'available' and
            document['schema_ready'] is True and document['workspace'] == permit.workspace, 'M_handoff_unavailable')
    for name in ('execution_enabled', 'dispatch_allowed', 'rule_publication'):
        require(document[name] is False, 'M_handoff_not_readonly')
    for name in ('model_calls', 'confirmed_vulnerabilities'):
        require(type(document[name]) is int and document[name] == 0, 'M_handoff_not_a_verdict')
    require(len(json.dumps(document, ensure_ascii=False).encode()) <= 1048576, 'M_handoff_byte_limit')
    encoded_sha = digest_value({k: v for k, v in document.items() if k != 'handoff_sha256'})
    require(document['handoff_sha256'] == encoded_sha == permit.handoff_sha256, 'M_handoff_changed')
    require(type(document['basis']) is dict and document['basis'].get('workspace') == permit.workspace and
            digest_value(document['basis']) == permit.basis_sha256,
            'M_target_basis_changed')
    require(type(document['items']) is list and len(document['items']) <= 100 and
            type(document['eligible_count']) is int and document['eligible_count'] == len(document['items']), 'M_item_population_invalid')
    rows = [r for r in document['items'] if type(r) is dict and r.get('id') == version]
    require(len(rows) == 1, 'M_experience_version_not_available')
    row = rows[0]
    required_item = {'id', 'experience_id', 'revision', 'kind', 'use', 'confirmed_vulnerability', 'rule_publication',
                     'payload_sha256', 'source_result_sha256', 'source_job', 'references', 'conditions',
                     'exceptions', 'scope', 'basis', 'expires_at', 'review_origin'}
    require(required_item <= row.keys() and type(row['scope']) is dict and 'languages' in row['scope'] and
            type(row['basis']) is dict and row['basis'].get('workspace') == permit.workspace,
            'M_experience_fields_changed')
    # 源经验basis和当前目标basis是两种身份，不能强行当作同一项目/快照。
    # 复用条件仍按M已冻结口径：同工作区、精确组合/模型包和语言交集。
    scope = row['scope']
    require(all(key in scope and scope[key] == document['basis'].get(key)
                for key in ('composition_sha256', 'model_pack_sha256')), 'M_experience_scope_changed')
    require(row['use'] == 'review_hint_only_not_a_rule_or_verdict' and row['confirmed_vulnerability'] is False and
            row['rule_publication'] is False, 'M_experience_not_a_verdict')
    require(row['payload_sha256'] == permit.experience_payload_sha256 and
            row['source_result_sha256'] == permit.source_result_sha256 and row['id'] == permit.experience_version,
            'M_experience_binding_changed')
    require(type(row['references']) is list and len(row['references']) <= 62 and
            type(row['conditions']) is list and type(row['exceptions']) is list and
            type(scope['languages']) is list and type(document['languages']) is list and
            all(type(x) is str and x in ('python', 'javascript') for x in (*scope['languages'], *document['languages'])),
            'M_experience_content_invalid')
    languages = tuple(sorted(set(scope['languages']) & set(document['languages'])))
    require(bool(languages), 'M_experience_language_mismatch')
    # 返回原件引用的摘要锚点；完整引用仍留M原交接，不复制无关源码或秘密。
    text(row['source_job']); text(row['experience_id']); text(row['expires_at']); sha(row['payload_sha256']); sha(row['source_result_sha256'])
    refs = (EvidenceRef(row['source_job'], row['source_result_sha256']),
            EvidenceRef(row['source_job'] + ':source-basis', digest_value(row['basis']))) + tuple(
        EvidenceRef(row['source_job'] + ':ref.' + str(i), digest_value(ref)) for i, ref in enumerate(row['references']))
    return Experience(row['id'], row['experience_id'], row['revision'], document['workspace'], row['kind'],
        languages, row['payload_sha256'], row['source_result_sha256'], permit.basis_sha256,
        tuple(row['conditions']), tuple(row['exceptions']), refs, datetime.fromisoformat(row['expires_at']), row['review_origin'])
