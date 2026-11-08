"""D129具名预算追加：校验真实新范围与批准原字节，不改写D126原冻结对象。"""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests', 'tests/verification'): sys.path.insert(0, str(ROOT / part))
from verification.d127.acceptance import native
from product_console.security import contracts as c
from product_console.security.adapters.osv import strict_json

AMENDMENT = {'schema': 'd129-budget-amendment/1', 'previous_maximum': 1200,
    'new_maximum': 1600, 'already_consumed': 1068, 'reset_consumed': False,
    'user_confirmed': True, 'approval_source': 'direct_user_reply_in_M_chat_2026-11-05'}


def same(actual, expected):
    """比较规范JSON字节，避免True=1或1600.0=1600的宽松相等混过字段类型。"""
    return c.encoded(actual) == c.encoded(expected)


def require(okay, code):
    if not okay: raise ValueError('D129_' + code)


def validate_revision_scope(scope_path, oracles_path):
    """沿D127全部范围比较，唯一例外是有原字节批准的1200→1600；累计1068不重置。"""
    raw_scope = native.read(Path(scope_path), 2 * 1024 * 1024)
    scope = strict_json(raw_scope)
    old = strict_json(native.verify_ref(scope['original_scope_ref']).read_bytes())
    # 不向旧验证器塞一份把budget改回1200的假scope，也不修改原scope或原比较器。
    required = set(old) | {'original_scope_ref', 'original_oracles_ref',
        'repair_manifest_ref', 'repair_archive_ref', 'budget_amendment_ref'}
    require(set(scope) == required, 'SCOPE_FIELDS_CHANGED')
    amendment_path = native.verify_ref(scope['budget_amendment_ref'])
    require(same(strict_json(amendment_path.read_bytes()), AMENDMENT), 'BUDGET_APPROVAL_CHANGED')
    require(type(old['budget'].get('docker_commands_maximum')) is int
        and old['budget']['docker_commands_maximum'] == AMENDMENT['previous_maximum'], 'PREVIOUS_BUDGET_CHANGED')
    approved_budget = {**old['budget'], 'docker_commands_maximum': AMENDMENT['new_maximum']}
    require(same(scope['budget'], approved_budget), 'ONLY_APPROVED_MAXIMUM_MAY_CHANGE')
    for key in set(old) - {'budget', 'groups'}:
        require(same(scope[key], old[key]), 'ORIGINAL_SCOPE_CHANGED:' + key)
    previous_groups = {group['stratum']: group for group in old['groups']}
    require(len(scope['groups']) == 2 and {group['stratum'] for group in scope['groups']}
        == {'compatibility', 'strict'}, 'ORIGINAL_STRATA_CHANGED')
    for group in scope['groups']:
        previous = previous_groups[group['stratum']]
        require(set(group) == set(previous), 'ORIGINAL_GROUP_FIELDS_CHANGED')
        require(same(group['cases'], previous['cases']), 'ORIGINAL_CASES_CHANGED')
        require(set(group['candidate']) == set(previous['candidate']), 'ORIGINAL_CANDIDATE_FIELDS_CHANGED')
        for key in ('rule_pack', 'rule_pack_sha256', 'model_pack_sha256', 'image_id',
                'docker_sha256', 'engineering_workspaces', 'worker_path', 'admission'):
            require(same(group['candidate'][key], previous['candidate'][key]), 'ORIGINAL_RUN_BOUNDARY_CHANGED:' + key)
        # 组合路径可另版，原15/23资料的内容身份不变；新路径必须仍指向相同原字节。
        require(same({key: group['material'][key] for key in ('bytes', 'sha256')},
            {key: previous['material'][key] for key in ('bytes', 'sha256')}), 'ORIGINAL_MATERIAL_CHANGED')
        native.verify_ref(group['material'])
    before = strict_json(native.verify_ref(scope['original_oracles_ref']).read_bytes())
    grading = strict_json(native.read(Path(oracles_path), 2 * 1024 * 1024))
    require(same({**grading, 'original_scope_sha256': before['original_scope_sha256']}, before),
        'ORIGINAL_EXPECTATIONS_CHANGED')
    require(grading['original_scope_sha256'] == c.digest(raw_scope), 'ORACLE_NOT_BOUND_TO_ACTUAL_APPROVED_SCOPE')
    for key in ('repair_manifest_ref', 'repair_archive_ref', 'E_manifest_ref', 'E_archive_ref', 'default_installation_ref'):
        native.verify_ref(scope[key])
    return scope
