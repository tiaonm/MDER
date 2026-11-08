"""核M明确批准的E19实际摘要，再新增组成和显式登记；不运行任何引擎或服务。"""
import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[4]
HOME = ROOT / 'runtime/d146/r3'
STAGING = 'engine_revisions/e0019_parameter_carrier_rc1/'
SHA = re.compile(r'[0-9a-f]{64}')


def main(expected_manifest_sha, expected_archive_sha):
    """输入摘要由M在读完真实交付后给定，不从待核清单自报值建立信任。"""
    sys.path[:0] = [str(ROOT), str(ROOT / 'src'), str(ROOT / 'tests')]
    from tools.native_i3_followup_v3 import compose as c
    from product_console.security.native_candidate import ROW_FIELDS, validate_candidate_descriptor, profile
    from verification.d146.r3 import prepare
    _previous, _producer, base = prepare.load_base()
    if not all(type(v) is str and SHA.fullmatch(v) for v in (expected_manifest_sha, expected_archive_sha)):
        raise ValueError('D146_R3_EXPECTED_SHA_REQUIRED')
    approved_path = HOME / 'approved-increment.json'
    approved = base.document(approved_path)
    if (set(approved) != {'manifest', 'archive', 'allowed_production_paths', 'production_mapping'}
            or approved['manifest']['sha256'] != expected_manifest_sha
            or approved['archive']['sha256'] != expected_archive_sha):
        raise ValueError('D146_R3_APPROVED_ACTUAL_IDENTITY_CHANGED')
    manifest_path, archive_path = base.checked(approved['manifest']), base.checked(approved['archive'])
    author = base.document(manifest_path)
    if author.get('candidate_name') != 'e0019-i3' or author.get('archive') != approved['archive']:
        raise ValueError('D146_R3_AUTHOR_IDENTITY')
    mapping = approved['production_mapping']
    if (not mapping or set(mapping) != set(approved['allowed_production_paths'])
            or len(set(mapping.values())) != len(mapping)):
        raise ValueError('D146_R3_EXACT_PRODUCTION_SCOPE_REQUIRED')
    for source, target in mapping.items():
        # 目标必须来自本轮新私有作者根，公共协议、worker、规则和平台均不可映射。
        if (source != STAGING + target or not target.endswith('.py')
                or not (target.startswith('security_engine/rules/')
                    or target in {'security_engine/semantics/transfer.py', 'security_engine/semantics/heap.py',
                                  'security_engine/semantics/values.py'})):
            raise ValueError('D146_R3_PRODUCTION_OUTSIDE_PRIVATE_SCOPE')
    for member in author['members']:
        actual = base.ref(ROOT / member['path'])
        if any(actual[k] != member[k] for k in ('bytes', 'sha256')):
            raise ValueError('D146_R3_AUTHOR_MEMBER_CHANGED:' + member['path'])
    old = base.document(ROOT / 'runtime/d146/r2/primary/candidate-install.json')
    parent = {key: old[key] for key in ROW_FIELDS}
    receipts = c.compose_roles(ROOT, parent=parent, approved_path=approved_path, out_home=HOME)
    base.put(HOME / 'integration-receipts.json', receipts)
    base.put(HOME / 'host-profile-proposals.json', c.profile_proposals(receipts))
    registered = []
    for role, receipt in receipts.items():
        row = receipt['candidate']
        c.register(ROOT, row, before_path=HOME / role / 'registry-before.bin')
        installation = {'schema': 'security-native-installation/v1', **row,
            'adapter_version': 'native-i3-adapter/0.1.0-rc1', 'rule_stage_version': '0.2.0-rc1',
            'production_admission': False}
        base.put(HOME / role / 'candidate-install.json', installation)
        validate_candidate_descriptor(ROOT, row, profile(row['revision']))
        registered.append(row['revision'])
    registry = base.document(ROOT / 'config/security-native-candidates.json')
    base.put(HOME / 'registration-readback.json', {'schema': 'd146-r3-registration-readback/1',
        'registered': registered, 'rows': [registry['candidates'][key] for key in registered],
        'image_builds': 0, 'image_pulls': 0, 'native_calls': 0, 'Docker_calls': 0,
        'target_starts': 0, 'platform_starts': 0, 'model_calls': 0, 'production_admission': False})
    from verification.d146.r3.api_mapping import contract_reference
    refs = [approved['manifest'], approved['archive'], contract_reference(ROOT),
        *[base.ref(ROOT / member['path']) for member in author['members']],
        *[base.ref(ROOT / path) for path in ('runtime/d146/r2/actual-binding.json',
            'runtime/d146/r2/run-20261107-210647-e3353e/result.json',
            'runtime/d146/r2/readback-20261107-210647-01/verification.json')]]
    base.put(HOME / 'task-inputs.json', {'schema': 'd146-r3-task-inputs/1', 'refs': refs,
        'old_expected_changed': False, 'old_API_contract_changed': False,
        'new_API_mapping_is_versioned': True, 'new_native_calls': 0, 'new_Docker_calls': 0,
        'shared_Docker_spent': 42, 'original_thresholds_unchanged': True})
    return {'registered': registered, 'compositions': {role: r['candidate']['composition_sha256']
        for role, r in receipts.items()}, 'engine_manifest_sha256': expected_manifest_sha}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--manifest-sha256', required=True)
    parser.add_argument('--archive-sha256', required=True)
    args = parser.parse_args()
    print(json.dumps(main(args.manifest_sha256, args.archive_sha256), ensure_ascii=False))
