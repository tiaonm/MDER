"""接收E18准确封存后一次组合/登记；不构建镜像、不派发原生或启动服务。"""
import hashlib
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[4]
HOME = ROOT / 'runtime/d146/r2'
E_HOME = ROOT / '交付文档/引擎窗口/E0018_Python真实断点'
MANIFEST_SHA = '0cc9cbd1cdcb83be32cebd69adfd09e576941b762aa1e7bc1c04bb9af88e1e28'
ARCHIVE_SHA = 'b0ff04b8e9987eb35589f16e377fc2c6bdafb2c61a9dfccc91d84fb489a864c4'
PRODUCTION = 'engine_revisions/e0018_python_flow_rc1/security_engine/rules/python_dispatch.py'
TARGET = 'security_engine/rules/python_dispatch.py'


def main():
    """所有产物只新增；半途失败保留，不把重新调用本入口当作自动修复。"""
    sys.path[:0] = [str(ROOT), str(ROOT / 'src'), str(ROOT / 'tests')]
    from tools.native_i3_followup_v2 import compose as c
    from product_console.security.native_candidate import ROW_FIELDS, validate_candidate_descriptor, profile
    from verification.d146.r2 import prepare
    _producer, base = prepare.load_base()
    manifest_path, archive_path = E_HOME / 'manifest.json', E_HOME / 'source.zip'
    manifest, archive = base.ref(manifest_path), base.ref(archive_path)
    if (manifest['bytes'], manifest['sha256'], archive['bytes'], archive['sha256']) != (
        25146, MANIFEST_SHA, 151284, ARCHIVE_SHA):
        raise ValueError('D146_R2_E18_ACTUAL_IDENTITY_CHANGED')
    author = base.document(manifest_path)
    if (author['candidate_name'] != 'e0018-i3' or author['production_count'] != 1
            or author['production_mapping'] != [{'archive_path': PRODUCTION, 'composition_path': TARGET,
                'role': 'production', 'parent_sha256': 'f9b6b8b0f7ed7e8d5f10e4481aff458cbfad4e99f1800aaa1795e2f0ced0e5fc'}]):
        raise ValueError('D146_R2_E18_PRODUCTION_SCOPE_CHANGED')
    # 核全部归档成员对应的作者原件；组合器还会另核ZIP集合、前像、包与worker。
    for member in author['members']:
        actual = base.ref(ROOT / member['path'])
        if any(actual[key] != member[key] for key in ('bytes', 'sha256')):
            raise ValueError('D146_R2_AUTHOR_MEMBER_CHANGED:' + member['path'])
    approved = {'manifest': manifest, 'archive': archive,
        'allowed_production_paths': [PRODUCTION], 'production_mapping': {PRODUCTION: TARGET}}
    approved_path = HOME / 'approved-increment.json'
    base.put(approved_path, approved)
    old = base.document(ROOT / 'runtime/d146/primary/candidate-install.json')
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
    result = {'schema': 'd146-r2-registration-readback/1', 'registered': registered,
        'rows': [registry['candidates'][key] for key in registered],
        'image_builds': 0, 'image_pulls': 0, 'native_calls': 0, 'Docker_calls': 0,
        'target_starts': 0, 'platform_starts': 0, 'model_calls': 0, 'production_admission': False}
    base.put(HOME / 'registration-readback.json', result)
    # 新绑定明确涵盖本次作者证据；历史绑定只作叶引用，不要求当前host等于旧前像。
    refs = [manifest, archive, *[base.ref(ROOT / member['path']) for member in author['members']],
        *[base.ref(ROOT / name) for name in (
            'runtime/d146/actual-binding.json',
            'runtime/d146/run-20261107-201917-843c3b/result.json',
            'runtime/d146/readback-20261107-201917-01/verification.json')]]
    base.put(HOME / 'task-inputs.json', {'schema': 'd146-r2-task-inputs/1', 'refs': refs,
        'old_expected_changed': False, 'new_native_calls': 0, 'new_Docker_calls': 0,
        'shared_Docker_spent': 31, 'original_thresholds_unchanged': True})
    return {'registered': registered, 'compositions': {role: value['candidate']['composition_sha256']
        for role, value in receipts.items()}, 'engine_manifest_sha256': MANIFEST_SHA}


if __name__ == '__main__':
    print(json.dumps(main(), ensure_ascii=False))
