"""E20实际增量接线器：M核定摘要之后才允许组合、登记；导入本模块没有副作用。"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[4]
sys.path[:0] = [str(ROOT), str(ROOT / 'src'), str(ROOT / 'tests')]
from verification.d146.engine_continuation_v1 import runner

APPROVAL_FIELDS = {'manifest', 'archive', 'allowed_production_paths', 'production_mapping'}
PREFIX = 'engine_revisions/e0020_parameter_identity_rc1/'
SHA = re.compile(r'[0-9a-f]{64}')
TARGET = re.compile(r'security_engine/(?:rules|semantics)/[A-Za-z_][A-Za-z0-9_]*\.py')


def require(value, code):
    if not value:
        raise ValueError('D146_E20_INTEGRATE_' + code)


def dependencies(root):
    """所有生产依赖只从既有准确工具链载入，不安装、不启动任何执行器。"""
    from tools.native_i3_followup_v4 import compose
    from product_console.security import native_candidate
    from verification.d146.engine_continuation_v1 import prepare
    resource, _, _, base = prepare.load_base(root)
    return {'composer': compose, 'native': native_candidate, 'resource': resource, 'base': base}


def production_mapping(approved):
    """本轮只准rules/semantics直属Python模块；不是旧三文件名单，也不是任意security_engine。"""
    require(type(approved) is dict and set(approved) == APPROVAL_FIELDS, 'APPROVAL_FIELDS')
    allowed, mapping = approved['allowed_production_paths'], approved['production_mapping']
    require(type(allowed) is list and allowed and all(type(name) is str for name in allowed)
        and len({name.casefold() for name in allowed}) == len(allowed)
        and type(mapping) is dict and set(mapping) == set(allowed), 'EXACT_PRODUCTION_SCOPE')
    targets = set()
    for source, target in mapping.items():
        require(type(target) is str and TARGET.fullmatch(target) and source == PREFIX + target,
                'PRODUCTION_OUTSIDE_PRIVATE_SCOPE')
        require(target.casefold() not in targets, 'PRODUCTION_DESTINATION_COLLISION')
        targets.add(target.casefold())
    return mapping


def checked_profiles(native, composer, expected_manifest_sha, expected_archive_sha):
    """四个真实宿主profile必须先就绪；不能组合完成后才发现尚未接线或父身份错误。"""
    profiles = {}
    for role, (revision, pack) in runner.ROLES.items():
        value = native.profile(revision)
        require((value.revision, value.pack, value.worker, value.adapter, value.parent,
                 value.increment_manifest, value.increment_archive) ==
            (revision, pack, composer.WORKER, 'native-i3-adapter/0.1.0-rc1', composer.PARENT_SHA,
             expected_manifest_sha, expected_archive_sha), 'HOST_PROFILE_IDENTITY')
        profiles[role] = value
    return profiles


def preflight(expected_manifest_sha, expected_archive_sha, *, root=ROOT):
    """只读预检全部原件/ZIP/前像/profile；摘要不从待核作者自报值自动接受。"""
    require(all(type(value) is str and SHA.fullmatch(value) for value in
                (expected_manifest_sha, expected_archive_sha)), 'EXPECTED_SHA_REQUIRED')
    root = Path(root).resolve(); deps = dependencies(root)
    composer, native, resource = (deps[key] for key in ('composer', 'native', 'resource'))
    home = root / runner.STORE_REL
    approved_path = home / 'approved-increment.json'
    approved = composer.base._json(approved_path.read_bytes())
    production_mapping(approved)
    require(approved['manifest'].get('sha256') == expected_manifest_sha
        and approved['archive'].get('sha256') == expected_archive_sha, 'APPROVED_ACTUAL_IDENTITY_CHANGED')
    manifest_path = resource.checked_ref(root, approved['manifest'])
    resource.checked_ref(root, approved['archive'])
    author = composer.base._json(manifest_path.read_bytes())
    require(author.get('schema') == 'e-engine-author-increment/1' and author.get('candidate_name') == 'e0020-i3'
        and author.get('archive') == approved['archive'], 'AUTHOR_IDENTITY')
    profiles = checked_profiles(native, composer, expected_manifest_sha, expected_archive_sha)
    old_path = root / runner.HOME_REL / 'primary/candidate-install.json'
    prior_ref = resource.reference(root, root / runner.PRIOR_RESOURCE[0])
    require(prior_ref['sha256'] == runner.PRIOR_RESOURCE[1], 'PRIOR_RESOURCE_CHANGED')
    prior = composer.base._json(resource.checked_ref(root, prior_ref).read_bytes())
    old_ref = resource.members(prior).get(old_path.relative_to(root).as_posix())
    require(old_ref is not None, 'PARENT_INSTALL_NOT_BOUND')
    old = composer.base._json(resource.checked_ref(root, old_ref).read_bytes())
    # installation外围字段不得混进公共ROW_FIELDS，不靠宽松dict冒充原父descriptor。
    require(set(native.ROW_FIELDS).issubset(old), 'PARENT_ROW_FIELDS')
    parent = {key: old[key] for key in native.ROW_FIELDS}
    require(set(parent) == set(native.ROW_FIELDS) and parent.get('revision') == 'e0019-i3'
        and parent.get('composition_sha256') == composer.PARENT_SHA, 'PARENT_IDENTITY')
    native.validate_candidate_descriptor(root, parent, native.profile('e0019-i3'))
    parent_manifest_path = composer.base._identity(root, composer.PARENT_REF)
    parent_manifest = composer.base._json(parent_manifest_path.read_bytes())
    parent_rows = composer.base._rows(parent_manifest['files'])
    require(len(parent_rows) == 416, 'PARENT_MEMBER_COUNT')
    contract = composer.parent_contract()
    # 准确v3私有内核继续核所有ZIP成员、exact6/8字段、role、symlink、字节/SHA及父前像。
    saved_approval, saved_author, production = composer._impl._impl._increment(root, approved_path, contract, parent_rows)
    require(saved_approval == approved and saved_author == author and len(production) == len(approved['production_mapping']), 'INCREMENT_CONSUMER_MISMATCH')
    member_refs = []
    for member in author['members']:
        row = {key: member[key] for key in ('path', 'bytes', 'sha256')}
        resource.checked_ref(root, row); member_refs.append(row)
    return {**deps, 'root': root, 'home': home, 'approved_path': approved_path, 'approved': approved,
        'author': author, 'parent': parent, 'profiles': profiles, 'member_refs': member_refs,
        'manifest_sha256': expected_manifest_sha, 'archive_sha256': expected_archive_sha}


def ensure_new_outputs(home):
    expected = [home / name for name in ('integration-receipts.json', 'host-profile-proposals.json',
        'registration-readback.json', 'task-inputs.json')]
    expected += [home / role / name for role in runner.ROLES for name in ('candidate-install.json', 'registry-before.bin')]
    require(not any(path.exists() for path in expected), 'EXISTING_INTEGRATION_OUTPUT')


def main(expected_manifest_sha, expected_archive_sha, *, root=ROOT):
    """本函数有显式组合/登记副作用；本轮作者阶段只运行其良性替身用例，不实调用。"""
    root = Path(root).resolve(); home = root / runner.STORE_REL
    ensure_new_outputs(home)
    context = preflight(expected_manifest_sha, expected_archive_sha, root=root)
    composer, native, resource, base = (context[key] for key in ('composer', 'native', 'resource', 'base'))
    receipts = composer.compose_roles(root, parent=context['parent'], approved_path=context['approved_path'],
        out_home=home, name_prefix='d146-e0020')
    require(type(receipts) is dict and set(receipts) == set(runner.ROLES), 'COMPOSITION_ROLES')
    base.put(home / 'integration-receipts.json', receipts)
    base.put(home / 'host-profile-proposals.json', composer.profile_proposals(receipts))
    registered, methods = [], {}
    for role, receipt in receipts.items():
        row = receipt['candidate']
        require(set(row) == set(native.ROW_FIELDS) and (row['revision'], row['rule_pack']) == runner.ROLES[role], 'CANDIDATE_DESCRIPTOR')
        native.validate_candidate_descriptor(root, row, context['profiles'][role])
        composer.register(root, row, before_path=home / role / 'registry-before.bin')
        installation = {'schema': 'security-native-installation/v1', **row,
            'adapter_version': 'native-i3-adapter/0.1.0-rc1', 'rule_stage_version': '0.2.0-rc1', 'production_admission': False}
        path = home / role / 'candidate-install.json'; base.put(path, installation)
        native.validate_candidate_descriptor(root, row, native.profile(row['revision']))
        registered.append(row['revision']); methods[role] = resource.reference(root, path)
    registry = composer.base._json((root / 'config/security-native-candidates.json').read_bytes())
    base.put(home / 'registration-readback.json', {'schema': 'd146-e20-registration-readback/1',
        'registered': registered, 'rows': [registry['candidates'][name] for name in registered],
        'image_builds': 0, 'image_pulls': 0, 'native_calls': 0, 'Docker_calls': 0,
        'target_starts': 0, 'platform_starts': 0, 'model_calls': 0, 'production_admission': False})
    mapper = resource.private_module(root, *runner.MAPPING_SOURCE)
    contract_ref = mapper.contract_reference(root); contract, _ = mapper.load_contract(root, contract_ref)
    # 作者文件、准确旧来源及外部目录API实现引用均显式进入本轮输入，不只依赖新runtime递归。
    refs = [context['approved']['manifest'], context['approved']['archive'], contract_ref, *runner.refs(contract),
        *context['member_refs'], *[resource.reference(root, root / name) for name in (
            runner.PRIOR_RESOURCE[0], runner.HOME_REL + '/actual-binding.json',
            runner.HOME_REL + '/run-20261108-024109-f4d9ab/result.json',
            runner.HOME_REL + '/readback-20261108-024109-01/resource-verification.json')]]
    coordinator = runner.make_coordinator(root)
    base.put(home / 'task-inputs.json', {'schema': 'd146-e20-task-inputs/1', 'refs': refs,
        'method_refs': methods, 'old_expected_changed': False, 'new_API_mapping_is_versioned': True,
        'new_native_calls': 0, 'new_Docker_calls': 0, 'shared_Docker_spent': coordinator.count(),
        'original_thresholds_unchanged': True, 'budget_reset': False})
    return {'registered': registered, 'method_refs': methods, 'engine_manifest_ref': context['approved']['manifest'],
        'compositions': {role: receipt['candidate']['composition_sha256'] for role, receipt in receipts.items()},
        'native_calls': 0, 'Docker_calls': 0, 'model_calls': 0}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(); parser.add_argument('--manifest-sha256', required=True)
    parser.add_argument('--archive-sha256', required=True); args = parser.parse_args()
    print(json.dumps(main(args.manifest_sha256, args.archive_sha256), ensure_ascii=False))
