"""D146闭合父/增量组合：只解除新端硬链接后替换，不生成包或执行引擎。"""
from copy import deepcopy
import hashlib
import os
from pathlib import Path
import re
import stat
import zipfile

from tools.native_i3_v1 import compose_increment as base

BASE_SHA = 'bbd8ad844b6081f27f3565b2c17981b2162938f352c17cf4b76e9b53068bb08d'
PACK = 'e-development-mechanisms/0.2.4-rc1'
WORKER = 'tools/native_i3_v5/worker.py'
PARENT_SHA = '5124ef75abb73ab646b007a4a27523060a7124ce880ed8f62ce61ff50c6e401c'
PARENT_REF = {'path': 'runtime/security/native-engine/v1/compositions/d145-primary-r1/composition-manifest.json',
              'bytes': 61820, 'sha256': PARENT_SHA}
IMAGE = 'sha256:33ea05663a0b1918b4dbcd22bb62c353217928a5a8e8535f9bc6b72189926c30'
DOCKER_SHA = 'b8f907c73a89c9bd0a88bddb0cb5008728af4dea0d773b3f3614e9f203737e04'
ROLES = {'primary': ('e0017-i3', PACK),
         'compat15': ('e0017-i3-compat15', 'e-development-mechanisms/0.2.3-rc1'),
         'compat14': ('e0017-i3-compat14', 'e-development-mechanisms/0.2.2-rc1'),
         'compat13': ('e0017-i3-compat13', 'e-development-mechanisms/0.2.1-rc1')}
REVISIONS = dict(ROLES.values())
PACKS = {
    PACK: ((1917, 'ddf0cc68c96ff58c8359d4399a7644cac76882508b2cf8bfd31ff9a8bbd0a1ec'),
           (23800, '939ac3361ea43d1ca1aff37f99c0ea1532d7ccc89135734e90354c341ef94190')),
    'e-development-mechanisms/0.2.3-rc1': ((1917, 'bfd4e31e5fe2c7ce1f306b7987d89a4e91d66af8d8a2301298c640de4c20644e'),
           (19362, '93043a61f4ca57a27f60bad8b24ad737c8b9a2c8a8e2a708ae69093625783527')),
    'e-development-mechanisms/0.2.2-rc1': ((1917, '2d56fcf8ff661f1427fdb2b5175066a7bc0c33d00a818bab5faa6975faea2cce'),
           (18994, 'e414267c382a571ac8fe26948f4ed5015e567caa817fa912a8040300bafcd97d')),
    'e-development-mechanisms/0.2.1-rc1': ((1917, 'c31c223f1353a05b5c31ccbe34fc4c85c178468a4c655b552e159cab4f2ccc57'),
           (18303, '1724303e01ccef151e91ef7637a7111bad0d8a9b6ec8db3e5868f9ff4a105b4e'))}
WORKER_MEMBERS = [
    {'path': WORKER, 'bytes': 10743, 'sha256': 'ef6b4dbaef4783803bec513502382803d89cd83445af2b5e827efcf30787ed9d'},
    {'path': 'tools/native_i3_v5/diagnostics.py', 'bytes': 870, 'sha256': 'e73c0b0cfb8c1ceb9ec80f0b8aae1fc9ba4fe70965a727d588b8a54ed7c86632'},
    {'path': 'tools/native_i3_v5/__init__.py', 'bytes': 62, 'sha256': '177c8c1858fb7972571909f9f77eedb344bab7f36460d989cdbeba74d798eab9'}]


def require(value, code):
    if not value:
        raise ValueError('NATIVE_FOLLOWUP_' + code)


def _base_identity():
    """复用小helper也固定其实际字节；旧工具被改后不能悄悄取得新的路径/归档语义。"""
    require(hashlib.sha256(Path(base.__file__).read_bytes()).hexdigest() == BASE_SHA, 'BASE_HELPER_CHANGED')


def _pack_rows(pack, identities):
    return [{'path': 'rules/' + pack + '/' + leaf, 'bytes': entry[0], 'sha256': entry[1]}
            for leaf, entry in zip(('rules.json', 'models.json'), identities)]


def parent_contract():
    """公开入口只能使用已批准D145父，不以调用参数替换生产前像。"""
    return {'manifest_ref': deepcopy(PARENT_REF), 'member_count': 412, 'worker': WORKER,
            'worker_members': deepcopy(WORKER_MEMBERS), 'packs': {pack: _pack_rows(pack, values) for pack, values in PACKS.items()},
            'parent_revision': 'e0016-i3', 'parent_pack': PACK, 'image_id': IMAGE, 'docker_sha256': DOCKER_SHA,
            'revisions': deepcopy(REVISIONS)}


def _contract(value):
    require(type(value) is dict and set(value) == {'manifest_ref', 'member_count', 'worker', 'worker_members', 'packs',
        'parent_revision', 'parent_pack', 'image_id', 'docker_sha256', 'revisions'}, 'PARENT_CONTRACT_FIELDS')
    require(type(value['member_count']) is int and 1 <= value['member_count'] <= base.MAX_MEMBERS
        and type(value['revisions']) is dict and value['revisions'] and type(value['packs']) is dict
        and value['parent_pack'] in value['packs'] and set(value['revisions'].values()) <= set(value['packs']), 'PARENT_CONTRACT')
    base._relative(value['worker'])
    require(type(value['worker_members']) is list and value['worker_members'], 'WORKER_CONTRACT')
    worker_rows = base._rows(value['worker_members'])
    require(value['worker'] in worker_rows and all(set(row) == {'path', 'bytes', 'sha256'} for row in worker_rows.values()), 'WORKER_CONTRACT')
    for pack, rows in value['packs'].items():
        require(type(pack) is str and type(rows) is list and len(rows) == 2, 'PACK_CONTRACT')
        checked = base._rows(rows)
        require(set(checked) == {'rules/' + pack + '/rules.json', 'rules/' + pack + '/models.json'}
                and all(set(row) == {'path', 'bytes', 'sha256'} for row in rows), 'PACK_CONTRACT')
    return value


def _parent(root, parent, contract):
    from product_console.security.native_candidate import ROW_FIELDS
    require(type(parent) is dict and set(parent) == ROW_FIELDS, 'PARENT_DESCRIPTOR_ONLY')
    require(parent['revision'] == contract['parent_revision'] and parent['rule_pack'] == contract['parent_pack']
            and parent['worker_path'] == contract['worker'] and parent['image_id'] == contract['image_id']
            and parent['docker_sha256'] == contract['docker_sha256'] and parent['admission'] == 'engineering_only', 'PARENT_IDENTITY')
    workspaces = parent['engineering_workspaces']
    require(type(workspaces) is list and 1 <= len(workspaces) <= 16 and len(set(workspaces)) == len(workspaces)
            and all(type(v) is str and re.fullmatch('[0-9a-f]{64}', v) for v in workspaces), 'PARENT_WORKSPACES')
    directory, manifest, members = base._parent(root, parent)
    require(base._ref(root, directory / 'composition-manifest.json') == contract['manifest_ref']
            and len(members) == contract['member_count'], 'PARENT_MANIFEST_IDENTITY')
    for expected in contract['worker_members'] + [row for rows in contract['packs'].values() for row in rows]:
        require(members.get(expected['path']) == expected, 'RETAINED_MEMBER_IDENTITY')
    rules_ref, models_ref = contract['packs'][contract['parent_pack']]
    require(parent['rule_pack_sha256'] == rules_ref['sha256'] and parent['model_pack_sha256'] == models_ref['sha256'], 'PARENT_PACK_IDENTITY')
    return directory, manifest, members


def _mapping_rows(manifest, approved_mapping, members, contract, parent_members):
    """核实际E生产者的list格式，再投影M批准dict；不得把归档路径按suffix猜成目标。"""
    rows = manifest.get('production_mapping')
    require(type(rows) is list and 1 <= len(rows) <= base.MAX_MEMBERS, 'PRODUCER_MAPPING_LIST')
    selected, declared, targets = {}, {}, set()
    retained = {row['path']: row for entries in contract['packs'].values() for row in entries}
    for row in rows:
        require(type(row) is dict and set(row) == {'archive_path', 'composition_path', 'role', 'parent_sha256'}, 'PRODUCER_MAPPING_FIELDS')
        source = base._relative(row['archive_path']); target = base._relative(row['composition_path'])
        require(source in members and source.casefold() not in {name.casefold() for name in declared}
                and target.casefold() not in targets, 'PRODUCER_MAPPING_COLLISION')
        member = members[source]
        require(row['role'] in ('production', 'development_pack') and row['role'] == member.get('role')
                and row['parent_sha256'] == member.get('parent_sha256'), 'PRODUCER_MAPPING_ROLE_OR_PARENT')
        if row['role'] == 'production':
            require(source in approved_mapping and approved_mapping[source] == target
                    and target.startswith('security_engine/'), 'PRODUCER_MAPPING_NOT_APPROVED')
            # exact7显式parent_member；exact6也只能由本行明确target及父前像核实，不能默补。
            require('parent_member' not in member or member['parent_member'] == target, 'PRODUCER_PARENT_MEMBER')
            previous = parent_members.get(target)
            require((member.get('change') == 'modified' and previous is not None and row['parent_sha256'] == previous['sha256'])
                    or (member.get('change') == 'new' and previous is None and row['parent_sha256'] is None), 'INCREMENT_PREIMAGE')
            selected[source] = target
        else:
            expected = retained.get(target)
            require(expected is not None and member.get('bytes') == expected['bytes']
                    and member.get('sha256') == expected['sha256'] and source not in approved_mapping, 'MAPPED_PACK_NOT_RETAINED')
        declared[source] = row; targets.add(target.casefold())
    require(selected == approved_mapping, 'PRODUCER_MAPPING_SCOPE')
    require(all(row.get('role') not in ('production', 'development_pack') or name in declared for name, row in members.items()), 'PRODUCER_MAPPING_MISSING')
    return declared


def _increment(root, approved_path, contract, parent_members):
    approved = base._json(base._path(root, Path(approved_path)).read_bytes())
    require(type(approved) is dict and set(approved) == {'manifest', 'archive', 'allowed_production_paths', 'production_mapping'}, 'APPROVAL_FIELDS')
    allowed, mapping = approved['allowed_production_paths'], approved['production_mapping']
    require(type(allowed) is list and allowed and all(type(name) is str for name in allowed)
            and len(allowed) == len(set(name.casefold() for name in allowed)) and type(mapping) is dict and set(mapping) == set(allowed), 'EXPLICIT_MAPPING_REQUIRED')
    targets = set()
    for name in allowed:
        base._relative(name); target = base._relative(mapping[name])
        require(target.startswith('security_engine/') and target.casefold() not in targets, 'PRODUCTION_DESTINATION')
        targets.add(target.casefold())
    manifest = base._json(base._identity(root, approved['manifest']).read_bytes())
    archive_path = base._identity(root, approved['archive'])
    require(type(manifest) is dict and manifest.get('schema') == 'e-engine-author-increment/1'
            and manifest.get('immutable_after_handoff') is True and manifest.get('delta_only') is True
            and manifest.get('archive') == approved['archive']
            and manifest.get('parent', {}).get('native_composition') == contract['manifest_ref'], 'INCREMENT_CONTRACT')
    members = base._rows(manifest['members']); production = {}
    _mapping_rows(manifest, mapping, members, contract, parent_members)
    with zipfile.ZipFile(archive_path) as archive:
        infos = archive.infolist(); names = [info.filename for info in infos]
        require(len(names) == len(members) and set(names) == set(members), 'ARCHIVE_MEMBER_SET')
        for info in infos:
            mode = info.external_attr >> 16; row = members[info.filename]
            fields = {'path', 'bytes', 'sha256', 'role', 'change', 'parent_sha256'}
            require(set(row) in (fields, fields | {'parent_member'}) and type(row['role']) is str
                    and row['role'] in ('production', 'development_pack', 'author_record', 'author_verification', 'handoff')
                    and (row['role'] == 'production' or set(row) == fields), 'INCREMENT_MEMBER_FIELDS')
            require(not info.is_dir() and not info.flag_bits & 1 and not stat.S_ISLNK(mode)
                    and (not stat.S_IFMT(mode) or stat.S_ISREG(mode)) and info.file_size == row['bytes'], 'ARCHIVE_MEMBER_TYPE')
            raw = archive.read(info)
            require(len(raw) == row['bytes'] and base._sha(raw) == row['sha256'], 'ARCHIVE_MEMBER_CHANGED')
            if row['role'] != 'production':
                require(info.filename not in mapping and row['change'] == 'new' and row['parent_sha256'] is None,
                        'NON_PRODUCTION_ROLE_CONTRACT'); continue
            require(info.filename in mapping, 'UNAPPROVED_PRODUCTION')
            target = mapping[info.filename]; previous = parent_members.get(target)
            require((row['change'] == 'modified' and previous is not None and row['parent_sha256'] == previous['sha256'])
                    or (row['change'] == 'new' and previous is None and row['parent_sha256'] is None), 'INCREMENT_PREIMAGE')
            production[target] = (raw, row)
    require({row['path'] for _, row in production.values()} == set(allowed)
            and type(manifest.get('production_count')) is int and manifest['production_count'] == len(production), 'PRODUCTION_SCOPE')
    return approved, manifest, production


def _compose(root, *, parent, approved_path, out_home, name, revision, pack, parent_contract):
    """私有纯组合内核；合成测试可传闭合良性合同，公开入口不接受替代合同。"""
    _base_identity(); contract = _contract(parent_contract)
    root = Path(root).absolute(); require(root.is_dir() and not base._reparse(root), 'ROOT'); root = root.resolve()
    require(contract['revisions'].get(revision) == pack and type(name) is str and re.fullmatch('[a-z0-9-]+', name), 'COMPOSITION_IDENTITY')
    parent_dir, old, members = _parent(root, parent, contract)
    approved, increment, production = _increment(root, approved_path, contract, members)
    home = base._path(root, Path(out_home)); destination = base._path(root, base.COMPOSITIONS + '/' + name)
    require(not destination.exists() and not (home / 'composition-receipt.json').exists(), 'OUTPUT_EXISTS')
    destination.mkdir(parents=True, exist_ok=False)
    for relative in members:
        target = base._path(root, destination / relative); target.parent.mkdir(parents=True, exist_ok=True)
        # 硬链接失败保留真实失败，不复制模拟、不就地改共享inode。
        os.link(base._path(root, parent_dir / relative), target)
    for relative, (raw, _) in production.items():
        target = base._path(root, destination / relative)
        if target.exists(): target.unlink()
        base._put(root, target, raw)
    # 所有包均从父原字节继承；不运行catalogue、Python或其他子进程生成同包。
    retained_packs = []
    for rows in contract['packs'].values():
        for expected in rows:
            path = destination / expected['path']
            require(base._ref(root, path) == {**expected, 'path': path.relative_to(root).as_posix()}, 'RETAINED_PACK_CHANGED')
            retained_packs.append(base._ref(root, path))
    retained_workers = []
    for expected in contract['worker_members']:
        path = destination / expected['path']
        require(base._ref(root, path) == {**expected, 'path': path.relative_to(root).as_posix()}, 'RETAINED_WORKER_CHANGED')
        retained_workers.append(base._ref(root, path))
    rules_ref, models_ref = contract['packs'][pack]
    rules, models = [base._json((destination / row['path']).read_bytes()) for row in (rules_ref, models_ref)]
    require(all(doc['id'] + '/' + doc['version'] == pack for doc in (rules, models))
            and tuple(base._sha(base._encoded(doc)) for doc in (rules, models)) == (rules_ref['sha256'], models_ref['sha256']), 'RETAINED_PACK_CANONICAL_IDENTITY')
    manifest = {key: deepcopy(value) for key, value in old.items() if key != 'files'}
    manifest.update(version='m-' + name, rule_pack=pack, parent_composition_sha256=contract['manifest_ref']['sha256'],
                    e_increment_manifest_sha256=approved['manifest']['sha256'], e_increment_archive_sha256=approved['archive']['sha256'])
    manifest['files'] = [base._ref(root, path) | {'path': path.relative_to(destination).as_posix()} for path in sorted(base._tree(root, destination))]
    raw = base._encoded(manifest); base._put(root, destination / 'composition-manifest.json', raw)
    descriptor = {**parent, 'revision': revision, 'rule_pack': pack, 'composition_path': destination.relative_to(root).as_posix(),
                  'composition_sha256': base._sha(raw), 'rule_pack_sha256': rules_ref['sha256'], 'model_pack_sha256': models_ref['sha256']}
    _parent(root, parent, contract); base._parent(root, descriptor)
    receipt = {'schema': 'native-followup-composition/1', 'candidate': descriptor, 'parent': parent, 'approved': approved,
        'production_mapping': {row['path']: target for target, (_, row) in production.items()},
        'parent_manifest_ref': contract['manifest_ref'], 'retained_worker_refs': retained_workers, 'retained_pack_refs': retained_packs,
        'catalogue_generated': False, 'image_builds': 0, 'image_pulls': 0, 'target_starts': 0, 'model_calls': 0}
    base._put(root, home / 'composition-receipt.json', base._encoded(receipt))
    return receipt


def compose(root, *, parent, approved_path, out_home, name, revision='e0017-i3', pack=PACK):
    return _compose(root, parent=parent, approved_path=approved_path, out_home=out_home,
                    name=name, revision=revision, pack=pack, parent_contract=parent_contract())


def compose_roles(root, *, parent, approved_path, out_home, roles=tuple(ROLES), name_prefix='d146'):
    """四输出共同预检，避免后一个名称已占用时把前几个当作已完成批次。"""
    _base_identity(); root = Path(root).resolve(); home = base._path(root, Path(out_home))
    require(type(roles) in (tuple, list) and roles and len(set(roles)) == len(roles) and set(roles) <= set(ROLES)
            and type(name_prefix) is str and re.fullmatch('[a-z0-9-]+', name_prefix), 'ROLES')
    for role in roles:
        require(not base._path(root, base.COMPOSITIONS + '/' + name_prefix + '-' + role + '-r1').exists()
                and not (home / role / 'composition-receipt.json').exists(), 'OUTPUT_EXISTS')
    return {role: compose(root, parent=parent, approved_path=approved_path, out_home=home / role,
            name=name_prefix + '-' + role + '-r1', revision=ROLES[role][0], pack=ROLES[role][1]) for role in roles}


def profile_proposals(receipts):
    rows = []
    require(type(receipts) is dict and receipts and set(receipts) <= set(ROLES), 'RECEIPT_ROLES')
    for role, receipt in receipts.items():
        candidate = receipt['candidate']; revision, pack = ROLES[role]
        require(candidate['revision'] == revision and candidate['rule_pack'] == pack and candidate['worker_path'] == WORKER
                and receipt['parent_manifest_ref'] == PARENT_REF, 'PROFILE_PROPOSAL_IDENTITY')
        rows.append({'revision': revision, 'pack': pack, 'adapter': 'native-i3-adapter/0.1.0-rc1', 'worker': WORKER,
            'parent': PARENT_SHA, 'increment_manifest': receipt['approved']['manifest']['sha256'],
            'increment_archive': receipt['approved']['archive']['sha256'], 'label': 'D146 Python真实链路／' + role + '（工程候选）'})
    return rows


def register(root, descriptor, *, before_path):
    """准确宿主profile存在且完整validator通过后才登记；不注入临时profile、不迁移默认。"""
    from product_console.security.native_candidate import profile, validate_candidate_descriptor, ROW_FIELDS
    _base_identity(); root = Path(root).resolve()
    require(type(descriptor) is dict and set(descriptor) == ROW_FIELDS, 'DESCRIPTOR_FIELDS')
    selected = profile(descriptor['revision'])
    require(REVISIONS.get(selected.revision) == selected.pack and selected.worker == WORKER
            and selected.parent == PARENT_SHA and descriptor['worker_path'] == WORKER and descriptor['rule_pack'] == selected.pack
            and descriptor['image_id'] == IMAGE and descriptor['admission'] == 'engineering_only', 'HOST_PROFILE_NOT_READY')
    _, manifest, _ = base._parent(root, descriptor)
    require(manifest['parent_composition_sha256'] == selected.parent
            and manifest['e_increment_manifest_sha256'] == selected.increment_manifest
            and manifest['e_increment_archive_sha256'] == selected.increment_archive, 'HOST_PROFILE_LINEAGE')
    validate_candidate_descriptor(root, descriptor, selected)
    before_path = base._path(root, Path(before_path)); config = base._path(root, base.REGISTRY)
    raw = config.read_bytes(); value = base._json(raw)
    require(type(value) is dict and set(value) == {'schema', 'candidates'} and value['schema'] == 'security-native-candidates/1'
            and type(value['candidates']) is dict and descriptor['revision'] not in value['candidates'], 'REGISTRY_SCHEMA_OR_REVISION_EXISTS')
    lock = base._path(root, 'config/.security-native-candidates.compose.lock')
    with lock.open('xb') as stream: stream.write(str(os.getpid()).encode('ascii'))
    try:
        require(config.read_bytes() == raw, 'REGISTRY_RACE'); base._put(root, before_path, raw)
        value['candidates'][descriptor['revision']] = descriptor
        staged = before_path.parent / 'registry.next.json'; base._put(root, staged, base._encoded(value))
        require(config.read_bytes() == raw, 'REGISTRY_RACE'); os.replace(staged, config)
    finally:
        lock.unlink()
