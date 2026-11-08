"""E增量+新开发包的只读组合：保留父原件，不使用活动源码充当已交付版本。"""
from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import sys

from tools.native_i3_v1 import compose_increment as base
from tools.native_i3_v4.worker import LEGACY

PACK = 'e-development-mechanisms/0.2.3-rc1'
WORKER = 'tools/native_i3_v4/worker.py'


def compose(root, *, parent, approved_path, out_home, name, revision='e0015-i3', pack=PACK):
    """仅物料化新树；登记由独立register完成，不覆盖父manifest或旧候选行。"""
    root = Path(root).absolute()
    if not root.is_dir() or base._reparse(root):
        raise ValueError('D142_COMPOSITION_ROOT')
    root = root.resolve()
    if pack not in (PACK, *LEGACY):
        raise ValueError('D142_PACK_NOT_APPROVED')
    home = base._path(root, Path(out_home))
    parent_dir, old, members = base._parent(root, parent)
    approved, production = base._increment(root, base._path(root, Path(approved_path)))
    if not name or any(ch not in 'abcdefghijklmnopqrstuvwxyz0123456789-' for ch in name):
        raise ValueError('D142_COMPOSITION_NAME')
    destination = base._path(root, base.COMPOSITIONS + '/' + name)
    if destination.exists() or (home / 'composition-receipt.json').exists():
        raise ValueError('D142_COMPOSITION_OUTPUT_EXISTS')
    for full, (_, row) in production.items():
        before = members.get(full.removeprefix('src/'))
        if row['change'] == 'modified' and (before is None or before['sha256'] != row['parent_sha256']):
            raise ValueError('D142_INCREMENT_PREIMAGE')
        if row['change'] == 'new' and before is not None:
            raise ValueError('D142_INCREMENT_NEW_EXISTS')
    worker = base._ref(root, root / WORKER)
    destination.mkdir(parents=True, exist_ok=False)
    for relative in members:
        target = base._path(root, destination / relative)
        target.parent.mkdir(parents=True, exist_ok=True)
        os.link(base._path(root, parent_dir / relative), target)
    for full, (body, _) in production.items():
        target = base._path(root, destination / full.removeprefix('src/'))
        # 解除新端硬链接后再写，绝不能改写共享父字节。
        if target.exists():
            target.unlink()
        base._put(root, target, body)
    base._put(root, destination / WORKER, (root / WORKER).read_bytes())
    # M诊断是同一冻结组成的一部分；不能导入未登记的宿主helper。
    helper = 'tools/native_i3_v4/diagnostics.py'
    base._put(root, destination / helper, (root / helper).read_bytes())
    # 只运行已验E目录生成器，不导入/执行被审项目，不使用宿主活动src。
    program = ('import json,sys;sys.path.insert(0,sys.argv[1]);'
               'from security_engine.development.catalogue_i3 import documents;'
               'print(json.dumps(documents(),ensure_ascii=False,sort_keys=True))')
    argv = [str(root / 'env/d2/Scripts/python.exe'), '-I', '-S', '-B', '-X', 'utf8',
            '-c', program, str(destination)]
    if pack == PACK:
        base._put(root, home / 'catalogue-command.json', base._encoded({'argv': argv, 'target_execution': False}))
        done = subprocess.run(argv, capture_output=True, timeout=60)
        base._put(root, home / 'catalogue.stdout', done.stdout)
        base._put(root, home / 'catalogue.stderr', done.stderr)
        if done.returncode:
            raise ValueError('D142_CATALOGUE_GENERATION_FAILED')
        rules, models = base._json(done.stdout)
    else:
        # 兼容运行只用父树保留的旧规则字节，绝不让新生成器自报旧版本。
        rp, mp = (parent_dir / 'rules' / pack / leaf for leaf in ('rules.json', 'models.json'))
        rules, models = base._json(rp.read_bytes()), base._json(mp.read_bytes())
        if (base._sha(base._encoded(rules)), base._sha(base._encoded(models))) != LEGACY[pack]:
            raise ValueError('D142_LEGACY_CATALOGUE_CHANGED')
        base._put(root, home / 'catalogue-command.json', base._encoded({
            'mode': 'retained_legacy_catalogue', 'rules': base._ref(root, rp),
            'models': base._ref(root, mp), 'target_execution': False}))
    if any(doc['id'] + '/' + doc['version'] != pack for doc in (rules, models)):
        raise ValueError('D142_PACK_VERSION')
    if pack == PACK:
        for leaf, doc in (('rules.json', rules), ('models.json', models)):
            base._put(root, destination / 'rules' / pack / leaf, base._encoded(doc))
    manifest = {k: deepcopy(v) for k, v in old.items() if k != 'files'}
    manifest.update(version='m-' + name, rule_pack=pack,
                    parent_composition_sha256=parent['composition_sha256'],
                    e_increment_manifest_sha256=approved['manifest']['sha256'],
                    e_increment_archive_sha256=approved['archive']['sha256'])
    manifest['files'] = [base._ref(root, p) | {'path': p.relative_to(destination).as_posix()}
                         for p in sorted(base._tree(root, destination))]
    body = base._encoded(manifest)
    base._put(root, destination / 'composition-manifest.json', body)
    descriptor = {**parent, 'revision': revision, 'rule_pack': pack, 'worker_path': WORKER,
                  'composition_path': destination.relative_to(root).as_posix(),
                  'composition_sha256': base._sha(body),
                  'rule_pack_sha256': base._sha(base._encoded(rules)),
                  'model_pack_sha256': base._sha(base._encoded(models))}
    # 父树和子树都完整核验，未登记不等于可跳过物料身份。
    base._parent(root, parent)
    base._parent(root, descriptor)
    receipt = {'schema': 'd142-new-pack-composition/1', 'candidate': descriptor,
               'parent': parent, 'approved': approved, 'worker': worker,
               'image_builds': 0, 'target_starts': 0, 'model_calls': 0}
    base._put(root, home / 'composition-receipt.json', base._encoded(receipt))
    return receipt


def register(root, descriptor, *, before_path):
    """只追加准确准入行；并发登记变化、重复revision均停止，旧行原语义不动。"""
    root = Path(root).resolve()
    from product_console.security.native_candidate import profile, validate_candidate_descriptor, ROW_FIELDS
    from product_console.security.native_tool import IMAGE
    selected = profile(descriptor['revision'])
    if (set(descriptor) != ROW_FIELDS or selected.pack not in (PACK, *LEGACY) or selected.worker != WORKER
            or descriptor['rule_pack'] != selected.pack or descriptor['worker_path'] != selected.worker
            or descriptor['image_id'] != IMAGE or descriptor['admission'] != 'engineering_only'):
        raise ValueError('D142_PROFILE_NOT_APPROVED')
    _, manifest, _ = base._parent(root, descriptor)
    if (manifest['parent_composition_sha256'] != selected.parent
            or manifest['e_increment_manifest_sha256'] != selected.increment_manifest
            or manifest['e_increment_archive_sha256'] != selected.increment_archive):
        raise ValueError('D142_PROFILE_LINEAGE')
    validate_candidate_descriptor(root, descriptor, selected)
    before_path = base._path(root, Path(before_path))
    config = base._path(root, base.REGISTRY)
    raw = config.read_bytes()
    value = base._json(raw)
    if descriptor['revision'] in value['candidates']:
        raise ValueError('D142_REVISION_EXISTS')
    lock = base._path(root, 'config/.security-native-candidates.compose.lock')
    with lock.open('xb') as stream:
        stream.write(str(os.getpid()).encode('ascii'))
    try:
        if config.read_bytes() != raw:
            raise ValueError('D142_REGISTRY_RACE')
        base._put(root, Path(before_path), raw)
        value['candidates'][descriptor['revision']] = descriptor
        staged = Path(before_path).parent / 'registry.next.json'
        base._put(root, staged, base._encoded(value))
        if config.read_bytes() != raw:
            raise ValueError('D142_REGISTRY_RACE')
        os.replace(staged, config)
    finally:
        lock.unlink()
