"""另版封存D141身份；旧D140只读，唯一CMD使用掩码槽，不收raw自引用。"""
import argparse
import hashlib
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
for part in ('', 'src', 'tests', 'tests/verification', 'tools/maintenance'):
    sys.path.insert(0, str(ROOT / part))
from version_store import VersionStore
from verification.d141 import runner as r

HOME = r.HOME
VERSION_LABEL = 'platform-targeted-pipeline/0.35.0rc3'
ORIGINAL_BINDING = {'path': 'runtime/d140/actual-binding.json', 'bytes': 53630,
                    'sha256': 'f78e0cdcb9252ce231298612c899c70b618ac65d31a53c40cb98e2211a66f120'}


def references(value):
    """只收明确三字段引用，不把普通源码相对路径当成ROOT文件。"""
    if type(value) is dict:
        if set(value) == {'path', 'bytes', 'sha256'}:
            yield value
        else:
            for child in value.values():
                yield from references(child)
    elif type(value) is list:
        for child in value:
            yield from references(child)


def inventories(plan):
    parent = ROOT / 'runtime/d140/actual-binding.json'
    old = r.document(r.read_ref(ORIGINAL_BINDING))
    names = {row['path'] for row in old['files']} - {'Run-Semantic-Acceptance.cmd'}
    for directory in (ROOT / 'tests/verification/d141', ROOT / 'tools/native_i3_v3'):
        names.update(p.relative_to(ROOT).as_posix() for p in directory.glob('*')
                     if p.is_file() and p.suffix in ('.py', '.mjs'))
    # 源组件和真正部署输出一起封存；不会调用构建或偷用旧构建成绩。
    names.update(('apps/frontend/src/security/NativeTasks.jsx', 'apps/frontend/src/security/native-selection-state.mjs',
                  'src/product_console/security/native_candidate.py', 'src/product_console/security/native_tool.py',
                  'src/product_console/security/native_adapter.py', 'config/security-native-candidates.json'))
    build_path = ROOT / 'apps/frontend/build-meta.json'
    build = r.document(build_path.read_bytes())
    names.add(build_path.relative_to(ROOT).as_posix())
    for path in build['outputs']:
        destination = (ROOT / 'apps/frontend' / path).resolve()
        r.require(destination.is_relative_to(ROOT.resolve()), 'BUILD_OUTPUT_ROOT')
        names.add(destination.relative_to(ROOT.resolve()).as_posix())
    files = [r.ref(r.location(name)) for name in sorted(names)]
    inputs = {row['path']: row for row in old['inputs'] if row['path'] != 'Run-Semantic-Acceptance.cmd'}
    pending = [r.ref(parent), r.ref(HOME / 'phase-plan.json')]
    pending += list(references(plan))
    for scope_ref in plan['scopes'].values():
        pending += list(references(r.document(r.read_ref(scope_ref))))
    receipt_path = HOME / 'composition-receipt.json'
    receipt = r.document(receipt_path.read_bytes())
    pending += [r.ref(receipt_path), r.ref(HOME / 'approved-e-increment.json'), r.ref(HOME / 'approved-budget.json')]
    pending += list(references(receipt))
    descriptor = receipt['candidate']
    r.require(descriptor['revision'] == r.REVISION and descriptor['rule_pack'] == r.PACK, 'COMPOSITION_IDENTITY')
    composition = r.location(descriptor['composition_path'])
    manifest_ref = r.ref(composition / 'composition-manifest.json')
    r.require(manifest_ref['sha256'] == descriptor['composition_sha256'], 'COMPOSITION_CHANGED')
    manifest = r.document(r.read_ref(manifest_ref)); pending.append(manifest_ref)
    for row in manifest['files']:
        path = composition / row['path']
        r.require(path.resolve().is_relative_to(composition.resolve()), 'COMPOSITION_MEMBER_ROOT')
        value = {'path': path.relative_to(ROOT).as_posix(), 'bytes': row['bytes'], 'sha256': row['sha256']}
        r.read_ref(value); pending.append(value)
    for item in pending:
        r.require(item['path'] not in ('runtime/d141/actual-binding.json', 'Run-Semantic-Acceptance.cmd'), 'RAW_SELF_REFERENCE')
        r.require(item['path'] not in inputs or inputs[item['path']] == item, 'INPUT_IDENTITY_COLLISION')
        inputs[item['path']] = item
    # 旧来源/规则/失败材料的引用必须仍可核；不存在不静默跳过或按当前值重写。
    for item in inputs.values():
        r.read_ref(item)
    return old, files, [inputs[key] for key in sorted(inputs)]


def freeze_binding(launcher_masked_sha256, launcher_before_ref=None):
    r.require(type(launcher_masked_sha256) is str and re.fullmatch('[0-9a-f]{64}', launcher_masked_sha256), 'LAUNCHER_MASK_SHA')
    output = HOME / 'actual-binding.json'
    release = ROOT / 'releases/platform-engine-pipeline-0.35.0rc3/manifest.json'
    r.require(not output.exists() and not release.exists(), 'BINDING_ALREADY_EXISTS')
    plan = r.validate_plan(r.document((HOME / 'phase-plan.json').read_bytes()))
    old, files, inputs = inventories(plan)
    if launcher_before_ref is not None:
        r.read_ref(launcher_before_ref)
        r.require(launcher_before_ref['path'] != 'Run-Semantic-Acceptance.cmd', 'LAUNCHER_BACKUP_IS_ACTIVE')
        inputs.append(launcher_before_ref)
    bodies = {item['path']: r.read_ref(item) for item in files}
    vault = VersionStore(ROOT / 'runtime/maintenance/version-store')
    parent_version = old['version_store']['version']
    stored = vault.capture(VERSION_LABEL, bodies, parent=parent_version)
    roles = vault.roles('platform-i3', VERSION_LABEL, old['roles']['stable'], old['roles']['rollback'])
    value = {'schema': 'd141-targeted-regression-binding/1', 'version': r.VERSION,
             'parent_binding': r.ref(ROOT / 'runtime/d140/actual-binding.json'),
             'files': files, 'inputs': inputs, 'launcher_masked_sha256': launcher_masked_sha256,
             'launcher_before_ref': launcher_before_ref, 'version_store': stored, 'roles': roles,
             'scope': r.ref(HOME / 'phase-plan.json'), 'engine_algorithms_rules_models_changed': True,
             'source_capacity_changed': False, 'model_calls': 0, 'target_execution': False,
             'notice': '定向三预期通过后复用同字节真实执行作原8组对照；模型/目标候选与正式unknown分层。'}
    for item in files + inputs:
        r.read_ref(item)
    output.parent.mkdir(parents=True, exist_ok=True); release.parent.mkdir(parents=True, exist_ok=True)
    r.put(output, value); r.put(release, value)
    return value


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--launcher-masked-sha256', required=True)
    parser.add_argument('--launcher-before')
    args = parser.parse_args()
    before = r.ref(Path(args.launcher_before).resolve()) if args.launcher_before else None
    value = freeze_binding(args.launcher_masked_sha256, before)
    print(r.encoded({'binding': r.ref(HOME / 'actual-binding.json'),
                     'sha256': hashlib.sha256(r.encoded(value)).hexdigest()}).decode('utf-8'))


if __name__ == '__main__':
    main()
