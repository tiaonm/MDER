"""冻结 D129 的实际 M 制品和批准范围；不改写旧包、旧成绩或失败原件。"""
from pathlib import Path
import json
import sys


ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tools/maintenance', 'tests'):
    sys.path.insert(0, str(ROOT / part))
from product_console.security import contracts as c
from verification.d126.freeze import ref, put
from verification.d129.budget import validate_revision_scope
from version_store import VersionStore


def main():
    home = ROOT / 'runtime/d129'
    parent = ROOT / 'runtime/d128/actual-binding.json'
    destination = home / 'actual-binding.json'
    release = ROOT / 'releases/platform-engine-I3-0.34.0rc5/manifest.json'
    # 在版本库写入前拒绝重复交付，避免覆盖已有绑定或留下半次重复发布。
    if destination.exists() or release.exists():
        raise FileExistsError('D129_ACTUAL_BINDING_ALREADY_EXISTS')

    previous = json.loads(parent.read_bytes())
    approved_path = home / 'approved-scope.json'
    approved_oracles = home / 'approved-oracles.json'
    # 真正执行额度来自已批准 scope；组合器的原 1200 计量材料保持原字节。
    scope = validate_revision_scope(approved_path, approved_oracles)
    frozen_path = home / 'frozen-inputs.json'
    frozen = json.loads(frozen_path.read_bytes())

    # 运行文件沿父版全集重新取当前大小和摘要，不能沿用旧工作文件的 SHA。
    names = {row['path'] for row in previous['files']}
    names.update(path.relative_to(ROOT).as_posix()
                 for path in (ROOT / 'tests/verification/d129').rglob('*')
                 if path.is_file() and path.suffix in ('.py', '.mjs'))
    files = [ref(ROOT / name) for name in sorted(names)]
    # 历史输入保留原身份；只对本轮新增引用取件并核对实际字节。
    inputs = {row['path']: row for row in previous['inputs']}

    def add(path, expected=None):
        actual = ref(path)
        if expected is not None and c.encoded(actual) != c.encoded(expected):
            raise ValueError('D129_INPUT_IDENTITY_CHANGED:' + actual['path'])
        inputs[actual['path']] = actual
        return actual

    for path in (parent, home / 'repair-inputs.json', frozen_path,
                 home / 'grading-oracles.json', approved_path, approved_oracles,
                 home / 'budget-amendment.json', home / 'composition-receipt.json',
                 home / 'readonly-review-final.json'):
        add(path)

    # 两组 scope 均纳入引用；批准范围与组合器材料的包/资料身份必须一致。
    frozen_groups = {group['stratum']: group for group in frozen['groups']}
    for group in scope['groups']:
        original = frozen_groups[group['stratum']]
        for key in ('candidate', 'material'):
            if c.encoded(group[key]) != c.encoded(original[key]):
                raise ValueError('D129_APPROVED_COMPOSITION_CHANGED:' + group['stratum'])
    for document in (frozen, scope):
        for key in ('repair_manifest_ref', 'repair_archive_ref'):
            add(ROOT / document[key]['path'], document[key])
        for group in document['groups']:
            add(ROOT / group['candidate']['composition_path'] / 'composition-manifest.json')
            add(ROOT / group['material']['path'], group['material'])
    # 额度批准原件也必须与 approved-scope 中的引用一致，不能只相信文件名。
    add(ROOT / scope['budget_amendment_ref']['path'], scope['budget_amendment_ref'])

    # rc4 通过/失败均为旧原件：从最终只读复核记录取准确 run，再绑定其两层结果。
    review = json.loads((home / 'readonly-review-final.json').read_bytes())
    run_ref = review['run_ref']
    add(ROOT / run_ref['path'], run_ref)
    original_run = json.loads((ROOT / run_ref['path']).read_bytes())
    for step in original_run['steps']:
        result_ref = step['result']
        add(ROOT / result_ref['path'], result_ref)

    vault = VersionStore(ROOT / 'runtime/maintenance/version-store')
    actual = vault.capture(
        'platform-I3/0.34.0rc5',
        {row['path']: (ROOT / row['path']).read_bytes() for row in files},
        parent='platform-I3/0.34.0rc4')
    # 当前版前进，稳定版与必要回退点沿用父版，不把本轮作者交付冒充验收通过。
    previous_roles = previous['roles']
    roles = vault.roles('platform-i3', 'platform-I3/0.34.0rc5',
                        previous_roles['stable'], previous_roles['rollback'])
    value = {
        **previous, 'version': '0.34.0rc5', 'files': files,
        'inputs': list(inputs.values()), 'budget': scope['budget'],
        'version_store': actual, 'roles': roles, 'parent_binding': ref(parent),
        'revision_reason': 'E0012 条件模块上下文与精确路径来源修订；M 保留 rc4 实际失败、原预期和批准累计预算，仍待同范围真实复验。',
    }
    put(destination, value)
    put(release, value)
    print(json.dumps({'files': len(files), 'inputs': len(inputs),
                      'sha256': c.digest(c.encoded(value)),
                      'new_native_runs': 0, 'new_tests_run': 0}, ensure_ascii=False))


if __name__ == '__main__':
    main()
