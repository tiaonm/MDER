"""冻结清理辅助修订；核心成绩继续引用rc6实际运行，不生成新原生成绩。"""
from pathlib import Path
import json
import sys

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests', 'tools/maintenance'):
    sys.path.insert(0, str(ROOT / part))
from product_console.security import contracts as c
from verification.d126.freeze import ref, put
from version_store import VersionStore


def main():
    home = ROOT / 'runtime/d133'
    parent = ROOT / 'runtime/d132/actual-binding.json'
    previous = json.loads(parent.read_bytes())
    destination = home / 'actual-binding.json'
    release = ROOT / 'releases/platform-engine-I3-0.34.0rc7/manifest.json'
    if destination.exists() or release.exists():
        raise FileExistsError('D133_BINDING_EXISTS')
    names = {row['path'] for row in previous['files']}
    names.update(path.relative_to(ROOT).as_posix() for path in
                 (ROOT / 'tests/verification/d133').glob('*.py'))
    files = [ref(ROOT / name) for name in sorted(names)]
    inputs = {row['path']: row for row in previous['inputs']}
    for path in (parent, home / 'core-readback.json', home / 'cleanup-only-plan.json',
                 home / 'cleanup-only-result.json', home / 'process-observation.json',
                 home / 'temporary-material-manifest.json', home / 'helper-native-identity.json',
                 home / 'helper-verification.json', home / 'cleanup-only.py'):
        inputs[path.relative_to(ROOT).as_posix()] = ref(path)
    # 核心通过仍归实际rc6；只读审查/清理辅助验证不冒充新的项目效果执行。
    review = json.loads((home / 'core-readback.json').read_bytes())
    for key in ('run_ref', 'native_result_ref', 'platform_result_ref'):
        row = review[key]; inputs[row['path']] = row
    vault = VersionStore(ROOT / 'runtime/maintenance/version-store')
    actual = vault.capture('platform-I3/0.34.0rc7',
        {row['path']: (ROOT / row['path']).read_bytes() for row in files},
        parent='platform-I3/0.34.0rc6')
    roles = vault.roles('platform-i3', 'platform-I3/0.34.0rc7',
                        previous['roles']['stable'], previous['roles']['rollback'])
    value = {**previous, 'version': '0.34.0rc7', 'files': files,
        'inputs': list(inputs.values()), 'version_store': actual, 'roles': roles,
        'parent_binding': ref(parent),
        'core_verified_original': review['run_ref'],
        'revision_reason': '仅修清理观察范围和诊断持久化/退出码分层；原核心38/三项目/页面成绩仍属rc6，原算法/规则/判据不改。'}
    put(destination, value); put(release, value)
    print(json.dumps({'files': len(files), 'inputs': len(inputs),
                      'sha256': c.digest(c.encoded(value))}, ensure_ascii=False))


if __name__ == '__main__':
    main()
