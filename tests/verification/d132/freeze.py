"""只冻结D盘临时盘接续层；原D129范围、算法、预期及38项身份不变。"""
from pathlib import Path
import json
import sys

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests', 'tools/maintenance'):
    sys.path.insert(0, str(ROOT / part))
from product_console.security import contracts as c
from verification.d126.freeze import ref, put
from verification.d129.budget import validate_revision_scope
from version_store import VersionStore


def main():
    home = ROOT / 'runtime/d132'
    parent = ROOT / 'runtime/d129/actual-binding.json'
    destination = home / 'actual-binding.json'
    release = ROOT / 'releases/platform-engine-I3-0.34.0rc6/manifest.json'
    if destination.exists() or release.exists():
        raise FileExistsError('D132_ALREADY_FROZEN')
    scope = validate_revision_scope(ROOT / 'runtime/d129/approved-scope.json',
                                    ROOT / 'runtime/d129/approved-oracles.json')
    previous = json.loads(parent.read_bytes())
    names = {row['path'] for row in previous['files']}
    names.update(path.relative_to(ROOT).as_posix()
                 for path in (ROOT / 'tests/verification/d132').glob('*')
                 if path.is_file() and path.suffix in ('.py', '.mjs'))
    names.add('tools/maintenance/Remove-RunScratch.ps1')
    names.add('tools/maintenance/Restore-ColdFile.ps1')
    files = [ref(ROOT / name) for name in sorted(names)]
    inputs = {row['path']: row for row in previous['inputs']}
    for path in (parent, home / 'scratch-policy.json', home / 'reuse-identity.json',
                 ROOT / 'runtime/d130/native-readback.json',
                 ROOT / 'runtime/d130/platform-readback.json',
                 ROOT / 'runtime/d131/result-readback-final.json',
                 home / 'archive-transfer-result.json',
                 ROOT / 'runtime/maintenance/cold-files/unpacked-recovery-20261031.json'):
        inputs[path.relative_to(ROOT).as_posix()] = ref(path)
    vault = VersionStore(ROOT / 'runtime/maintenance/version-store')
    actual = vault.capture('platform-I3/0.34.0rc6',
        {row['path']: (ROOT / row['path']).read_bytes() for row in files},
        parent='platform-I3/0.34.0rc5')
    roles = vault.roles('platform-i3', 'platform-I3/0.34.0rc6',
                        previous['roles']['stable'], previous['roles']['rollback'])
    value = {**previous, 'version': '0.34.0rc6', 'files': files,
        'inputs': list(inputs.values()), 'version_store': actual, 'roles': roles,
        'parent_binding': ref(parent), 'budget': scope['budget'],
        'revision_reason': '只接D盘有界临时目录与条件自动清理；原算法、scope/oracles、4GiB/5秒/累计1600均不改。'}
    put(destination, value)
    put(release, value)
    print(json.dumps({'files': len(files), 'inputs': len(inputs),
                      'sha256': c.digest(c.encoded(value))}, ensure_ascii=False))


if __name__ == '__main__':
    main()
