"""封存独立工程评价制品；原I3成绩不转写为新资料的执行或准确率成绩。"""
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
    home = ROOT / 'runtime/d134'
    parent = ROOT / 'runtime/d133/actual-binding.json'
    previous = json.loads(parent.read_bytes())
    names = {row['path'] for row in previous['files']}
    names |= {p.relative_to(ROOT).as_posix() for p in (ROOT / 'tests/verification/d134').glob('*.py')}
    names |= {'src/product_console/security/engine_evaluation_library.py',
              'config/security-engine-evaluation-library.json'}
    files = [ref(ROOT / name) for name in sorted(names)]
    inputs = {row['path']: row for row in previous['inputs']}
    paths = [parent, home / 'evaluation-scope.json', home / 'candidate-install.json',
             home / 'method-before-new-sources.json', home / 'preparation-result.json',
             home / 'prior-use-screen.json', home / 'public-library-check.json',
             home / 'acquisition-r1/result.json', home / 'engineering-verification.json']
    paths += [p for p in (home / 'holdout-private').rglob('*') if p.is_file()]
    for path in paths:
        inputs[path.relative_to(ROOT).as_posix()] = ref(path)
    vault = VersionStore(ROOT / 'runtime/maintenance/version-store')
    stored = vault.capture('platform-independent/0.35.0rc1',
        {row['path']: (ROOT / row['path']).read_bytes() for row in files}, parent='platform-I3/0.34.0rc7')
    roles = vault.roles('platform-i3', 'platform-independent/0.35.0rc1',
                        previous['roles']['stable'], previous['roles']['rollback'])
    value = {'schema': 'd134-independent-binding/1', 'version': '0.35.0rc1',
             'parent_binding': ref(parent), 'scope': ref(home / 'evaluation-scope.json'),
             'files': files, 'inputs': list(inputs.values()), 'version_store': stored, 'roles': roles,
             'engine_algorithms_rules_models_changed': False, 'platform_source_import': False,
             'source_capacity_changed': False, 'target_execution': False, 'model_calls': 0,
             'scope_notice': '独立原生工程评价，不伪造平台注册或可信独立审核；新资料真实效果待原件，旧I3通过只属原绑定。'}
    put(home / 'actual-binding.json', value)
    put(ROOT / 'releases/platform-engine-independent-0.35.0rc1/manifest.json', value)
    print(json.dumps({'files': len(files), 'inputs': len(inputs),
                      'sha256': c.digest(c.encoded(value))}, ensure_ascii=False))


if __name__ == '__main__':
    main()
