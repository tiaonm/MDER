"""封存新方法与接入，旧绑定不回写；清单/blob去重，不再完整复制工程。"""
from pathlib import Path
import sys
import json

ROOT = Path(__file__).resolve().parents[3]
for part in ('', 'src', 'tests', 'tools/maintenance'):
    sys.path.insert(0, str(ROOT / part))
from product_console.security import contracts as c
from verification.d134.acquire import put, ref
from version_store import VersionStore


def main():
    home = ROOT / 'runtime/d140'
    parent = ROOT / 'runtime/d134/actual-binding.json'
    old = json.loads(parent.read_bytes())
    names = {r['path'] for r in old['files']}
    names |= {p.relative_to(ROOT).as_posix() for p in (ROOT / 'tests/verification/d140').glob('*')
              if p.is_file() and p.suffix in ('.py', '.mjs')}
    names |= {'tools/native_i3_v2/worker.py', 'tools/native_i3_v2/compose.py',
              'src/product_console/security/native_candidate.py', 'src/product_console/security/native_tool.py',
              'src/product_console/security/native_adapter.py', 'config/security-native-candidates.json',
              'apps/frontend/src/security/native-selection-state.mjs', 'src/product_console/static/security.js',
              'apps/frontend/build-meta.json'}
    # 前端构建同批输出一并封存，不能只绑定入口JS而漏掉实际部署的CSS/共享模块。
    build = json.loads((ROOT / 'apps/frontend/build-meta.json').read_bytes())
    names |= {str((ROOT / 'apps/frontend' / p).resolve().relative_to(ROOT)).replace('\\', '/')
              for p in build['outputs']}
    files = [ref(ROOT / name) for name in sorted(names)]
    receipt = json.loads((home / 'composition-receipt.json').read_bytes())
    descriptor = receipt['candidate']
    paths = [parent, home / 'evaluation-scope.json', home / 'models/evaluation-scope.json',
             home / 'preparation-result.json', home / 'candidate-install.json', home / 'approved-e-increment.json',
             home / 'composition-receipt.json', home / 'engineering-verification.json',
             home / 'approved-budget.json',
             ROOT / descriptor['composition_path'] / 'composition-manifest.json']
    paths += [p for p in (home / 'models/sources').rglob('*') if p.is_file()]
    paths += [ROOT / receipt['approved'][key]['path'] for key in ('manifest', 'archive')]
    model_scope = json.loads((home / 'models/evaluation-scope.json').read_bytes())
    paths.append(ROOT / model_scope['model_material_ref']['path'])
    inputs = {r['path']: r for r in old['inputs']}
    inputs.update({p.relative_to(ROOT).as_posix(): ref(p) for p in paths})
    vault = VersionStore(ROOT / 'runtime/maintenance/version-store')
    stored = vault.capture('platform-pipeline/0.35.0rc2',
        {r['path']: (ROOT / r['path']).read_bytes() for r in files}, parent='platform-independent/0.35.0rc1')
    roles = vault.roles('platform-i3', 'platform-pipeline/0.35.0rc2', old['roles']['stable'], old['roles']['rollback'])
    value = {**old, 'schema': 'd140-pipeline-binding/1', 'version': '0.35.0rc2',
             'parent_binding': ref(parent), 'files': files, 'inputs': list(inputs.values()),
             'scope': ref(home / 'evaluation-scope.json'), 'version_store': stored, 'roles': roles,
             'engine_algorithms_rules_models_changed': True, 'source_capacity_changed': False,
             'model_calls': 0, 'target_execution': False,
             'scope_notice': '原创模型与原预期回归分层；技术候选断言和正式unknown/准确率分开，旧规则/结果不改。'}
    put(home / 'actual-binding.json', value)
    put(ROOT / 'releases/platform-engine-pipeline-0.35.0rc2/manifest.json', value)
    print(json.dumps({'files': len(files), 'inputs': len(inputs), 'sha256': c.digest(c.encoded(value))}, ensure_ascii=False))


if __name__ == '__main__':
    main()
