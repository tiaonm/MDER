"""I3接入的M实际制品与执行绑定；旧版去重保留，不复制整工程或修改旧清单。"""
from pathlib import Path
import json
import sys

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tools/maintenance'): sys.path.insert(0, str(ROOT / part))
from product_console.security import contracts as c
from version_store import VersionStore


def ref(path):
    raw = path.read_bytes()
    return {'path': path.relative_to(ROOT).as_posix(), 'bytes': len(raw), 'sha256': c.digest(raw)}


def put(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream: stream.write(c.encoded(value))


def main():
    names = {'pyproject.toml', 'src/product_console/__init__.py', 'Run-Semantic-Acceptance.cmd',
        'config/security-native-candidates.json', 'tools/native_i3_v1/worker.py',
        'src/product_console/security/routes.py', 'apps/frontend/build-meta.json',
        'apps/frontend/src/security/NativeTasks.jsx', 'apps/frontend/src/security/native-selection-state.mjs',
        'src/product_console/static/security.js', 'src/product_console/static/security.css',
        'src/product_console/static/security.js.LEGAL.txt'}
    names.update('src/product_console/security/' + name + '.py' for name in
        ('native_tool', 'native_candidate', 'native_adapter', 'native_container', 'native_tasks'))
    names.update(p.relative_to(ROOT).as_posix() for p in (ROOT / 'tests/verification/d126').glob('*')
                 if p.is_file() and p.suffix in ('.py', '.mjs'))
    files = [ref(ROOT / name) for name in sorted(names)]
    scope_path = ROOT / 'runtime/d126/frozen-inputs.json'; scope = json.loads(scope_path.read_bytes())
    inputs = {row['path']: row for row in [ref(scope_path), ref(ROOT / 'runtime/d126/grading-oracles.json'),
        ref(ROOT / 'runtime/d126/scope-review.json'), ref(ROOT / 'releases/platform-engine-evaluation-0.33.0rc1/manifest.json')]}
    for group in scope['groups']:
        for path in (group['candidate']['composition_path'] + '/composition-manifest.json', group['material']['path']):
            inputs[path] = ref(ROOT / path)
    for key in ('E_manifest_ref', 'E_archive_ref', 'default_installation_ref'):
        inputs[scope[key]['path']] = scope[key]
    # 原文件的前像已经分角色保存，封存为小型回退组件；不把历史原运行成绩转给当前代码。
    originals = {}
    for base in ('backend', 'frontend'):
        directory = ROOT / 'runtime/d126/before' / base
        for path in directory.rglob('*'):
            if not path.is_file(): continue
            relative = path.relative_to(directory).as_posix()
            if base == 'backend' and '/' not in relative: relative = 'src/product_console/security/' + relative
            if base == 'frontend' and '/' not in relative: relative = 'apps/frontend/src/security/' + relative
            originals[relative] = path.read_bytes()
    for name in ('pyproject.toml', 'src/product_console/__init__.py', 'Run-Semantic-Acceptance.cmd',
                 'config/security-native-candidates.json', 'src/product_console/security/routes.py'):
        originals[name] = (ROOT / 'runtime/d126/before/root' / name).read_bytes()
    for path in (ROOT / 'runtime/d126/before/root/static').glob('*'):
        if path.is_file(): originals['src/product_console/static/' + path.name] = path.read_bytes()
    originals['apps/frontend/build-meta.json'] = (ROOT / 'runtime/d126/before/root/build-meta.json').read_bytes()
    vault = VersionStore(ROOT / 'runtime/maintenance/version-store')
    vault.capture('platform-I3/before-D126', originals)
    manifest = vault.capture('platform-I3/0.34.0rc1', {row['path']: (ROOT / row['path']).read_bytes() for row in files},
                             parent='platform-I3/before-D126')
    roles = vault.roles('platform-i3', 'platform-I3/0.34.0rc1', None, 'platform-I3/before-D126')
    value = {'schema': 'd126-I3-delivery-binding/1', 'version': '0.34.0rc1', 'files': files,
        'inputs': list(inputs.values()), 'budget': scope['budget'], 'version_store': manifest, 'roles': roles,
        'native_strata': {'old_pack_compatibility': 15, 'new_strict_pack': 23}, 'real_projects': 3,
        'source_execution': False, 'model_calls': 0, 'production_admission': False}
    put(ROOT / 'runtime/d126/actual-binding.json', value)
    put(ROOT / 'releases/platform-engine-I3-0.34.0rc1/manifest.json', value)
    print(json.dumps({'files': len(files), 'inputs': len(inputs),
        'binding_sha256': c.digest(c.encoded(value)), 'native_not_yet_run': True}, ensure_ascii=False))


if __name__ == '__main__': main()
