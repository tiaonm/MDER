"""登记本轮M增量与去重版本；不复制工程或改写旧发布、旧结果。"""
from pathlib import Path
import json
import sys

ROOT = Path(__file__).resolve().parents[3]
for name in ('src', 'tools/maintenance'):
    sys.path.insert(0, str(ROOT / name))
from product_console.security import contracts as c
from version_store import VersionStore


def put(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = c.encoded(value)
    with path.open('xb') as stream: stream.write(raw)
    return {'path': path.relative_to(ROOT).as_posix(), 'bytes': len(raw), 'sha256': c.digest(raw)}


def main():
    before = {
        'src/product_console/security/engine_integration_routes.py': 'runtime/d125/backups/m/engine_integration_routes.py',
        'apps/frontend/src/security/EngineIntegration.jsx': 'runtime/d125/backups/ui/EngineIntegration.jsx',
        'apps/frontend/src/security/security.css': 'runtime/d125/backups/m/security.css',
        'apps/frontend/build-meta.json': 'runtime/d125/backups/m/apps/frontend/build-meta.json',
        'pyproject.toml': 'runtime/d125/backups/m/pyproject.toml',
        'src/product_console/__init__.py': 'runtime/d125/backups/m/src/product_console/__init__.py',
        **{'src/product_console/static/' + name: 'runtime/d125/backups/m/static/' + name for name in
           ('materials.js', 'materials.css', 'materials.js.LEGAL.txt', 'security.js', 'security.css', 'security.js.LEGAL.txt')}}
    names = set(before) | {'src/product_console/security/engine_evaluation_records.py',
        'src/product_console/security/engine_evaluation_run.py', 'apps/frontend/src/security/EngineRunEvaluation.jsx',
        'apps/frontend/src/security/engine-run-evaluation-state.mjs'}
    names.update(p.relative_to(ROOT).as_posix() for p in (ROOT / 'tests/verification/d125').glob('*')
                 if p.is_file() and p.suffix in ('.py', '.mjs'))
    files = {name: (ROOT / name).read_bytes() for name in sorted(names)}
    vault = VersionStore(ROOT / 'runtime/maintenance/version-store')
    vault.capture('platform-run-evaluation/before-D125', {name: (ROOT / source).read_bytes() for name, source in before.items()})
    current = vault.capture('platform-run-evaluation/0.33.0rc1', files, parent='platform-run-evaluation/before-D125')
    roles = vault.roles('platform-run-evaluation', 'platform-run-evaluation/0.33.0rc1', None,
                        'platform-run-evaluation/before-D125')
    parent = ROOT / 'releases/platform-engine-source-0.32.0rc1-verifier2/manifest.json'
    manifest = {'schema': 'platform-engine-run-evaluation-delta/1', 'version': '0.33.0rc1',
        'parent': {'path': parent.relative_to(ROOT).as_posix(), 'sha256': c.digest(parent.read_bytes())},
        'files': [{'path': name, 'bytes': len(raw), 'sha256': c.digest(raw)} for name, raw in files.items()],
        'version_store': current, 'roles': roles, 'engine_algorithms_changed_by_M': False,
        'new_native_execution': False, 'target_execution': False, 'model_calls': 0,
        'scope': '真实已完成源码任务与登记预期的逐例对照；本清单不是独立效果或生产准入证明。'}
    ref = put(ROOT / 'releases/platform-engine-evaluation-0.33.0rc1/manifest.json', manifest)
    put(ROOT / 'runtime/d125/actual-binding.json', ref)
    print(json.dumps(ref, ensure_ascii=False))


if __name__ == '__main__': main()
