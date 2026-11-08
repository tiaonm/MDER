"""封存I3派发责任修订；只新增rc2清单，不覆盖rc1或原生规则/预期。"""
from pathlib import Path
import json
import sys

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests', 'tests/verification', 'tools/maintenance'):
    sys.path.insert(0, str(ROOT / part))
from verification.d126.freeze import ref, put
from product_console.security import contracts as c
from version_store import VersionStore


def main():
    before_path = ROOT / 'runtime/d126/actual-binding.json'
    before = json.loads(before_path.read_bytes())
    # 上一版完整增量已经在CAS中；新制品只增加本次作者文件和变更字节。
    names = {row['path'] for row in before['files']}
    names.update(p.relative_to(ROOT).as_posix() for p in (ROOT / 'tests/verification/d126').glob('*')
                 if p.is_file() and p.suffix in ('.py', '.mjs'))
    files = [ref(ROOT / name) for name in sorted(names)]
    vault = VersionStore(ROOT / 'runtime/maintenance/version-store')
    manifest = vault.capture('platform-I3/0.34.0rc2',
        {row['path']: (ROOT / row['path']).read_bytes() for row in files}, parent='platform-I3/0.34.0rc1')
    roles = vault.roles('platform-i3', 'platform-I3/0.34.0rc2', None, 'platform-I3/before-D126')
    value = {**before, 'version': '0.34.0rc2', 'files': files, 'version_store': manifest, 'roles': roles,
             'parent_binding': ref(before_path),
             'revision_reason': '派发前登记准确幂等task_id；丢失响应仍核原任务及其清理与CLI计量。'}
    put(ROOT / 'runtime/d126/actual-binding-r2.json', value)
    put(ROOT / 'releases/platform-engine-I3-0.34.0rc2/manifest.json', value)
    print(json.dumps({'files': len(files), 'version': value['version'],
        'binding_sha256': c.digest(c.encoded(value)), 'native_not_yet_run': True}, ensure_ascii=False))


if __name__ == '__main__': main()
