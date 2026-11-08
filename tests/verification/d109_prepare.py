# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D109 authoring backup and immutable composition; never runs target source."""
import json
from pathlib import Path
import shutil
import sys
from hashlib import sha256

ROOT = Path(__file__).resolve().parents[2]
HOME = ROOT / 'runtime/d109/source-review-20261103-v1'


def digest(raw):
    return sha256(raw).hexdigest()


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2), encoding='utf8')


def backup():
    HOME.mkdir(parents=True, exist_ok=False)
    paths = [ROOT / n for n in ('DEVELOPMENT.md', '规划/路线.md', 'product_console/server.py',
        'product_console/__init__.py', 'frontend/package.json', 'frontend/package-lock.json',
        'frontend/src/security/FindingAssessment.jsx', 'Run-Semantic-Acceptance.cmd',
        'runtime/security/native-engine/v1/installation.json')]
    for folder in ('security_engine/rules', 'product_console/security', 'product_console/static'):
        paths.extend(p for p in (ROOT / folder).rglob('*') if p.is_file() and '__pycache__' not in p.parts)
    rows = []
    for p in sorted(set(paths)):
        raw = p.read_bytes(); name = p.relative_to(ROOT).as_posix()
        out = HOME / 'before' / name; out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(raw)
        rows.append({'path': name, 'bytes': len(raw), 'sha256': digest(raw)})
    save(HOME / 'backup-manifest.json', rows)
    old = []
    for folder in ('runtime/security/v1/tasks', 'runtime/security/native-engine/v1/compositions/candidate-r2',
                   'rules/native-source/0.1.0-rc1', 'runtime/d108/rules-platform-20261103-v1'):
        for p in sorted((ROOT / folder).rglob('*')):
            if p.is_file() and '__pycache__' not in p.parts:
                raw = p.read_bytes()
                old.append({'path': p.relative_to(ROOT).as_posix(), 'bytes': len(raw), 'sha256': digest(raw)})
    save(HOME / 'old-originals.json', old)
    print(json.dumps({'backup_files': len(rows), 'old_originals': len(old)}))


def composition(label):
    old = ROOT / 'runtime/security/native-engine/v1/compositions/candidate-r2'
    dest = old.parent / label
    dest.mkdir(exist_ok=False)
    manifest = json.loads((old / 'composition-manifest.json').read_bytes())
    for row in manifest['files']:
        raw = (old / row['path']).read_bytes()
        assert len(raw) == row['bytes'] and digest(raw) == row['sha256'], row['path']
        out = dest / row['path']; out.parent.mkdir(parents=True, exist_ok=True); out.write_bytes(raw)
    # New layer only. The accepted core and original rule data stay byte-identical.
    for folder in ('security_engine/rules', 'rules/native-source/0.1.1-rc1'):
        for p in (ROOT / folder).rglob('*'):
            if p.is_file() and '__pycache__' not in p.parts:
                out = dest / p.relative_to(ROOT); out.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(p, out)
    manifest['version'] = label
    manifest['parent_composition_sha256'] = digest((old / 'composition-manifest.json').read_bytes())
    manifest['rule_pack'] = 'native-source/0.1.1-rc1'
    manifest['files'] = [{'path': p.relative_to(dest).as_posix(), 'bytes': p.stat().st_size,
                          'sha256': digest(p.read_bytes())} for p in sorted(dest.rglob('*')) if p.is_file()]
    raw = json.dumps(manifest, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf8')
    (dest / 'composition-manifest.json').write_bytes(raw)
    value = {'path': dest.relative_to(ROOT).as_posix(), 'sha256': digest(raw), 'files': len(manifest['files'])}
    save(HOME / (label + '.json'), value); print(json.dumps(value))


if __name__ == '__main__':
    backup() if sys.argv[1] == 'backup' else composition(sys.argv[1])
