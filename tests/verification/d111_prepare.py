# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D111 source preservation and immutable rule composition; no target execution."""
from pathlib import Path
from hashlib import sha256
import json
import shutil
import sys

ROOT = Path(__file__).resolve().parents[2]
HOME = ROOT / 'runtime/d111/nosql-template-20261103-v1'


def ref(path):
    raw = path.read_bytes()
    return {'path': path.relative_to(ROOT).as_posix(), 'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf8') as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)


def backup():
    HOME.mkdir(parents=True, exist_ok=False)
    paths = [ROOT / n for n in ('DEVELOPMENT.md', '规划/路线.md', 'Run-Semantic-Acceptance.cmd',
             'product_console/__init__.py', 'runtime/security/native-engine/v1/installation.json')]
    for folder in ('security_engine/rules', 'product_console/security'):
        paths.extend(p for p in (ROOT / folder).rglob('*') if p.is_file() and '__pycache__' not in p.parts)
    for p in paths:
        dest = HOME / 'before' / p.relative_to(ROOT)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(p, dest)
    save(HOME / 'backup-manifest.json', [ref(p) for p in sorted(set(paths))])
    originals = []
    for folder in ('runtime/d109', 'runtime/d110', 'runtime/security/v1/tasks',
                   'runtime/security/native-engine/v1/compositions', 'runtime/security/native-engine/v1/acceptances',
                   'rules/native-source/0.1.0-rc1', 'rules/native-source/0.1.1-rc1', 'rules/native-source/0.1.2-rc2'):
        originals.extend(ref(p) for p in sorted((ROOT / folder).rglob('*'))
                         if p.is_file() and '__pycache__' not in p.parts and p.suffix != '.lock')
    save(HOME / 'old-originals.json', originals)
    print(json.dumps({'backups': len(paths), 'old_originals': len(originals)}))


def composition(label):
    old = ROOT / 'runtime/security/native-engine/v1/compositions/d110-candidate-r2'
    dest = old.parent / label
    dest.mkdir(exist_ok=False)
    doc = json.loads((old / 'composition-manifest.json').read_bytes())
    for row in doc['files']:
        raw = (old / row['path']).read_bytes()
        assert len(raw) == row['bytes'] and sha256(raw).hexdigest() == row['sha256'], row['path']
        p = dest / row['path']; p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(raw)
    for folder in ('security_engine/rules', 'rules/native-source/0.1.3-rc1', 'rules/native-source/0.1.3-rc2', 'rules/native-source/0.1.3-rc3'):
        for path in (ROOT / folder).rglob('*'):
            if path.is_file() and '__pycache__' not in path.parts:
                p = dest / path.relative_to(ROOT); p.parent.mkdir(parents=True, exist_ok=True); shutil.copyfile(path, p)
    doc.update({'version': label, 'rule_pack': 'native-source/0.1.3-rc3',
                'parent_composition_sha256': sha256((old / 'composition-manifest.json').read_bytes()).hexdigest()})
    doc['files'] = [{'path': p.relative_to(dest).as_posix(), 'bytes': p.stat().st_size,
                     'sha256': sha256(p.read_bytes()).hexdigest()} for p in sorted(dest.rglob('*')) if p.is_file()]
    raw = json.dumps(doc, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf8')
    (dest / 'composition-manifest.json').write_bytes(raw)
    save(HOME / (label + '.json'), {'path': dest.relative_to(ROOT).as_posix(), 'sha256': sha256(raw).hexdigest(), 'files': len(doc['files'])})
    print(label, sha256(raw).hexdigest())


if __name__ == '__main__':
    backup() if sys.argv[1] == 'backup' else composition(sys.argv[1])
