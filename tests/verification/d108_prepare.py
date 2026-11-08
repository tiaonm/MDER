# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Materialize an immutable composition from accepted base + new rule stage."""
from pathlib import Path
import hashlib
import json
import shutil
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from engine_protocol.rules import canonical, digest


def prepare(label):
    base = ROOT / 'runtime/d107/completion-repair-20261103-v1/context/project'
    dest = ROOT / 'runtime/security/native-engine/v1/compositions' / label
    dest.mkdir(parents=True, exist_ok=False)
    # Accepted projection identity checked against the retained binding below.
    projection = json.loads((base.parent.parent / 'projection-r2.json').read_bytes())
    rows = projection.get('files', projection.get('members', []))
    if not rows: raise ValueError('BASE_MEMBERS_MISSING')
    for row in rows:
        name = row['path']
        if name.startswith('context/project/'): name = name[len('context/project/'):]
        src = base / name
        raw = src.read_bytes()
        if len(raw) != row['bytes'] or digest(raw) != row['sha256']: raise ValueError('BASE_CHANGED:' + name)
        out = dest / name
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(raw)
    for folder in ('security_engine/rules', 'engine_protocol/rules', 'rules/native-source/0.1.0-rc1'):
        for src in (ROOT / folder).rglob('*'):
            if src.is_file() and '__pycache__' not in src.parts:
                out = dest / src.relative_to(ROOT)
                out.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, out)
    files = [{'path': p.relative_to(dest).as_posix(), 'bytes': p.stat().st_size, 'sha256': digest(p.read_bytes())}
             for p in sorted(dest.rglob('*')) if p.is_file()]
    manifest = {'schema': 'native-source-composition/1', 'version': label,
        'base_binding_sha256': '042b83683c2884157236f16ff67c1b107b8d705860d422557fb388bab73116f5',
        'base_only_b2_source_manifest': 'b6ae1c37afc10825641c69d2fb431012f5e613cc2d0a4e51513bcac17c13e1dd',
        'files': files, 'source_execution': False}
    raw = canonical(manifest)
    (dest / 'composition-manifest.json').write_bytes(raw)
    result = {'path': dest.relative_to(ROOT).as_posix(), 'sha256': digest(raw), 'files': len(files)}
    print(json.dumps(result))
    return result


if __name__ == '__main__': prepare(sys.argv[1])
