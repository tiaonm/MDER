"""只读取准确父、旧冻结范围及已披露D145原件，独占写本轮前像记录。"""
from pathlib import Path
from hashlib import sha256
import json

ROOT = Path(__file__).resolve().parents[3]
PARENT = ROOT / 'runtime/security/native-engine/v1/compositions/d145-primary-r1'
manifest = PARENT / 'composition-manifest.json'
assert sha256(manifest.read_bytes()).hexdigest() == '5124ef75abb73ab646b007a4a27523060a7124ce880ed8f62ce61ff50c6e401c'
body = json.loads(manifest.read_bytes())
rows = {}


def capture(path):
    raw = path.read_bytes()
    row = {'path': path.relative_to(ROOT).as_posix(), 'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}
    rows[row['path']] = row
    return row


capture(manifest)
for entry in body['files']:
    row = capture(PARENT / entry['path'])
    assert (row['bytes'], row['sha256']) == (entry['bytes'], entry['sha256']), entry['path']
for directory in ('src/security_engine', 'engine_revisions/e0016_i3_0_2_4_rc1',
                  'tests/verification/e0016_semantics', '交付文档/引擎窗口/E0016_真实入口与跨文件修订'):
    for path in sorted((ROOT / directory).rglob('*')):
        if path.is_file() and '__pycache__' not in path.parts:
            capture(path)
for name in ('交付文档/引擎窗口/M_D146_E0017_Python剩余五项修复任务.md',
             'runtime/d145/run-20261107-192613-615005/result.json',
             'runtime/d145/targeted/evaluation-scope.json',
             'runtime/d145/run-20261107-192613-615005/targeted/effect-comparison.json',
             'runtime/d145/config-evidence/approval.json',
             'runtime/d145/config-evidence/dsvpwa/attacks.xml'):
    capture(ROOT / name)
for project in ('dsvpwa', 'nodebazaar'):
    for name in ('raw.json', 'normalized.json', 'project-analysis.json', 'stderr.log'):
        capture(ROOT / 'runtime/d145/run-native-targeted-48cbbdbcea/projects' / project / name)
with (Path(__file__).parent / 'readonly-baseline.json').open('x', encoding='utf-8') as handle:
    json.dump({'schema': 'e0017-readonly-preimages/1', 'root': ROOT.as_posix(),
               'parent_sha256': sha256(manifest.read_bytes()).hexdigest(),
               'files': sorted(rows.values(), key=lambda row: row['path'])}, handle, ensure_ascii=False, indent=2)
print(json.dumps({'baseline_files': len(rows), 'parent_members': len(body['files'])}))
