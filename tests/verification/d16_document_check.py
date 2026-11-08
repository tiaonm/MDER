# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
# 具名D16链接／源码字节核对入口；顶层即执行并写新记录，本轮不导入或运行。
"""Check saved D16 links and final runtime bytes; no service or target actions."""
import ast
from hashlib import sha256
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
paths = ['product_console/project_environments.py', 'product_console/server.py',
    'verification/d16_release.py', 'verification/d16_acceptance.py',
    'verification/d16_lifecycle.py', 'verification/d16_environment_checks.py']
# 只做AST静态语法读取，不把解析成功当运行验收。
for name in paths:
    ast.parse((ROOT / name).read_bytes())
missing = []
for name in ['实施记录/D16_验收记录.md', '实施记录/D16_交接.md']:
    source = ROOT / name
    for target in re.findall(r'\]\(([^)]+)\)', source.read_text(encoding='utf-8')):
        if not target.startswith(('http:', 'https:', '#')) and not (source.parent / target).exists():
            missing.append(target)
# 该历史基线只对应当时工作字节；源码现已变化不能覆盖基线后宣称仍匹配。
baseline = json.loads((ROOT / 'runtime/d16/baselines/product-console-0.8.0rc2.json').read_bytes())
matches = all(sha256((ROOT / name).read_bytes()).hexdigest() == digest for name, digest in baseline['files'].items())
lines = len((ROOT / 'DEVELOPMENT.md').read_text(encoding='utf-8').splitlines())
result = {'syntax_files': len(paths), 'document_links_missing': missing,
    'development_lines': lines, 'runtime_matches_final_baseline': matches,
    'passed': not missing and matches and lines <= 60,
    'prior_attempt': 'An inline command had a Python syntax error before checks ran; original tool receipt retained.'}
# 结果独占新建，已有同名历史记录时失败，不覆盖原件。
destination = ROOT / 'runtime/d16/acceptance/final-document-check.json'
with destination.open('x', encoding='utf-8') as output:
    json.dump(result, output, ensure_ascii=False, indent=2)
    output.write('\n')
print(json.dumps(result, ensure_ascii=False))
raise SystemExit(0 if result['passed'] else 1)
