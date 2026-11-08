# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
# D17历史链接、基线和当次生成器身份核对源码；顶层有落盘副作用，本轮不运行。
"""Check D17 saved links, runtime bytes and tested generator identity."""
import ast
from hashlib import sha256
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
paths = ['product_console/project_planning.py', 'product_console/server.py',
    'verification/d17_release.py', 'verification/d17_lifecycle.py',
    'verification/d17_acceptance.py', 'verification/d17_planning_checks.py',
    'verification/d17_document_check.py']
# 语法可解析只证明当前文本形状，不等于这些入口已实际执行通过。
for name in paths:
    ast.parse((ROOT / name).read_bytes())
missing = []
for name in ['实施记录/D17_实施范围.md', '实施记录/D17_验收记录.md', '实施记录/D17_交接.md']:
    source = ROOT / name
    for target in re.findall(r'\]\(([^)]+)\)', source.read_text(encoding='utf-8')):
        if not target.startswith(('http:', 'https:', '#')) and not (source.parent / target).exists():
            missing.append(target)
baseline = json.loads((ROOT / 'runtime/d17/baselines/product-console-0.9.0rc1.json').read_bytes())
matches = all(sha256((ROOT / name).read_bytes()).hexdigest() == digest for name, digest in baseline['files'].items())
checks = json.loads((ROOT / 'runtime/d17/checks/20261026T174249Z-de94d441/result.json').read_bytes())
# 旧通过只属于其前后同一源码字节，不自动转移到当前注释后的源身份。
checked = baseline['files']['product_console/project_planning.py'] == checks['product_sha256_after'] == checks['product_sha256_before']
lines = len((ROOT / 'DEVELOPMENT.md').read_text(encoding='utf-8').splitlines())
value = {'syntax_files': len(paths), 'document_links_missing': missing, 'development_lines': lines,
    'runtime_matches_final_baseline': matches, 'planning_engine_matches_checked_source': checked,
    'passed': not missing and matches and checked and lines <= 60}
# 保持只增写记录，不修改旧检查、产品版本或冻结基线。
with (ROOT / 'runtime/d17/acceptance/final-document-check.json').open('x', encoding='utf-8') as output:
    json.dump(value, output, ensure_ascii=False, indent=2)
    output.write('\n')
print(json.dumps(value, ensure_ascii=False))
raise SystemExit(0 if value['passed'] else 1)
