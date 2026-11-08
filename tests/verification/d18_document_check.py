# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
# D18历史运行字节与证据导航的最终核对源码；本轮不执行其顶层检查或落盘。
"""Read-only final D18 source, evidence-navigation and frozen-byte check."""
import ast
from hashlib import sha256
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
paths = ['product_console/imported_tests.py', 'product_console/imported_test_runtime.py',
    'tools/d18_imported_tests/worker.py', 'product_console/server.py', 'product_console/__main__.py',
    'verification/d18_release.py', 'verification/d18_lifecycle.py', 'verification/d18_acceptance.py',
    'verification/d18_imported_checks.py', 'verification/d18_document_check.py']
# 逐份解析含管理器／runtime／worker的实际源码，但不导入这些模块或启动目标。
for name in paths:
    ast.parse((ROOT / name).read_bytes())
missing = []
for name in ['实施记录/D18_实施范围.md', '实施记录/D18_验收记录.md', '实施记录/D18_交接.md']:
    source = ROOT / name
    for target in re.findall(r'\]\(([^)]+)\)', source.read_text(encoding='utf-8')):
        if not target.startswith(('http:', 'https:', '#')) and not (source.parent / target).exists():
            missing.append(target)
baseline = json.loads((ROOT / 'runtime/d18/baselines/product-console-0.10.0rc1.json').read_bytes())
matches = all(sha256((ROOT / name).read_bytes()).hexdigest() == digest for name,digest in baseline['files'].items())
checks = json.loads((ROOT / 'runtime/d18/checks/20261026T182054Z-1df6b241/result.json').read_bytes())
# 每份被验源码须与当次前后摘要及冻结基线闭合，不能只比较版本号。
checked = all(baseline['files'][name] == before == checks['product_sha256_after'][name]
    for name,before in checks['product_sha256_before'].items())
lines = len((ROOT / 'DEVELOPMENT.md').read_text(encoding='utf-8').splitlines())
value = {'syntax_files':len(paths),'document_links_missing':missing,'development_lines':lines,
    'runtime_matches_complete_final_baseline':matches,'engine_matches_checked_source':checked,
    'passed':not missing and matches and checked and lines <= 60}
# 独占新文件保留历史核对事实；当前源码变动不回写旧成绩或基线。
with (ROOT / 'runtime/d18/acceptance/final-document-check.json').open('x',encoding='utf-8') as output:
    json.dump(value,output,ensure_ascii=False,indent=2)
    output.write('\n')
print(json.dumps(value,ensure_ascii=False))
raise SystemExit(0 if value['passed'] else 1)
