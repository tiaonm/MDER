"""Execute only the frozen 32 pure D107 engineering methods, never native ones."""
from pathlib import Path
import contextlib
import json
import sys

ROOT = Path(__file__).resolve().parents[2]
HOME = ROOT / 'runtime/d107/completion-repair-20261103-v1'
sys.path.insert(0, str(HOME / 'context/project'))
from verification.e2b_acceptance_v2.run_once import named_methods

approved = json.loads((HOME / 'checks.json').read_bytes())
assert len(approved['host']) == 32
out = HOME / 'engineering-03'
out.mkdir(exist_ok=False)
with (out / 'console.log').open('x', encoding='utf8') as stream:
    with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream):
        passed = named_methods(approved['host'], out)
print(json.dumps({'passed': passed, 'methods': 32}))
sys.exit(0 if passed else 1)
