"""组合修订与具名预算批准分层保存：不回写原1200范围或组合回执。"""
from copy import deepcopy
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests', 'tests/verification'):
    sys.path.insert(0, str(ROOT / part))
from product_console.security import contracts as c
from product_console.security.adapters.osv import strict_json
from verification.d126.native import ref, put
from verification.d129.budget import AMENDMENT, same, validate_revision_scope


def project_budget(home):
    """先核批准原字节；预算另作投影，源组合、规则、模型和原预期保持原件。"""
    home = Path(home)
    scope_path, oracle_path = home / 'frozen-inputs.json', home / 'grading-oracles.json'
    amendment_path = home / 'budget-amendment.json'
    scope, oracle = strict_json(scope_path.read_bytes()), strict_json(oracle_path.read_bytes())
    if not same(strict_json(amendment_path.read_bytes()), AMENDMENT):
        raise ValueError('D129_BUDGET_APPROVAL_CHANGED')
    if oracle['original_scope_sha256'] != ref(scope_path)['sha256']:
        raise ValueError('D129_COMPOSITION_ORACLE_BINDING')
    previous = scope['budget']['docker_commands_maximum']
    if type(previous) is not int or previous != AMENDMENT['previous_maximum']:
        raise ValueError('D129_COMPOSITION_BUDGET_CHANGED')
    approved, grading = deepcopy(scope), deepcopy(oracle)
    approved['budget']['docker_commands_maximum'] = AMENDMENT['new_maximum']
    approved['budget_amendment_ref'] = ref(amendment_path)
    approved_path, grading_path = home / 'approved-scope.json', home / 'approved-oracles.json'
    # xb语义由既有put保持；重入不能覆盖旧批准或失败原件。
    put(approved_path, approved)
    grading['original_scope_sha256'] = c.digest(c.encoded(approved))
    put(grading_path, grading)
    validate_revision_scope(approved_path, grading_path)
    return {'scope': ref(approved_path), 'oracles': ref(grading_path),
            'amendment': ref(amendment_path), 'consumed_not_reset': AMENDMENT['already_consumed']}


if __name__ == '__main__':
    print(c.encoded(project_budget(ROOT / 'runtime/d129')).decode('utf8'))
