"""D129薄接续：真实批准投影、累计预算不重置，执行仍沿原控制器。"""
from pathlib import Path
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests', 'tests/verification'): sys.path.insert(0, str(ROOT / part))
from verification.d127 import acceptance as previous
from verification.d129.budget import AMENDMENT, validate_revision_scope

HOME = ROOT / 'runtime/d129'
SCOPE = HOME / 'approved-scope.json'
ORACLES = HOME / 'approved-oracles.json'
BINDING = HOME / 'actual-binding.json'


def checked_scope():
    """校验真实1600范围并核原累计下界；不把历史计量改成0或挪到新HOME。"""
    scope = validate_revision_scope(SCOPE, ORACLES)
    used = previous.native.docker_count()
    if type(used) is not int or used < AMENDMENT['already_consumed']:
        raise ValueError('D129_DOCKER_HISTORY_BELOW_APPROVED_CONSUMED')
    return scope


def main():
    scope = checked_scope()
    # 只替换模块属性为独立预算副本，不update旧LIMITS，也不重置累计目录/计量器/时钟。
    with patch.multiple(previous, SCOPE=SCOPE, ORACLES=ORACLES, BINDING=BINDING,
            validate_unchanged_expectations=checked_scope), \
         patch.object(previous.native, 'LIMITS', dict(scope['budget'])), \
         patch.object(previous.platform, 'LIMITS', dict(scope['budget'])):
        return previous.main()


if __name__ == '__main__': raise SystemExit(main())
