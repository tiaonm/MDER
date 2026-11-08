"""I3同范围修订入口：显式新组合、原预期及原资源门；旧运行原件只读。"""
from pathlib import Path
import json
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests', 'tests/verification'):
    sys.path.insert(0, str(ROOT / part))
from verification.d126 import acceptance as controller, native, platform
from verification.d127.grading import grade_strict
from verification.d127.junit import junit
from product_console.security import contracts as c

HOME = ROOT / 'runtime/d127'
SCOPE = HOME / 'frozen-inputs.json'
ORACLES = HOME / 'grading-oracles.json'
BINDING = HOME / 'actual-binding.json'
original_signature = native.signature


def revised_signature(group, case):
    # 复用身份还包括实际新判定器/接续代码；不能把旧failed直接改字样继承通过。
    return {**original_signature(group, case), 'M_revision_methods_sha256': c.digest(c.encoded({
        name: c.digest((ROOT / name).read_bytes()) for name in (
            'tests/verification/d127/acceptance.py', 'tests/verification/d127/grading.py',
            'tests/verification/d127/junit.py', 'tests/verification/d126/platform.py')}))}


def validate_unchanged_expectations():
    """先核原冻结对象；本次只改组合和实现，不通过改标签/预期规避三项失败。"""
    scope = json.loads(SCOPE.read_bytes()); old = json.loads(native.verify_ref(scope['original_scope_ref']).read_bytes())
    for key in ('budget', 'real_sources', 'source_execution', 'model_calls', 'legacy_expected_unchanged',
                'E_manifest_ref', 'E_archive_ref', 'default_installation_ref'):
        if scope[key] != old[key]: raise ValueError('D127_ORIGINAL_SCOPE_CHANGED:' + key)
    previous_groups = {group['stratum']: group for group in old['groups']}
    if len(scope['groups']) != 2 or {group['stratum'] for group in scope['groups']} != {'compatibility', 'strict'}:
        raise ValueError('D127_ORIGINAL_STRATA_CHANGED')
    for group in scope['groups']:
        previous = previous_groups[group['stratum']]
        if group['cases'] != previous['cases']:
            raise ValueError('D127_ORIGINAL_CASES_CHANGED')
        for key in ('rule_pack', 'rule_pack_sha256', 'model_pack_sha256', 'image_id',
                    'docker_sha256', 'engineering_workspaces', 'worker_path', 'admission'):
            if group['candidate'][key] != previous['candidate'][key]:
                raise ValueError('D127_ORIGINAL_RUN_BOUNDARY_CHANGED:' + key)
    before = json.loads(native.verify_ref(scope['original_oracles_ref']).read_bytes())
    grading = json.loads(ORACLES.read_bytes())
    if {**grading, 'original_scope_sha256': before['original_scope_sha256']} != before:
        raise ValueError('D127_ORIGINAL_EXPECTATIONS_CHANGED')
    for key in ('repair_manifest_ref', 'repair_archive_ref'): native.verify_ref(scope[key])
    return scope


def main():
    # 在同一原控制器/锁/任务账本里运行；不另造容器执行器或绕过任何守卫。
    with patch.object(controller, 'BINDING', BINDING):
        controller.check_binding()
        scope = validate_unchanged_expectations()
        strict = next(group for group in scope['groups'] if group['stratum'] == 'strict')
        with patch.multiple(native, FROZEN=SCOPE, ORACLES=ORACLES,
                            grade_strict=grade_strict, signature=revised_signature), \
             patch.object(native.inherited, 'junit', junit), \
             patch.multiple(platform, SCOPE_PATH=SCOPE, ORACLES_PATH=ORACLES,
                            REVISION=strict['candidate']['revision']):
            return controller.main()


if __name__ == '__main__': raise SystemExit(main())
