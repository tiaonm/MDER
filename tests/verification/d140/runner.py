"""新方法的回归协调层：复用原有监督器，不改D134冻结运行或资源判据。"""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
HOME = ROOT / 'runtime/d140'
REVISION = 'e0013-i3'
VERSION = '0.35.0rc2'
# 新作者/用例/回归任务独立计量；D134原20条原账只读、不归零或借用余量。
BUDGET = {'docker_commands_maximum': 120, 'cleanup_reserve': 40,
          'wall_seconds_maximum': 7200, 'host_minimum_bytes': 4294967296,
          'C_reserve_bytes': 2147483648, 'D_reserve_bytes': 2147483648,
          'file_deadline_ms': 5000}


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False).encode('utf-8')


def sha(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for body in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(body)
    return digest.hexdigest()


def core(scope_path, *, deadline=None):
    """按旧绑定核原监督器，再用独立模块实例绑定本轮HOME/方法/精确scope。"""
    binding_path = ROOT / 'runtime/d134/actual-binding.json'
    if sha(binding_path) != '3a095f0fcbaa8eaadf752681ec607dffb1f02da34e0ae2b7cb3ff062f8800001':
        raise ValueError('D140_ORIGINAL_BINDING_CHANGED')
    binding = json.loads(binding_path.read_bytes())
    original = ROOT / 'tests/verification/d134/runner.py'
    identity = next(r for r in binding['files'] if r['path'] == original.relative_to(ROOT).as_posix())
    if sha(original) != identity['sha256'] or original.stat().st_size != identity['bytes']:
        raise ValueError('D140_ORIGINAL_SUPERVISOR_CHANGED')
    path = Path(scope_path).resolve()
    if path.parent not in (HOME, HOME / 'models') or path.name != 'evaluation-scope.json':
        raise ValueError('D140_SCOPE_LOCATION')
    scope = json.loads(path.read_bytes())
    frozen_scope_bytes = encoded(scope)
    frozen_scope_sha256 = hashlib.sha256(frozen_scope_bytes).hexdigest()
    spec = importlib.util.spec_from_file_location('_d140_original_supervisor', original)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.HOME, module.REVISION, module.BUDGET = path.parent, REVISION, BUDGET
    module.docker_count = count  # 两层共用本轮累计账，不把模型运行另开零计数器。
    if deadline is not None:
        parent_meter = module.Meter

        class BatchMeter(parent_meter):
            def __init__(self, value):
                super().__init__(value)
                self.deadline = min(self.deadline, deadline)

        module.Meter = BatchMeter
    original_validator = module.validate_scope
    original_signature = module.project_signature

    def validate(value):
        # 精确冻结范围先行；旧协议结构检查仍执行，不用宽松dict绕过输入契约。
        if encoded(value) != frozen_scope_bytes or encoded(value.get('budget')) != encoded(BUDGET):
            raise ValueError('D140_SCOPE_CHANGED')
        original_validator(value)
        if value.get('data_use') not in ('development_regression', 'independent_engine_models'):
            raise ValueError('D140_DATA_USE')
        return value

    def signature(project, value, install):
        return {**original_signature(project, value, install),
                'coordinator_sha256': sha(Path(__file__)),
                'approved_scope_sha256': frozen_scope_sha256}

    module.validate_scope = validate
    module.project_signature = signature
    return module, scope


def count():
    return len({p for p in HOME.rglob('*.intent.json') if p.parent.name == 'management'})


def released():
    """全批次资源事实回读；异常/孤立意图不能因本次零派发被all([])释放。"""
    from verification.d126 import native
    from product_console.security import task_records
    native.assert_native_resources_released()
    if task_records.has_retained_responsibility(ROOT):
        return False
    module, _ = core(HOME / 'evaluation-scope.json')
    known = set()
    for intent in HOME.glob('**/run-*/projects/*/launch-intent.json'):
        directory = intent.parent
        try:
            request = json.loads((directory / 'request.json').read_bytes())
            if not module.release_proof(directory, request)['released']:
                return False
            known.update((directory / 'management').glob('*.intent.json'))
        except Exception:
            return False
    for directory in HOME.glob('**/run-*/health'):
        if any((directory / 'management').glob('*.intent.json')):
            try: module.validate_helpers(directory, success_required=False)
            except Exception: return False
            known.update((directory / 'management').glob('*.intent.json'))
    for directory in HOME.glob('**/run-*/projects/*'):
        if any((directory / 'management').glob('*.intent.json')) and not (directory / 'launch-intent.json').is_file():
            return False
    actual = {p for p in HOME.rglob('*.intent.json') if p.parent.name == 'management'}
    return actual == known
