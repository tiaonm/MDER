"""复用冻结监督器；定向与完整预期共享同一真实项目执行身份。"""
import hashlib
import importlib.util
import json
from pathlib import Path, PurePosixPath
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
for _part in ('', 'src', 'tests', 'tests/verification'):
    sys.path.insert(0, str(ROOT / _part))
from product_console.local_projects import ordinary, save_new

HOME = ROOT / 'runtime/d141'
REVISION = 'e0014-i3'
PACK = 'e-development-mechanisms/0.2.2-rc1'
VERSION = '0.35.0rc3'
PHASES = ('targeted-models', 'targeted', 'models', 'regression')
TARGET_CASE_IDS = ('bf-sql-query', 'dvna-command', 'dvna-raw-sql')
BUDGET = {'docker_commands_maximum': 180, 'cleanup_reserve': 40,
          'wall_seconds_maximum': 10800, 'host_minimum_bytes': 4294967296,
          'C_reserve_bytes': 2147483648, 'D_reserve_bytes': 2147483648,
          'file_deadline_ms': 5000}
ORIGINAL_BINDING_SHA256 = '3a095f0fcbaa8eaadf752681ec607dffb1f02da34e0ae2b7cb3ff062f8800001'
ORIGINAL_SCOPES = {
    'original_model_scope': {'path': 'runtime/d140/models/evaluation-scope.json', 'bytes': 17950,
        'sha256': '027d9dfd1fdc7153c6164eb9a2f04708a48f1f36b56390f6c8faa1f2ccb0cdc8'},
    'original_regression_scope': {'path': 'runtime/d140/evaluation-scope.json', 'bytes': 7264,
        'sha256': '5690733f3ab8e6d8c6276e6493f68ce71d8d7334cd3ced664ed54fe35aded38b'}}


def require(value, code):
    if not value:
        raise ValueError('D141_' + code)


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False).encode('utf-8')


def document(raw):
    def pairs(items):
        value = {}
        for key, item in items:
            require(key not in value, 'DUPLICATE_JSON_KEY')
            value[key] = item
        return value
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: require(False, 'NONFINITE_JSON'))


def sha(path):
    value = hashlib.sha256()
    with ordinary(Path(path)).open('rb') as stream:
        for raw in iter(lambda: stream.read(1024 * 1024), b''):
            value.update(raw)
    return value.hexdigest()


def location(relative):
    require(type(relative) is str and relative and '\\' not in relative and ':' not in relative
            and not any(ord(c) < 32 for c in relative), 'RELATIVE_PATH')
    parts = PurePosixPath(relative)
    require(not parts.is_absolute() and '..' not in parts.parts
            and parts.as_posix() == relative, 'RELATIVE_PATH')
    path = ordinary(ROOT / relative)
    require(path.resolve().is_relative_to(ROOT.resolve()), 'PATH_ESCAPE')
    return path


def ref(path):
    path = ordinary(Path(path)).resolve()
    require(path.is_relative_to(ROOT.resolve()), 'REFERENCE_ROOT')
    return {'path': path.relative_to(ROOT.resolve()).as_posix(),
            'bytes': path.stat().st_size, 'sha256': sha(path)}


def read_ref(value):
    require(type(value) is dict and set(value) == {'path', 'bytes', 'sha256'}
            and type(value['bytes']) is int and 0 <= value['bytes'] <= 32 * 1024**2
            and type(value['sha256']) is str and re.fullmatch('[0-9a-f]{64}', value['sha256']), 'REFERENCE')
    path = location(value['path'])
    require(path.stat().st_size == value['bytes'], 'REFERENCE_CHANGED')
    raw = path.read_bytes()
    require(len(raw) == value['bytes'] and hashlib.sha256(raw).hexdigest() == value['sha256'], 'REFERENCE_CHANGED')
    return raw


def put(path, value):
    save_new(ordinary(Path(path)), value if type(value) is bytes else encoded(value))


def canonical_phase(phase):
    require(phase in PHASES, 'PHASE')
    return 'targeted' if phase == 'regression' else phase


def scope_path(phase):
    require(phase in PHASES, 'PHASE')
    return HOME / phase / 'evaluation-scope.json'


def count():
    # 包含失败和未知管理意图；只读D140原53账，不挪用或归零。
    return len({p for p in HOME.rglob('*.intent.json') if p.parent.name == 'management'})


def core(path, *, deadline=None):
    """冻结原字节后加载独立监督器实例；保留原schema/ABI/生命周期校验。"""
    binding_path = ROOT / 'runtime/d134/actual-binding.json'
    require(sha(binding_path) == ORIGINAL_BINDING_SHA256, 'ORIGINAL_BINDING_CHANGED')
    binding = document(binding_path.read_bytes())
    original = ROOT / 'tests/verification/d134/runner.py'
    identity = next(r for r in binding['files'] if r['path'] == original.relative_to(ROOT).as_posix())
    raw = read_ref(identity)
    path = ordinary(Path(path)).resolve()
    require(path.name == 'evaluation-scope.json' and path.parent.parent == HOME.resolve()
            and path.parent.name in PHASES, 'SCOPE_LOCATION')
    phase = path.parent.name
    scope_bytes = path.read_bytes()
    scope = document(scope_bytes)
    if phase in ('targeted', 'regression'):
        require(scope_path('targeted').read_bytes() == scope_path('regression').read_bytes(),
                'REAL_PROJECT_SCOPE_MUST_MATCH')
    frozen = encoded(scope)
    signature_sha = hashlib.sha256(frozen).hexdigest()
    spec = importlib.util.spec_from_file_location('_d141_original_supervisor', original)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(original), 'exec'), module.__dict__)
    module.HOME = HOME / canonical_phase(phase)
    module.REVISION, module.BUDGET, module.docker_count = REVISION, BUDGET, count
    if deadline is not None:
        parent_meter = module.Meter

        class BatchMeter(parent_meter):
            def __init__(self, value):
                super().__init__(value)
                self.deadline = min(self.deadline, deadline)

        module.Meter = BatchMeter
    validator, signature = module.validate_scope, module.project_signature

    def validate(value):
        require(encoded(value) == frozen and encoded(value.get('budget')) == encoded(BUDGET), 'SCOPE_CHANGED')
        validator(value)
        require(value.get('data_use') in ('development_regression', 'independent_engine_models'), 'DATA_USE')
        return value

    def project_signature(project, value, install):
        # regression展示阶段不进入签名，必须与定向分析复用完全相同的真实项目结果。
        return {**signature(project, value, install), 'coordinator_sha256': sha(Path(__file__)),
                'approved_scope_sha256': signature_sha, 'canonical_phase': canonical_phase(phase)}

    module.validate_scope, module.project_signature = validate, project_signature
    return module, scope


def validate_plan(plan):
    require(type(plan) is dict and plan.get('schema') == 'd141-targeted-regression-plan/1'
            and plan.get('version') == VERSION and plan.get('revision') == REVISION
            and plan.get('rule_pack') == PACK and encoded(plan.get('budget')) == encoded(BUDGET), 'PLAN_IDENTITY')
    require(type(plan.get('scopes')) is dict and set(plan['scopes']) == set(PHASES), 'PLAN_PHASES')
    require(plan.get('target_case_ids') == list(TARGET_CASE_IDS), 'TARGET_CASES')
    for phase, item in plan['scopes'].items():
        require(location(item['path']).resolve() == scope_path(phase).resolve(), 'PLAN_SCOPE_LOCATION')
        read_ref(item)
    for phase, original in (('models', 'original_model_scope'), ('regression', 'original_regression_scope')):
        require(plan.get(original) == ORIGINAL_SCOPES[original], 'ORIGINAL_SCOPE_REFERENCE')
        old = document(read_ref(plan[original]))
        current = document(read_ref(plan['scopes'][phase]))
        # 只许新方法、授权预算和显式revision换版；旧源码/20模型/8预期元数据保持。
        allowed = {'budget', 'method_ref', 'primary_revision'}
        require({k: v for k, v in old.items() if k not in allowed}
                == {k: v for k, v in current.items() if k not in allowed}, 'ORIGINAL_SCOPE_CHANGED')
    require(scope_path('targeted').read_bytes() == scope_path('regression').read_bytes(), 'REAL_PROJECT_SCOPE_MUST_MATCH')
    return plan


def released():
    """全阶段管理意图必须有真实原件闭合；旧责任也不能被本轮零派发隐藏。"""
    from verification.d140 import runner as old
    if not old.released():
        return False
    module, _ = core(scope_path('targeted'))
    known = set()
    for intent in HOME.glob('**/run-*/projects/*/launch-intent.json'):
        directory = intent.parent
        try:
            request = document((directory / 'request.json').read_bytes())
            if not module.release_proof(directory, request)['released']:
                return False
            known.update((directory / 'management').glob('*.intent.json'))
        except Exception:
            return False
    for directory in HOME.glob('**/run-*/health'):
        if any((directory / 'management').glob('*.intent.json')):
            try:
                module.validate_helpers(directory, success_required=False)
            except Exception:
                return False
            known.update((directory / 'management').glob('*.intent.json'))
    actual = {p for p in HOME.rglob('*.intent.json') if p.parent.name == 'management'}
    return actual == known
