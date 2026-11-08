"""将本轮方法、跨轮预算和唯一CMD一次冻结；旧D145制品只作来源，不改写。"""
from pathlib import Path
import hashlib
import json
import sys

ROOT = Path(__file__).resolve().parents[3]
HOME = ROOT / 'runtime/d146'
OLD_SHA = 'e2825821093776a6ffcea7fb2cdd6e70075919337c3f7f4f85f53e3f9761511c'


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8-sig'))


def ref(path):
    path = Path(path).resolve()
    if not path.is_relative_to(ROOT.resolve()):
        raise ValueError('D146_FREEZE_PATH_ESCAPE')
    raw = path.read_bytes()
    return {'path': path.relative_to(ROOT).as_posix(), 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def references(value):
    if type(value) is dict:
        if set(value) == {'path', 'bytes', 'sha256'}:
            yield value
        else:
            for child in value.values():
                yield from references(child)
    elif type(value) is list:
        for child in value:
            yield from references(child)


def current_inputs(seeds, inputs):
    """历史的活动代码前像不能按当前路径递归误认；本轮直接执行输入逐一核原字节。"""
    seen, queue = set(), list(seeds)
    while queue:
        value = queue.pop()
        for row in references(value):
            if row['path'] in seen:
                if inputs[row['path']] != row:
                    raise ValueError('D146_FREEZE_MIXED_IDENTITY')
                continue
            seen.add(row['path']); path = ROOT / row['path']
            if ref(path) != row:
                raise ValueError('D146_FREEZE_INPUT_CHANGED:' + row['path'])
            inputs[row['path']] = row
            if row['path'].startswith('runtime/d146/') and path.suffix == '.json' and path.stat().st_size <= 4 * 1024**2:
                queue.append(read(path))
    return inputs


def main():
    binding_path = HOME / 'actual-binding.json'
    if binding_path.exists() or list(HOME.glob('run-*')):
        raise ValueError('D146_FREEZE_EXISTING_BINDING_OR_EXECUTION')
    old_path = ROOT / 'runtime/d145/actual-binding.json'
    if ref(old_path)['sha256'] != OLD_SHA:
        raise ValueError('D146_FREEZE_OLD_BINDING_CHANGED')
    from verification.d146 import runner
    coordinator = runner.make_coordinator()
    plan = coordinator.validate_plan(read(HOME / 'phase-plan.json'))
    # 冻结本次真正加载的旧实现与当前宿主；旧文件前像在VersionStore，不继承旧成绩。
    names = {ROOT / row['path'] for row in read(old_path)['files']}
    for directory in ('tests/verification/d146', 'tools/native_i3_followup_v1'):
        names.update(p for p in (ROOT / directory).rglob('*') if p.suffix in ('.py', '.mjs'))
    names.add(ROOT / 'config/security-native-candidates.json')
    files = [ref(path) for path in sorted(names) if path.is_file()]
    inputs = {row['path']: row for row in [ref(p) for p in HOME.rglob('*') if p.is_file()]}
    for role in ('primary', 'compat15', 'compat14', 'compat13'):
        installation = read(HOME / role / 'candidate-install.json')
        directory = ROOT / installation['composition_path']
        item = ref(directory / 'composition-manifest.json')
        if item['sha256'] != installation['composition_sha256']:
            raise ValueError('D146_FREEZE_COMPOSITION_CHANGED')
        inputs[item['path']] = item
        for member in read(directory / 'composition-manifest.json')['files']:
            actual = ref(directory / member['path'])
            if any(actual[k] != member[k] for k in ('bytes', 'sha256')):
                raise ValueError('D146_FREEZE_MEMBER_CHANGED')
            inputs[actual['path']] = actual
    current_inputs([plan, read(HOME / 'approved-increment.json'), read(HOME / 'task-inputs.json')], inputs)
    entry = ROOT / 'Run-Semantic-Acceptance.cmd'
    with (HOME / 'launcher-before.bin').open('xb') as stream:
        stream.write(entry.read_bytes())
    template = '''@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"
if not exist "env\\d2\\Scripts\\python.exe" exit /b 1
rem 只升级原入口；实际Python效果未齐不派发Node或后组，旧结果全部保留。
echo D146: remaining Python flow repair, then the original reference and compatibility groups.
echo Python is evaluated first. A missing precise source/model witness stops before Node and later groups.
echo Same-signature completed results are verified and reused, never blindly dispatched again.
echo Original 4 GiB / 5000 ms and C/D 2 GiB criteria are unchanged.
echo Cumulative D145+D146 budget: 1600 Docker calls including 120 cleanup reserve, 14400 seconds.
echo No image build/pull, target application, platform start or product AI calls.
echo Keep this console, Docker and proxy running. Do not open a second copy.
echo SAVE WORK and CLOSE ALL CODEX WINDOWS NORMALLY, then return here and press any key.
echo No program will be closed for you.
if /i "%~1"=="--agent" goto start
pause
:start
"env\\d2\\Scripts\\python.exe" -I -B -X utf8 "tests\\verification\\d146\\runner.py" --binding-sha256 SLOT %*
set "LAUNCHER_EXIT=%ERRORLEVEL%"
echo Launcher exit code: %LAUNCHER_EXIT%
echo Read the printed runtime\\d146\\run-*\\result.json and resource records after reopening Codex.
echo Old versions, results, fixed expectations and failures are retained. Do not blindly rerun.
if /i "%~1"=="--agent" goto finish
pause
:finish
exit /b %LAUNCHER_EXIT%
'''.replace('SLOT', '0' * 64).replace('\n', '\r\n').encode('utf-8')
    if template.count(b'0' * 64) != 1:
        raise ValueError('D146_FREEZE_LAUNCHER_SLOT')
    (HOME / 'launcher-template.bin').write_bytes(template)
    for path in (HOME / 'launcher-before.bin', HOME / 'launcher-template.bin'):
        row = ref(path); inputs[row['path']] = row
    value = {'schema': 'd146-acceptance-binding/1', 'version': '0.36.0rc2',
        'revision': 'e0017-i3', 'rule_pack': 'e-development-mechanisms/0.2.4-rc1',
        'phase_plan_ref': ref(HOME / 'phase-plan.json'), 'files': files,
        'inputs': sorted(inputs.values(), key=lambda r: r['path']),
        'launcher_masked_sha256': hashlib.sha256(template).hexdigest(),
        'carry_budget_ref': ref(HOME / 'carry-budget.json'),
        'old_results_preserved': True, 'target_starts': 0, 'model_calls': 0,
        'source_capacity_change': False, 'production_admission': False}
    raw = encoded(value); digest = hashlib.sha256(raw).hexdigest()
    with binding_path.open('xb') as stream:
        stream.write(raw)
    entry.write_bytes(template.replace(b'0' * 64, digest.encode('ascii')))
    return {'binding_ref': ref(binding_path), 'files': len(files), 'inputs': len(inputs)}


if __name__ == '__main__':
    sys.path[:0] = [str(ROOT / 'src'), str(ROOT / 'tests'), str(ROOT)]
    print(json.dumps(main(), ensure_ascii=False))
