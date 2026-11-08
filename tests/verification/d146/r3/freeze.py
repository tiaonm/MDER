"""集中修复第三批冻结器：同一启动入口、连续预算，历史绑定仅作不可变来源。"""
from pathlib import Path
import hashlib
import json
import sys


ROOT = Path(__file__).resolve().parents[4]
HOME = ROOT / 'runtime/d146/r3'
PRIOR_SHA = '19a95030a3190cc479cd2188c8d26d43e40caca958c984bf81dc6a01cd217ffc'


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8-sig'))


def ref(path):
    """输出仅接收工作根内文件的实际字节身份；不猜测缺失文件的摘要。"""
    path = Path(path).resolve()
    if not path.is_relative_to(ROOT.resolve()):
        raise ValueError('D146_R3_FREEZE_PATH_ESCAPE')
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
    """只递归新批次材料；旧绑定里的前像不是当前路径字节，不反向重算历史。"""
    seen, queue = {}, list(seeds)
    while queue:
        for row in references(queue.pop()):
            if row['path'] in seen:
                if seen[row['path']] != row:
                    raise ValueError('D146_R3_FREEZE_MIXED_IDENTITY')
                continue
            seen[row['path']] = row
            if row['path'] in inputs and inputs[row['path']] != row:
                raise ValueError('D146_R3_FREEZE_MIXED_IDENTITY')
            path = ROOT / row['path']
            if ref(path) != row:
                raise ValueError('D146_R3_FREEZE_INPUT_CHANGED:' + row['path'])
            inputs[row['path']] = row
            if row['path'].startswith('runtime/d146/r3/') and path.suffix == '.json' and path.stat().st_size <= 4 * 1024**2:
                queue.append(read(path))
    return inputs


def launcher_template():
    """只修改根目录既有CMD；先手动释放Codex，再进入同一套资源门，不自动关程序。"""
    text = '''@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"
if not exist "env\\d2\\Scripts\\python.exe" exit /b 1
rem E19真实Python效果先行；保持原范围、5秒和连续账，失败原件不覆盖。
echo D146 concentrated repair r3: real Python flow first, then the original groups.
echo Existing results are verified by exact method and input, never blindly inherited or rerun.
echo Original 4 GiB / 5000 ms and C/D 2 GiB criteria are unchanged.
echo Shared D145+D146 budget: 1600 Docker calls including 120 cleanup reserve; 14400 seconds.
echo No image build/pull, platform, target application or product AI calls.
echo Keep this console, Docker and proxy running. Do not start another copy.
echo SAVE WORK and CLOSE ALL CODEX WINDOWS NORMALLY, then return and press any key.
echo No program will be closed for you.
if /i "%~1"=="--agent" goto start
pause
:start
"env\\d2\\Scripts\\python.exe" -I -B -X utf8 "tests\\verification\\d146\\r3\\runner.py" --binding-sha256 SLOT %*
set "LAUNCHER_EXIT=%ERRORLEVEL%"
echo Launcher exit code: %LAUNCHER_EXIT%
echo Reopen Codex to read runtime\\d146\\r3\\run-*\\result.json and resource records.
echo Old versions, results and failures are retained. Do not blindly rerun.
if /i "%~1"=="--agent" goto finish
pause
:finish
exit /b %LAUNCHER_EXIT%
'''
    value = text.replace('SLOT', '0' * 64).replace('\n', '\r\n').encode('utf-8')
    if value.count(b'0' * 64) != 1:
        raise ValueError('D146_R3_FREEZE_LAUNCHER_SLOT')
    return value


def main():
    binding_path = HOME / 'actual-binding.json'
    if binding_path.exists() or list(HOME.glob('run-*')):
        raise ValueError('D146_R3_FREEZE_EXISTING_BINDING_OR_EXECUTION')
    old_path = ROOT / 'runtime/d146/r2/actual-binding.json'
    if ref(old_path)['sha256'] != PRIOR_SHA:
        raise ValueError('D146_R3_FREEZE_PRIOR_BINDING_CHANGED')
    from verification.d146.r3 import runner
    coordinator = runner.make_coordinator()
    plan = coordinator.validate_plan(read(HOME / 'phase-plan.json'))
    # 准确旧运行链仍需参与新绑定；当前宿主更新前像由VersionStore单独保全。
    names = {ROOT / row['path'] for row in read(old_path)['files']}
    for relative in ('tests/verification/d146/r3', 'tools/native_i3_followup_v3'):
        names.update(p for p in (ROOT / relative).rglob('*') if p.suffix in ('.py', '.mjs'))
    names.add(ROOT / 'config/security-native-candidates.json')
    files = [ref(p) for p in sorted(names) if p.is_file()]
    inputs = {row['path']: row for row in (ref(p) for p in HOME.rglob('*') if p.is_file())}
    inputs[old_path.relative_to(ROOT).as_posix()] = ref(old_path)
    for role in ('primary', 'compat15', 'compat14', 'compat13'):
        installation = read(HOME / role / 'candidate-install.json')
        directory = ROOT / installation['composition_path']
        manifest_path = directory / 'composition-manifest.json'
        item = ref(manifest_path)
        if item['sha256'] != installation['composition_sha256']:
            raise ValueError('D146_R3_FREEZE_COMPOSITION_CHANGED')
        inputs[item['path']] = item
        for member in read(manifest_path)['files']:
            actual = ref(directory / member['path'])
            if any(actual[key] != member[key] for key in ('bytes', 'sha256')):
                raise ValueError('D146_R3_FREEZE_MEMBER_CHANGED')
            inputs[actual['path']] = actual
    # 合同不在runtime目录，必须显式递归其实际读依赖；旧绑定仍只作为历史叶引用。
    current_inputs([plan, read(HOME / 'approved-increment.json'), read(HOME / 'task-inputs.json'),
                    read(ROOT / plan['api_mapping_contract_ref']['path'])], inputs)
    entry = ROOT / 'Run-Semantic-Acceptance.cmd'
    # 备份成功后才允许更新唯一入口；旧入口也进入新绑定以保留可恢复字节。
    with (HOME / 'launcher-before.bin').open('xb') as stream:
        stream.write(entry.read_bytes())
    template = launcher_template()
    with (HOME / 'launcher-template.bin').open('xb') as stream:
        stream.write(template)
    for path in (HOME / 'launcher-before.bin', HOME / 'launcher-template.bin'):
        row = ref(path)
        inputs[row['path']] = row
    value = {'schema': 'd146-r3-acceptance-binding/1', 'version': '0.36.0rc4',
        'revision': 'e0019-i3', 'rule_pack': 'e-development-mechanisms/0.2.4-rc1',
        'phase_plan_ref': ref(HOME / 'phase-plan.json'), 'files': files,
        'inputs': sorted(inputs.values(), key=lambda row: row['path']),
        'launcher_masked_sha256': hashlib.sha256(template).hexdigest(),
        'carry_budget_ref': ref(HOME / 'carry-budget.json'),
        'api_mapping_contract_ref': plan['api_mapping_contract_ref'],
        'prior_binding_ref': ref(old_path), 'old_results_preserved': True,
        'target_starts': 0, 'model_calls': 0, 'source_capacity_change': False, 'production_admission': False}
    raw = encoded(value)
    digest = hashlib.sha256(raw).hexdigest()
    with binding_path.open('xb') as stream:
        stream.write(raw)
    entry.write_bytes(template.replace(b'0' * 64, digest.encode('ascii')))
    return {'binding_ref': ref(binding_path), 'files': len(files), 'inputs': len(inputs)}


if __name__ == '__main__':
    sys.path[:0] = [str(ROOT / 'src'), str(ROOT / 'tests'), str(ROOT)]
    print(json.dumps(main(), ensure_ascii=False))
