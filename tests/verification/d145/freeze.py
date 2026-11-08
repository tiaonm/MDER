"""冻结连续验收与原唯一CMD；不启动平台、目标、Docker或模型。"""
from pathlib import Path
import hashlib
import json

ROOT = Path(__file__).resolve().parents[3]
HOME = ROOT / 'runtime/d145'


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False).encode('utf-8')


def ref(path):
    path = Path(path).resolve(); raw = path.read_bytes()
    if not path.is_relative_to(ROOT.resolve()):
        raise ValueError('D145_FREEZE_PATH_ESCAPE')
    return {'path': path.relative_to(ROOT).as_posix(), 'bytes': len(raw),
            'sha256': hashlib.sha256(raw).hexdigest()}


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8-sig'))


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
    """递归当前D145制品；历史记录只绑定原件，不强迫活动文件回到旧版。

    旧binding里的宿主路径代表当时版本，原字节由VersionStore保全。
    当前执行依赖由本轮scope、实际组成和files明确绑定，不能借旧binding补身份。
    """
    queue, seen = list(seeds), set()
    while queue:
        value = queue.pop()
        for item in references(value):
            if item['path'] in seen:
                if inputs.get(item['path']) != item:
                    raise ValueError('D145_FREEZE_MIXED_INPUT_IDENTITY')
                continue
            seen.add(item['path']); path = ROOT / item['path']
            if ref(path) != item:
                raise ValueError('D145_FREEZE_INPUT_CHANGED')
            inputs[item['path']] = item
            if item['path'].startswith('runtime/d145/') and path.suffix == '.json' and path.stat().st_size <= 4 * 1024**2:
                queue.append(read(path))
    return inputs


def main():
    binding_path = HOME / 'actual-binding.json'
    if binding_path.exists() or list(HOME.glob('run-*')):
        raise ValueError('D145_FREEZE_EXISTING_BINDING_OR_EXECUTION')
    plan = read(HOME / 'phase-plan.json')
    # 串行封存时才导入作者代码校验最终计划；函数不执行任何Job。
    from verification.d145 import runner
    runner.validate_plan(plan)
    names = set()
    for directory in ('src/product_console/security', 'src/engine_protocol'):
        names.update(p for p in (ROOT / directory).rglob('*.py'))
    for directory in ('tests/verification/d145', 'tools/native_i3_v5'):
        names.update(p for p in (ROOT / directory).glob('*') if p.suffix in ('.py', '.mjs'))
    # 源选择器改动必须与实际同源bundle一起冻结；不能只封mjs却交旧页面。
    names.update(p for p in (ROOT / 'src/product_console/static').glob('*') if p.is_file())
    for row in read(HOME / 'checks/frontend-build-01/inputs-actual.json'):
        if ref(ROOT / row['path']) != row:
            raise ValueError('D145_FREEZE_FRONTEND_INPUT_CHANGED')
        names.add(ROOT / row['path'])
    for name in ('src/product_console/__init__.py', 'src/product_console/local_projects.py',
                 'src/product_console/store.py', 'apps/frontend/src/security/native-selection-state.mjs',
                 'apps/frontend/build-meta.json', 'apps/frontend/build.mjs',
                 'tests/verification/d134/runner.py', 'tests/verification/d134/report.py',
                 'tests/verification/d144/runner.py', 'tests/verification/d143/possible_checks.py',
                 'tests/verification/d140/acceptance.py', 'tests/verification/d132/scratch.py',
                 'tests/verification/d132/acceptance.py', 'tests/verification/d126/native.py'):
        names.add(ROOT / name)
    files = [ref(p) for p in sorted(names) if p.is_file()]
    # 只封当前准备制品；后续实际结果另增，不能把输出自引用进输入摘要。
    inputs = {row['path']: row for row in [ref(p) for p in HOME.rglob('*') if p.is_file()]}
    for value in (plan, read(HOME / 'task-inputs.json')):
        for row in references(value):
            if ref(ROOT / row['path']) != row:
                raise ValueError('D145_FREEZE_REFERENCED_BYTES_CHANGED')
            inputs[row['path']] = row
    for role in ('primary', 'compat15', 'compat14', 'compat13'):
        installation = read(HOME / role / 'candidate-install.json')
        directory = ROOT / installation['composition_path']
        manifest = ref(directory / 'composition-manifest.json')
        if manifest['sha256'] != installation['composition_sha256']:
            raise ValueError('D145_FREEZE_COMPOSITION_CHANGED')
        inputs[manifest['path']] = manifest
        for item in read(directory / 'composition-manifest.json')['files']:
            actual = ref(directory / item['path'])
            if (actual['bytes'], actual['sha256']) != (item['bytes'], item['sha256']):
                raise ValueError('D145_FREEZE_MEMBER_CHANGED')
            inputs[actual['path']] = actual
    # scope的全部直接源码/配置/预期要核实；旧历史引用是只读来源，不递归重认旧宿主。
    current_inputs([plan, read(HOME / 'approved-increment.json'), read(HOME / 'task-inputs.json')], inputs)
    entry = ROOT / 'Run-Semantic-Acceptance.cmd'
    with (HOME / 'launcher-before.bin').open('xb') as stream:
        stream.write(entry.read_bytes())
    template = '''@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"
if not exist "env\\d2\\Scripts\\python.exe" exit /b 1
rem 同一入口原地升级；先定向修复证据，齐全后旧包回归和隔离新项目。
echo D145: first the ten missing references, preserving all original twenty expectations.
echo Only when targeted evidence matches: E0016 models, old 12/28/20, retained full effects, new holdouts.
echo Two development projects include one explicit read-only XML evidence input. No target is started.
echo Keep Docker and proxy running. Do not start another copy.
echo Original 4 GiB / 5-second and C/D 2 GiB criteria remain unchanged.
echo Shared D145 budget: 1600 Docker calls including 120 cleanup reserve, 14400 seconds, no build/pull/AI.
echo SAVE WORK and CLOSE ALL CODEX WINDOWS NORMALLY, then return here and press any key.
echo No program will be closed for you. Do not press the key before closing Codex.
if /i "%~1"=="--agent" goto start
pause
:start
"env\\d2\\Scripts\\python.exe" -I -B -X utf8 "tests\\verification\\d145\\runner.py" --binding-sha256 SLOT %*
set "LAUNCHER_EXIT=%ERRORLEVEL%"
echo Launcher exit code: %LAUNCHER_EXIT%
echo Read the printed runtime\\d145\\run-*\\result.json. Do not blindly rerun a failed or incomplete run.
echo Old versions, results, expectations and failure originals are retained.
echo Reopen Codex to inspect the exact result and cleanup records.
if /i "%~1"=="--agent" goto finish
pause
:finish
exit /b %LAUNCHER_EXIT%
'''.replace('SLOT', '0' * 64).replace('\n', '\r\n').encode('utf-8')
    if template.count(b'0' * 64) != 1:
        raise ValueError('D145_FREEZE_LAUNCHER_SLOT')
    (HOME / 'launcher-template.bin').write_bytes(template)
    for path in (HOME / 'launcher-before.bin', HOME / 'launcher-template.bin'):
        row = ref(path); inputs[row['path']] = row
    value = {'schema': 'd145-acceptance-binding/1', 'version': '0.36.0rc1',
             'revision': 'e0016-i3', 'rule_pack': 'e-development-mechanisms/0.2.4-rc1',
             'phase_plan_ref': ref(HOME / 'phase-plan.json'), 'files': files,
             'inputs': sorted(inputs.values(), key=lambda row: row['path']),
             'launcher_masked_sha256': hashlib.sha256(template).hexdigest(),
             'old_results_preserved': True, 'target_starts': 0, 'model_calls': 0,
             'source_capacity_change': False, 'production_admission': False}
    raw = encoded(value); digest = hashlib.sha256(raw).hexdigest()
    with binding_path.open('xb') as stream:
        stream.write(raw)
    entry.write_bytes(template.replace(b'0' * 64, digest.encode('ascii')))
    return {'binding_ref': ref(binding_path), 'files': len(files), 'inputs': len(inputs)}


if __name__ == '__main__':
    import sys
    sys.path.insert(0, str(ROOT / 'tests')); sys.path.insert(0, str(ROOT / 'src'))
    print(json.dumps(main(), ensure_ascii=False))
