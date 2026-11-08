"""封存本轮来源、预期和薄执行器；只原地更新唯一启动器，不派发任务。"""
from pathlib import Path
import hashlib
import json

ROOT = Path(__file__).resolve().parents[3]
HOME = ROOT / 'runtime/d144'


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8-sig'))


def ref(path):
    path = Path(path); raw = path.read_bytes()
    return {'path': path.relative_to(ROOT).as_posix(), 'bytes': len(raw),
            'sha256': hashlib.sha256(raw).hexdigest()}


def main():
    assert not (HOME / 'actual-binding.json').exists(), '不覆盖既有绑定'
    assert not list(HOME.glob('run-*')), '首次分析之前才可封存'
    seal = read(HOME / 'oracle-seal.json')
    assert seal['engine_runs_before_seal'] == 0 and seal['cases'] == 20
    assert seal['expected_counts'] == {'positive': 12, 'normal': 6, 'gap': 2}
    # 先核旧历史身份；唯一CMD允许原地换入口，但必须先保存准确原字节。
    for old in read(HOME / 'protected-before.json')['files']:
        assert ref(ROOT / old['path']) == old, old['path']
    cmd = ROOT / 'Run-Semantic-Acceptance.cmd'
    with (HOME / 'launcher-before.bin').open('xb') as f:
        f.write(cmd.read_bytes())
    template = '''@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"
rem 独立材料只测固定包；失败或漏项不触发自动调规则/重复执行。
if not exist "env\\d2\\Scripts\\python.exe" exit /b 1
echo D144 FIRST independent source evaluation: DSVPWA and NodeBazaar, 20 frozen references.
echo No old 28/20 regression. Two new source projects, one static job per project.
echo This does NOT start either target application or call any product AI service.
echo Original 4 GiB / 5-second and C/D 2 GiB criteria remain unchanged.
echo D144 budget: 80 Docker calls including 40 cleanup reserve, 3600 seconds, no build or pull.
echo Keep this console, Docker and proxy running. Do not start another copy.
echo Save work and CLOSE ALL CODEX WINDOWS NORMALLY before continuing.
echo Return here and press any key AFTER Codex is closed. No program is closed for you.
if /i "%~1"=="--agent" goto start
pause
:start
"env\\d2\\Scripts\\python.exe" -I -B -X utf8 "tests\\verification\\d144\\runner.py" --binding-sha256 SLOT %*
set "LAUNCHER_EXIT=%ERRORLEVEL%"
echo Launcher exit code: %LAUNCHER_EXIT%
echo Read the printed runtime\\d144\\run-*\\result.json AND effect-comparison.json.
echo Exit 1 may mean missed references, not a startup failure. Do not rerun blindly.
echo Old versions, results and failure originals are retained. Reopen Codex to review.
if /i "%~1"=="--agent" goto finish
pause
:finish
exit /b %LAUNCHER_EXIT%
'''.replace('SLOT', '0' * 64).replace('\n', '\r\n').encode('utf-8')
    assert template.count(b'0' * 64) == 1
    with (HOME / 'launcher-template.bin').open('xb') as f:
        f.write(template)
    source_paths = set()
    for base in ('src/product_console/security', 'src/engine_protocol', 'src/security_engine'):
        source_paths.update(p for p in (ROOT / base).rglob('*.py') if p.is_file())
    source_paths.update((ROOT / 'tests/verification/d144').glob('*.py'))
    source_paths.update(ROOT / name for name in (
        'src/product_console/local_projects.py', 'src/product_console/store.py',
        'tests/verification/d126/native.py', 'tests/verification/d132/scratch.py',
        'tests/verification/d132/acceptance.py', 'tests/verification/d134/runner.py',
        'tests/verification/d134/report.py', 'tests/verification/d134/materials.py'))
    files = [ref(p) for p in sorted(source_paths)]
    inputs = {row['path']: row for row in
              [ref(p) for p in HOME.rglob('*') if p.is_file()]}
    composition = ROOT / 'runtime/security/native-engine/v1/compositions/d142-primary-r1'
    for row in read(composition / 'composition-manifest.json')['files']:
        path = composition / row['path']
        actual = ref(path)
        assert (actual['bytes'], actual['sha256']) == (row['bytes'], row['sha256'])
        inputs[actual['path']] = actual
    for path in (composition / 'composition-manifest.json', ROOT / 'runtime/d142/primary/candidate-install.json',
                 ROOT / 'runtime/d143/r2/resource-resume1/readback-20261107-174920-01/result-review.json'):
        actual = ref(path); inputs[actual['path']] = actual
    value = {'schema': 'd144-independent-evaluation-binding/1', 'version': '0.35.0rc4',
        'revision': 'e0015-i3', 'rule_pack': 'e-development-mechanisms/0.2.3-rc1',
        'scope': ref(HOME / 'evaluation-scope.json'), 'files': files,
        'inputs': sorted(inputs.values(), key=lambda row: row['path']),
        'launcher_masked_sha256': hashlib.sha256(template).hexdigest(),
        'oracle_seal_ref': ref(HOME / 'oracle-seal.json'),
        'engine_rules_models_changed': False, 'old_D142_calls_audit_only': 568,
        'target_starts': 0, 'model_calls': 0, 'platform_import': False,
        'source_capacity_change': False, 'production_admission': False}
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True,
                     separators=(',', ':'), allow_nan=False).encode('utf-8')
    with (HOME / 'actual-binding.json').open('xb') as f:
        f.write(raw)
    digest = hashlib.sha256(raw).hexdigest()
    cmd.write_bytes(template.replace(b'0' * 64, digest.encode('ascii')))
    print(json.dumps({'binding_sha256': digest, 'files': len(files), 'inputs': len(inputs),
                      'source_projects': 2, 'references': 20, 'native_runs': 0}, ensure_ascii=False))


if __name__ == '__main__':
    main()
