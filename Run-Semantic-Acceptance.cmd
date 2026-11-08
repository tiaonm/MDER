@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"
if not exist "env\d2\Scripts\python.exe" exit /b 1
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
"env\d2\Scripts\python.exe" -I -B -X utf8 "tests\verification\d146\engine_continuation_v2\runner.py" --binding-sha256 32f21430dcfc9d34f66647c7a1b34527b9fcd9ecf58daf5c2337da9d073bae67 %*
set "LAUNCHER_EXIT=%ERRORLEVEL%"
echo Launcher exit code: %LAUNCHER_EXIT%
echo Reopen Codex to read runtime\d146\r3\run-*\result.json and resource records.
echo Old versions, results and failures are retained. Do not blindly rerun.
if /i "%~1"=="--agent" goto finish
pause
:finish
exit /b %LAUNCHER_EXIT%
