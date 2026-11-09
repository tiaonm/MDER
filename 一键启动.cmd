@echo off
setlocal EnableExtensions DisableDelayedExpansion
chcp 65001 >nul

rem G-EXEC / MOD21：从脚本所在目录构建页面、启动本地平台并打开浏览器。
rem 使用已有依赖与环境；启动失败时保留原始输出，不擅自停止服务。
set "launcher_stage=定位项目根目录"
pushd "%~dp0" || goto failed_without_root

set "launcher_stage=检查前置环境"
if not exist "env\d2\Scripts\python.exe" (
    echo 缺少项目 Python 环境：env\d2\Scripts\python.exe
    goto failed
)
if not exist "apps\frontend\package.json" (
    echo 未找到前端项目：apps\frontend\package.json
    goto failed
)
where.exe /q npm.cmd
if errorlevel 1 (
    echo 找不到 npm.cmd，请检查 Node.js 和 npm 是否已安装并在 PATH 中。
    goto failed
)
if not exist "apps\frontend\node_modules\." (
    echo 尚未安装前端依赖。请在 apps\frontend 目录执行：
    echo npm.cmd ci --ignore-scripts --no-audit --no-fund
    goto failed
)

set "launcher_stage=构建前端"
echo [1/3] 构建前端...
pushd "apps\frontend" || goto failed
rem npm.cmd 是批处理，使用 call 才会在完成后回到此启动脚本。
call npm.cmd run build
set "launcher_result=%errorlevel%"
popd
if not "%launcher_result%"=="0" goto failed

set "launcher_stage=启动后端"
echo [2/3] 启动后端...
"env\d2\Scripts\python.exe" -X utf8 -B -m product_console start
if not "%errorlevel%"=="0" goto failed

set "launcher_stage=打开浏览器"
echo [3/3] 打开工作台：http://127.0.0.1:18769/
start "" "http://127.0.0.1:18769/" || goto failed
popd
exit /b 0

:failed
popd
:failed_without_root
echo.
echo [错误] %launcher_stage%失败。请查看上面的输出。
pause
exit /b 1
