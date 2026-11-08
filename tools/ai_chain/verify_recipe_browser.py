"""新配方浏览器子进程监督；借用已验的归属/退出实现，不重跑旧界面脚本。"""
from pathlib import Path
import json
import subprocess
import time
import psutil
from product_console.security.contracts import encoded


def browser_check(out, *, script=None):
    """跟踪本轮Node和headless树，限定150秒，终止只作用于准确创建世代。"""
    out=Path(out);owned={};process=None
    # 旧入口仍用旧脚本；新具名检查只允许本工具目录的普通mjs，不接请求任意命令。
    script=Path(script).resolve() if script is not None else Path(__file__).with_name('new_recipe_browser.mjs')
    if script.parent!=Path(__file__).resolve().parent or script.suffix!='.mjs' or not script.is_file():
        raise ValueError('BROWSER_CHECK_SCRIPT_SCOPE')
    def absent(row):
        try:return abs(psutil.Process(row['pid']).create_time()-row['create_time'])>.01
        except psutil.NoSuchProcess:return True
    try:
        with(out/'browser.stdout.log').open('xb')as stdout,(out/'browser.stderr.log').open('xb')as stderr:
            process=subprocess.Popen(['node',str(script),str(out)],
                stdout=stdout,stderr=stderr,stdin=subprocess.DEVNULL,creationflags=subprocess.CREATE_NO_WINDOW)
            parent=psutil.Process(process.pid);owned[parent.pid]={'pid':parent.pid,'create_time':parent.create_time()}
            deadline=time.monotonic()+150
            while process.poll()is None and time.monotonic()<deadline:
                try:
                    for child in parent.children(recursive=True):owned[child.pid]={'pid':child.pid,'create_time':child.create_time()}
                except psutil.NoSuchProcess:pass
                time.sleep(.1)
            if process.poll()is None:raise TimeoutError('NEW_RECIPE_BROWSER_TIMEOUT')
        result=json.loads((out/'browser-result.json').read_bytes())
        if process.returncode!=0:result['passed']=False
        return result
    finally:
        for row in reversed(list(owned.values())):
            if not absent(row):
                try:psutil.Process(row['pid']).terminate()
                except psutil.NoSuchProcess:pass
        if process:
            try:process.wait(timeout=10)
            except subprocess.TimeoutExpired:process.kill();process.wait(timeout=5)
        deadline=time.monotonic()+10
        while any(not absent(row)for row in owned.values())and time.monotonic()<deadline:time.sleep(.1)
        remaining=[row for row in owned.values()if not absent(row)]
        with(out/'browser-cleanup.json').open('xb')as stream:stream.write(encoded({'observed':list(owned.values()),'remaining':remaining}))
        if remaining:raise RuntimeError('NEW_RECIPE_BROWSER_EXIT_UNKNOWN')
