"""既有唯一CMD的工程检查实现；默认不接触数据库、目标或模型。"""
from pathlib import Path
import argparse
import hashlib
import json
import msvcrt
import os
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
# -I不使用PYTHONPATH；显式加入真实维护源码，不让旧发布覆盖当前包。
for part in ("src", "apps/quality/src", "tests", "tests/verification"):
    sys.path.insert(0, str(ROOT / part))
HOME = ROOT / 'runtime/d120/i2-source-20261105-v1/launcher'
BINDING = ROOT / 'releases/platform-engine-source-0.32.0rc1-verifier2/manifest.json'
PYTHON = ROOT / "env/d2/Scripts/python.exe"
MODULES = ["verification.d113.test_ai_review", "verification.d115.test_reviews",
           "verification.d116.test_rule_engine", "verification.d116.test_rule_lifecycle",
           "verification.test_workspace_layout", "verification.d117.test_rule_datasets",
           "verification.d117.test_release_admission"]


def digest(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1048576), b""):
            value.update(chunk)
    return value.hexdigest()


def check_binding():
    # 新工作树另版冻结，不回写旧发布，也不把旧成绩移给新摘要。
    body = json.loads(BINDING.read_text("utf-8"))
    if body.get("schema") != "workspace-layout-release/1":
        raise ValueError("WORKSPACE_BINDING_SCHEMA")
    # M增量只冻结M所属文件及明确的不可变输入，不冻结E继续变化的开发树。
    for row in body['files'] + body.get('external_inputs', []):
        path = ROOT / row["path"]
        if not path.resolve().is_relative_to(ROOT) or path.is_symlink():
            raise ValueError("BOUND_FILE_OUTSIDE_WORKSPACE")
        if path.stat().st_size != row["bytes"] or digest(path) != row["sha256"]:
            raise ValueError("BOUND_FILE_CHANGED:" + row["path"])
    return digest(BINDING)


def run_step(out, name, command, timeout=240):
    # 原字节日志只新增；仅等待/回收本次直接子进程，不按端口杀程序。
    started = time.time()
    with (out / (name + ".stdout")).open("xb") as stdout, (out / (name + ".stderr")).open("xb") as stderr:
        result = subprocess.run(command, cwd=ROOT, stdout=stdout, stderr=stderr,
                                timeout=timeout, creationflags=subprocess.CREATE_NO_WINDOW)
    return {"name": name, "command": [str(x) for x in command], "returncode": result.returncode,
            "seconds": round(time.time() - started, 3)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agent", action="store_true")
    parser.add_argument("--stage3", action="store_true", help="仅用户明确恢复后使用；会准备原库并接续D116真实验收")
    parser.add_argument('--mline', action='store_true', help='D118 M平台接入验收；不运行E算法、目标或模型')
    parser.add_argument('--i2', action='store_true', help='本轮I2完整源码15资料及2项必要平台接线；不执行目标或AI')
    args = parser.parse_args()
    if args.stage3:
        parser.error('D117旧绑定已收尾，不在新工作树自动重跑；本轮平台验收使用--mline。')
    if args.mline:
        parser.error('D119已完成；本轮使用--i2，不自动重跑旧纯核组。')
    HOME.mkdir(parents=True, exist_ok=True)
    binding = check_binding()
    # 独占锁覆盖工程及第三阶段入口，避免多窗口同时续跑。
    fd = os.open(HOME / "acceptance.lock", os.O_CREAT | os.O_RDWR)
    locked = False
    try:
        if not os.fstat(fd).st_size:
            os.write(fd, b"0")
        os.lseek(fd, 0, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            locked = True
        except OSError:
            print("Another acceptance owns the existing launcher. Nothing started.")
            return 2
        mode = 'i2' if args.i2 else 'engineering'
        for path in sorted(HOME.glob("run-*/result.json")):
            prior = json.loads(path.read_text("utf-8"))
            if prior.get("passed") and prior.get("binding_sha256") == binding and prior.get("mode") == mode:
                print("Exact acceptance already complete; no redispatch:", path)
                return 0
        out = HOME / ("run-" + time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6])
        out.mkdir()
        receipt = {"mode": mode, "binding_sha256": binding, "passed": False, "steps": [],
                   "target_applications_started": False, "product_model_calls": 0,
                   "original_database_started": False}
        try:
            if args.i2:
                command=[str(PYTHON),'-I','-B','-X','utf8','-m','verification.d120.acceptance']
                if args.agent:command.append('--agent')
                receipt['steps'].append(run_step(out,'i2',command,timeout=7200))
                receipt['original_database_started']='see D120 platform child cleanup'
            elif args.mline:
                # 保留D116原1.5GiB门；E2的4GiB/5秒门未参与本轮且原规则不变。
                import psutil
                if psutil.virtual_memory().available < 1610612736:
                    raise RuntimeError("D118_MEMORY_PRECHECK_NOT_MET")
                step = run_step(out, "mline", [str(PYTHON), "-I", "-B", "-X", "utf8",
                               str(ROOT / 'tests/verification/d119/acceptance.py')], timeout=600)
                receipt["steps"].append(step)
                receipt["original_database_started"] = 'see child D118 cleanup for observed state'
            else:
                commands = [
                    ('python', [str(PYTHON), '-I', '-B', '-X', 'utf8', '-m',
                                'verification.d120.engineering', '--output', str(out / 'python-results')]),
                    ("frontend-state", ["node", "--test", *[str(ROOT / ("tests/verification/" + name)) for name in
                        ("d113/test_ai_state.mjs", "d115/test_review_state.mjs", "d116/test_rule_ui.mjs", "d117/test_external_state.mjs", "d118/test_engine_integration_state.mjs", 'd119/test_engine_kernel_state.mjs','d120/test_native_selection_state.mjs')]]),
                    ("build", ["node", str(ROOT / "apps/frontend/build.mjs")]),
                ]
                for name, command in commands:
                    step = run_step(out, name, command)
                    receipt["steps"].append(step)
                    if step["returncode"]:
                        break
            receipt["passed"] = bool(receipt["steps"]) and all(row["returncode"] == 0 for row in receipt["steps"])
        except Exception as exc:
            receipt["error"] = type(exc).__name__ + ":" + str(exc)
        (out / "result.json").write_text(json.dumps(receipt, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps({"passed": receipt["passed"], "mode": mode, "result": str(out / "result.json")}, ensure_ascii=False))
        return 0 if receipt["passed"] else 1
    finally:
        if locked:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        os.close(fd)


if __name__ == "__main__":
    raise SystemExit(main())
