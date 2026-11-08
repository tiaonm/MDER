# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Launch only the approved fixed-tool preparer over the pinned D4 SSH helper."""
import base64
from datetime import datetime, timezone
import json
from pathlib import Path
from uuid import uuid4

from d4_remote import run_python


if __name__ == "__main__":
    name = "toolchain-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:10]
    job = "/srv/quality-platform-d4-6a76cca0b89a/operator-jobs/" + name
    raw = (Path(__file__).parent / "build_d4_builder_image.py").read_bytes()
    script = """import base64,json,os,pathlib,subprocess,sys,time
root=pathlib.Path('/srv/quality-platform-d4-6a76cca0b89a')
if root.is_symlink() or json.loads((root/'owner.json').read_text())['session']!='6a76cca0b89a':
    raise RuntimeError('designated owner required')
job=pathlib.Path(JOB)
job.parent.mkdir(mode=0o700,exist_ok=True)
for parent in (*reversed(job.parent.parents),job.parent):
    if parent.is_symlink(): raise RuntimeError('operator directory link denied')
job.mkdir(mode=0o700,exist_ok=False)
worker=job/'prepare_tools.py'
with worker.open('xb') as stream: stream.write(base64.b64decode(SOURCE))
argv=['/usr/bin/python3',str(worker),'--job',str(job)]
with (job/'worker.stdout').open('xb') as stdout,(job/'worker.stderr').open('xb') as stderr:
    process=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,start_new_session=True)
record={'job_directory':str(job),'pid':process.pid,'argv':argv,'only_tool_wheels':True,'project_or_sdist_inputs':[]}
with (job/'launch.json').open('x') as stream: json.dump(record,stream,indent=2)
print(json.dumps(record))
""".replace("JOB", repr(job)).replace("SOURCE", repr(base64.b64encode(raw).decode("ascii")))
    result = run_python(script, label="tool-builder-launch", timeout_seconds=20)
    local = Path(__file__).resolve().parents[2] / "runtime/d4/builder-tools" / name
    local.mkdir(parents=True, exist_ok=False)
    (local / "launch-transport.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (local / "job-reference.json").write_text(json.dumps({"job_directory": job, "worker_source_sha256": __import__("hashlib").sha256(raw).hexdigest()}, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"local_directory": str(local), "exit_code": result["exit_code"], "stdout": result["stdout"], "diagnostics": result["diagnostics"]}))
