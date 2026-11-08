"""Current-user authorized Stage8B acceptance; fixed response materials only."""
import argparse
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import time
import unittest
import uuid
import xml.etree.ElementTree as ET
from tools.run_d27_engineering import Recorded, MODULES as PRIOR
from product_console.local_projects import ordinary, save_new
from product_console.security.contracts import encoded

ROOT=Path(__file__).resolve().parents[1]
NODE=Path.home()/".cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node.exe"

def require(ok, label):
    if not ok: raise AssertionError(label)

def sha_file(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        for b in iter(lambda:f.read(1024*1024),b""):h.update(b)
    return h.hexdigest()

def save(path,value):
    save_new(path, value if isinstance(value,bytes) else encoded(value))

def folder(value):
    value=Path(value).resolve()
    require(value.is_relative_to(ROOT/"runtime/d31/acceptance"),"ACCEPTANCE_SCOPE")
    return ordinary(value)

def original_manifest():
    rows=[]
    for prefix in ("runtime/security","rules","calibration/security-baseline-v1",
                   "tools/security-engines/osv","tools/security-engines/semgrep","releases"):
        directory=ordinary(ROOT/prefix)
        if not directory.exists():continue
        for path in sorted(directory.rglob("*")):
            ordinary(path)
            if path.is_file():
                rows.append({"path":path.relative_to(ROOT).as_posix(),"bytes":path.stat().st_size,"sha256":sha_file(path)})
    return rows

def bootstrap():
    f=folder(ROOT/"runtime/d31/acceptance"/("stage8b-"+datetime.now().strftime("%Y%m%d-%H%M%S")+"-"+uuid.uuid4().hex[:8]))
    f.mkdir(parents=True)
    save(f/"scope.json",{"schema":"d31-stage8b-acceptance-scope/v1","created_utc":datetime.now(timezone.utc).isoformat(),
        "authorization":"用户明确要求助手完成本阶段测试及必要准备/构建/启停。",
        "goals":["G-PLAN","G-SECURITY","G-EVIDENCE","G-EXEC","G-ADAPT"],
        "materials":["calibration/http-headers-v1/positive.har","calibration/http-headers-v1/normal.har"],
        "no_juice_shop_start":True,"no_target_requests":True,
        "oracle":{"positive_header_facts":["10021","10038-1","10010"],"normal_header_facts":[],
                  "facts_not_changed_by_engine_output":True,"omitted_body_limits_retained":True},
        "cases":["components and related regression","frontend build","fixed image preparation",
                 "source/plan/confirm/run/evidence","normal fixed material pair",
                 "actual running cancellation","normal restart and historical preservation"],
        "unknown_helpers_not_released_from_labels":True,"old_results_append_only":True})
    paths=json.loads((ROOT/"实施记录/D31_候选文件清单.json").read_bytes())["paths"]
    paths+=["tools/run_d31_authorized.py","product_console/static/security.js",
            "product_console/static/security.css","frontend/build-meta.json"]
    source=[]
    for relative in dict.fromkeys(paths):
        path=ordinary(ROOT/relative)
        if not path.is_file():continue
        raw=path.read_bytes();save(f/"before/source"/relative,raw)
        source.append({"path":relative,"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()})
    save(f/"before/source-manifest.json",source)
    originals=original_manifest();save(f/"before/originals.json",originals)
    print(json.dumps({"folder":str(f),"candidate_files":len(source),"old_files":len(originals)}))

def engineering(f):
    modules=["verification.test_d31_http","verification.test_d26_docker_preparation",
             "verification.test_d26_image_identity","verification.test_d29_retests",
             "verification.test_d28_assessments",*PRIOR]
    f.mkdir(parents=True,exist_ok=False)
    stream=io.StringIO();begin=time.perf_counter()
    result=unittest.TextTestRunner(stream=stream,verbosity=2,resultclass=Recorded).run(
        unittest.defaultTestLoader.loadTestsFromNames(modules))
    elapsed=time.perf_counter()-begin
    suite=ET.Element("testsuite",name="Stage8B and related components",tests=str(result.testsRun),
        failures=str(len(result.failures)),errors=str(len(result.errors)),skipped=str(len(result.skipped)),
        time=str(elapsed),timestamp=datetime.now(timezone.utc).isoformat())
    for row in result.rows:
        cls,_,name=row["id"].rpartition(".");case=ET.SubElement(suite,"testcase",classname=cls,name=name,time=str(row["elapsed"]))
        for kind,message in row["problems"]:ET.SubElement(case,kind).text=message
        if row["skipped"] is not None:ET.SubElement(case,"skipped",message=row["skipped"])
    save(f/"engineering.junit.xml",ET.tostring(suite,encoding="utf-8",xml_declaration=True))
    save(f/"engineering.log",stream.getvalue().encode("utf-8"))
    report={"tests":result.testsRun,"failures":len(result.failures),"errors":len(result.errors),
            "skipped":len(result.skipped),"passed":result.wasSuccessful(),"seconds":elapsed,"modules":modules}
    save(f/"result.json",report);print(json.dumps(report));return 0 if result.wasSuccessful() else 1

def command(f,action):
    f.mkdir(parents=True,exist_ok=False)
    if action=="node":
        args=[str(NODE),"--test","--test-reporter=spec","--test-reporter-destination=stdout",
              "--test-reporter=junit","--test-reporter-destination="+str(f/"node.junit.xml"),
              str(ROOT/"verification/test_d31_http_intake.mjs")]
        timeout=180
    else:
        args=[shutil.which("pwsh.exe") or "powershell.exe","-NoProfile","-File",str(ROOT/"tools/security_stage8.ps1"),"-Action",
              {"build":"Build","prepare":"PrepareEngine","tool-status":"ToolStatus"}[action]]
        timeout=2700 if action=="prepare" else 240
    save(f/"invocation.json",{"arguments":args,"timeout":timeout,"created_utc":datetime.now(timezone.utc).isoformat()})
    begin=time.perf_counter()
    env=dict(os.environ)
    env.pop("PSModulePath",None)  # let the chosen PowerShell construct its own module search path
    p=subprocess.run(args,cwd=ROOT,capture_output=True,timeout=timeout,env=env,creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
    save(f/"stdout.log",p.stdout);save(f/"stderr.log",p.stderr)
    report={"action":action,"exit_code":p.returncode,"seconds":time.perf_counter()-begin,
            "stdout_sha256":hashlib.sha256(p.stdout).hexdigest(),"stderr_sha256":hashlib.sha256(p.stderr).hexdigest()}
    save(f/"result.json",report);print(json.dumps(report));print(p.stdout.decode("utf-8",errors="replace")[-3000:])
    if p.returncode:print(p.stderr.decode("utf-8",errors="replace")[-3000:])
    return p.returncode

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("action",choices=["bootstrap","engineering","node","build","prepare","tool-status","preserve"])
    p.add_argument("--folder",type=Path);a=p.parse_args()
    if a.action=="bootstrap":bootstrap();return 0
    require(a.folder is not None,"FOLDER_REQUIRED");f=folder(a.folder)
    if a.action=="engineering":return engineering(f)
    if a.action=="preserve":
        old=json.loads((f/"before/originals.json").read_bytes());bad=[]
        for row in old:
            path=ordinary(ROOT/row["path"])
            if not path.is_file() or path.stat().st_size!=row["bytes"] or sha_file(path)!=row["sha256"]:bad.append(row["path"])
        report={"old_files":len(old),"changed_or_missing":bad,"passed":not bad}
        save(f/"old-originals-comparison.json",report);print(json.dumps(report));return 0 if not bad else 1
    return command(f,a.action)

if __name__=="__main__":raise SystemExit(main())

