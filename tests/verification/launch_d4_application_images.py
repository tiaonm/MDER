"""Launch the two approved, closed dependency image jobs on pinned D4 SSH."""
import argparse
import base64
from datetime import datetime, timezone
import json
from pathlib import Path
from uuid import uuid4

from d4_remote import run_python


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", choices=("inventree", "paperless"))
    args = parser.parse_args()
    source = Path(__file__).resolve().parent
    files = {name: base64.b64encode((source / name).read_bytes()).decode("ascii")
             for name in ("prepare_d4_application_images.py", "build_d4_builder_image.py")}
    batch = "application-images-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8]
    script = """import base64,json,os,pathlib,subprocess
root=pathlib.Path('/srv/quality-platform-d4-6a76cca0b89a')
if json.loads((root/'owner.json').read_text())['session']!='6a76cca0b89a': raise RuntimeError('designated owner required')
parent=root/'operator-jobs'
for path in (*reversed(parent.parents),parent):
 if path.is_symlink(): raise RuntimeError('operator directory link denied')
records=[]
for project in SELECTED_PROJECTS:
 job=parent/(BATCH+'-'+project); job.mkdir(mode=0o700,exist_ok=False)
 for name,encoded in FILES.items():
  with (job/name).open('xb') as stream: stream.write(base64.b64decode(encoded))
 argv=['/usr/bin/python3','-I','-B',str(job/'prepare_d4_application_images.py'),'--project',project,'--job',str(job),
 '--environment-baseline',str(root/'sdist-builds/20261022T175439Z-64132f3c/environment-baseline.json'),
 '--approval-file',str(root/'preparation-approvals/approved-five-v1/approval.json'),
 '--metadata-audit',str(root/'dependency-wheelhouse/20261022T174852Z-3027cc09/complete-wheel-metadata-audit.json'),
 '--metadata-audit-sha256','dabbadc6db744733566c7a1a1088076ee09a1283e384da4b444e66c46a8a05ae',
 '--platform-root',str(root/'releases/platform-0.4.0rc1'),'--baseline-path',str(root/'baselines/platform-0.4.0rc1.json'),'--execute']
 # -I excludes the script directory; the tiny trusted launcher loads only this
 # job's two original operator modules, never app/project modules or .pth.
 bootstrap="import runpy,sys;sys.path.insert(0,"+repr(str(job))+");sys.argv="+repr(argv[3:])+";runpy.run_path("+repr(str(job/'prepare_d4_application_images.py'))+",run_name='__main__')"
 actual=['/usr/bin/python3','-I','-S','-B','-c',bootstrap]
 with (job/'worker.stdout').open('xb') as out,(job/'worker.stderr').open('xb') as err:
  process=subprocess.Popen(actual,stdin=subprocess.DEVNULL,stdout=out,stderr=err,start_new_session=True,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C.UTF-8'})
 record={'project':project,'job_directory':str(job),'pid':process.pid,'argv':actual,'project_executions':0,'source_builds':0}
 with (job/'launch.json').open('x') as stream: json.dump(record,stream,indent=2)
 records.append(record)
print(json.dumps({'batch':BATCH,'jobs':[{'project':r['project'],'job_directory':r['job_directory'],'pid':r['pid']} for r in records]}))
""".replace("BATCH", repr(batch)).replace("FILES", repr(files)).replace("SELECTED_PROJECTS", repr((args.project,) if args.project else ("inventree", "paperless")))
    result = run_python(script, label="launch-fixed-application-images", timeout_seconds=20)
    folder = source.parents[0] / "runtime/d4/application-images" / batch
    folder.mkdir(parents=True, exist_ok=False)
    (folder / "launch-transport.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"local_directory": str(folder), "exit_code": result["exit_code"], "stdout": result["stdout"], "diagnostics": result["diagnostics"]}))
