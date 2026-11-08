"""Explicitly authorized Stage 6 acceptance; only fixed static calibration data.

No benchmark application is imported or run. The existing supervised engines
process registered static inputs. All old source/task materials stay immutable.
"""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import json
from pathlib import Path
import threading
import time
import traceback
import uuid

from product_console import __version__
from product_console.__main__ import ConsoleLifecycle
from product_console.security.calibration_datasets import load
from tools.run_d27_readonly_acceptance import Acceptance as ReadOnlyAcceptance

ROOT = Path(__file__).resolve().parents[1]
DATASETS = ("sast-baseline-v1", "sca-django-cve-2023-36053")
PY = "ss-b844c3a01af25dd99a4519ab35f753fd"
TERMINAL = {"completed", "failed", "cancelled", "timed_out"}


def require(value, message):
    if not value:
        raise AssertionError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class Acceptance(ReadOnlyAcceptance):
    def __init__(self, folder):
        self.folder = folder.resolve()
        require(self.folder.is_relative_to(ROOT / "runtime/d28/acceptance"), "FOLDER_SCOPE")
        self.cookie = self.csrf = None
        self.trace_lock = threading.Lock()

    def handshake(self, lifecycle, label):
        identity, self.cookie, self.csrf = lifecycle.handshake()
        name = label + "/identity.json"
        if (self.folder / name).exists():
            name = label + "/identity-" + str(time.time_ns()) + ".json"
        self.save(name, identity)

    def post_raw(self, suffix, body, key, expected=(200,)):
        require(suffix.startswith(("calibration/", "tasks", "projects/")) and ".." not in suffix, "POST_SCOPE")
        client = http.client.HTTPConnection("127.0.0.1", 18769, timeout=90)
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        try:
            client.request("POST", "/api/security/v1/" + suffix, body=raw, headers={"Cookie": self.cookie,
                "Origin": "http://127.0.0.1:18769", "X-Console-CSRF": self.csrf,
                "Idempotency-Key": key, "Content-Type": "application/json"})
            response = client.getresponse();data = response.read(64*1024*1024+1)
            require(len(data)<=64*1024*1024, "RESPONSE_LIMIT")
            with self.trace_lock, (self.folder / "api-trace.jsonl").open("ab") as stream:
                stream.write((json.dumps({"method": "POST", "path": suffix, "status": response.status,
                                         "bytes": len(data), "sha256": sha(data), "request_sha256": sha(raw)})+"\n").encode())
            if response.status not in expected:
                self.save("http-failure-"+str(time.time_ns())+".json", data)
            require(response.status in expected, "HTTP_POST:"+suffix+":"+str(response.status)+":"+data[:600].decode("utf-8", errors="replace"))
            return response.status, json.loads(data), data
        finally:
            client.close()

    def post(self, suffix, body, key=None, expected=(200,)):
        return self.post_raw(suffix, body, key or "d28-approved-"+uuid.uuid4().hex, expected)

    def before(self):
        owner = json.loads((ROOT/"runtime/d9/http-owner.json").read_bytes())
        require(owner["version"]=="0.18.0rc4", "INITIAL_VERSION")
        lifecycle=ConsoleLifecycle(ROOT, expected_version=owner["version"])
        self.save("before/platform.json", lifecycle.status())
        self.handshake(lifecycle,"before")
        tasks,raw=self.get("tasks");self.save("before/tasks.json",raw)
        projects,raw=self.get("projects");self.save("before/projects.json",raw)
        require(len(tasks["items"])==11 and len(projects["items"])==3,"INITIAL_OBJECTS_CHANGED")
        require(all(row["status"] in TERMINAL and row["observed_status"]==row["status"]
                    and row["cleanup_state"]=="released_evidence_retained" and row["exit_confirmed"] for row in tasks["items"]),"INITIAL_RESPONSIBILITY")
        for source in projects["items"]:
            _,raw=self.get("projects/"+source["id"]);self.save("before/projects/"+source["id"]+".json",raw)

    def upgrade(self,label="upgrade"):
        owner=json.loads((ROOT/"runtime/d9/http-owner.json").read_bytes())
        lifecycle=ConsoleLifecycle(ROOT,expected_version=owner["version"])
        self.save(label+"/stop.json",lifecycle.stop())
        lifecycle=ConsoleLifecycle(ROOT)
        self.save(label+"/start.json",lifecycle.start())
        self.handshake(lifecycle,label)
        catalog,raw=self.get("calibration/catalog");self.save(label+"/catalog-before-schema.json",raw)
        self.save(label+"/schema-get-observation.json",{"ready":catalog["assessment_schema_ready"],"get_created_table":False})

    def schema(self):
        from product_console.security.assessment_manage import prepare
        value=prepare(ROOT);self.save("schema-preparation.json",value)
        require(value["prepared"],"SCHEMA_NOT_PREPARED")

    def wait_task(self, tid, label):
        deadline=time.monotonic()+420
        while time.monotonic()<deadline:
            state,raw=self.get("tasks/"+tid)
            if state["status"] in TERMINAL:
                self.save(label+"/final-state.json",raw)
                for name,ref in state["artifacts"].items():
                    data=self.http(f"/api/security/v1/tasks/{tid}/artifacts/{name}")
                    require(len(data)==ref["bytes"] and sha(data)==ref["sha256"],"ARTIFACT_CHANGED")
                    self.save(label+"/"+name,data)
                require(state["status"]==state["observed_status"]=="completed" and state["cleanup_state"]=="released_evidence_retained"
                        and state["exit_confirmed"],"CALIBRATION_NOT_COMPLETED:"+tid+":"+str(state.get("error")))
                return state
            require(state["observed_status"]!="execution_unknown","TASK_RESPONSIBILITY_UNKNOWN:"+tid)
            time.sleep(.25)
        raise AssertionError("TASK_WAIT_EXCEEDED")

    def run_calibrations(self):
        self.handshake(ConsoleLifecycle(ROOT),"calibrations")
        catalog,_=self.get("calibration/catalog")
        require(catalog["assessment_schema_ready"],"SCHEMA_NOT_READY")
        created=[]
        for dataset_id in DATASETS:
            dataset=load(ROOT,dataset_id)
            finished=self.folder/"calibrations"/dataset_id/"evaluation.json"
            if finished.is_file():
                evaluation=json.loads(finished.read_bytes())
                require(evaluation["dataset_sha256"]==dataset["sha256"],"RESUME_DATASET_CHANGED")
                created.append({"dataset_id":dataset_id,"snapshot_id":evaluation["snapshot_id"],"task_id":evaluation["task_id"],
                                "evaluation_id":evaluation["id"],"groups":evaluation["groups"]})
                continue
            body={"schema":"security-calibration-import/v1","expected_dataset_sha256":dataset["sha256"]}
            saved_import=self.folder/"calibrations"/dataset_id/"import.json"
            if saved_import.is_file():
                imported=json.loads(saved_import.read_bytes())
            else:
                key="d28-import-"+uuid.uuid4().hex
                _,imported,raw=self.post("calibration/datasets/"+dataset_id+"/import",body,key)
                self.save("calibrations/"+dataset_id+"/import.json",raw)
                _,replayed,_=self.post("calibration/datasets/"+dataset_id+"/import",body,key)
                require(imported==replayed,"IMPORT_REPLAY_CHANGED")
            sid=imported["snapshot"]["id"]
            detail,_=self.get("projects/"+sid)
            require(detail["snapshot"]["source_scope"]=="platform-fixed-calibration"
                    and detail["snapshot"]["calibration"]=={"dataset_id":dataset_id,"dataset_sha256":dataset["sha256"]},"SOURCE_PURPOSE")
            method="semgrep" if dataset["engine"]=="semgrep-ce" else "osv"
            ready,raw=self.get("projects/"+sid+"/"+method+"-readiness")
            readiness_path=self.folder/"calibrations"/dataset_id/"readiness.json"
            if not readiness_path.exists():self.save("calibrations/"+dataset_id+"/readiness.json",raw)
            require(ready["ready"],"ENGINE_NOT_READY:"+method)
            if method=="semgrep":
                body={"schema":"security-run-request/v3","snapshot_id":sid,"expected_plan_sha256":ready["expected_plan_sha256"],
                      "expected_image_id":ready["tool"]["image_id"],"expected_rule_pack_sha256":ready["rule_pack"]["sha256"],
                      "engines":["semgrep-ce"],"local_confirmed":True}
            else:
                body={"schema":"security-run-request/v2","snapshot_id":sid,"expected_plan_sha256":ready["expected_plan_sha256"],
                      "expected_tool_sha256":ready["tool"]["expected_sha256"],"engines":["osv-scanner"],"network_confirmed":True}
            key="d28-calibration-"+uuid.uuid4().hex
            tid="st-"+uuid.uuid5(uuid.NAMESPACE_URL,ConsoleLifecycle(ROOT).workspace+":"+method+":"+key).hex
            intent={"task_id":tid,"snapshot_id":sid,"dataset_id":dataset_id,"key":key,"payload":body}
            with (self.folder/"created-intents.jsonl").open("ab") as stream:stream.write((json.dumps(intent)+"\n").encode())
            _,admitted,raw=self.post("tasks",body,key,expected=(202,));self.save("calibrations/"+dataset_id+"/admission.json",raw)
            require(admitted["id"]==tid,"TASK_ID_BINDING")
            self.wait_task(tid,"calibrations/"+dataset_id)
            request=json.loads((self.folder/"calibrations"/dataset_id/"request.json").read_bytes())
            require(request["snapshot"]["calibration"]==detail["snapshot"]["calibration"],"TASK_PURPOSE_MISSING")
            body={"schema":"security-calibration-evaluate/v1","expected_dataset_sha256":dataset["sha256"],"task_id":tid}
            key="d28-evaluation-"+uuid.uuid4().hex
            _,evaluation,raw=self.post("calibration/datasets/"+dataset_id+"/evaluate",body,key)
            self.save("calibrations/"+dataset_id+"/evaluation.json",raw)
            _,replayed,_=self.post("calibration/datasets/"+dataset_id+"/evaluate",body,key)
            require(evaluation==replayed,"EVALUATION_REPLAY_CHANGED")
            require(len(evaluation["cases"])==len(dataset["cases"]),"ORACLE_UNIT_COUNT")
            require([row["case"] for row in evaluation["cases"]]==dataset["cases"],"FROZEN_LABEL_CHANGED")
            require(sum(sum(group["counts"].values()) for group in evaluation["groups"])==len(dataset["cases"]),"SCORE_DENOMINATOR")
            require(evaluation["overall_accuracy"] is None,"INCOMPATIBLE_STRATA_AGGREGATED")
            created.append({"dataset_id":dataset_id,"snapshot_id":sid,"task_id":tid,"evaluation_id":evaluation["id"],"groups":evaluation["groups"]})
        self.save("calibrations/result.json",{"completed":True,"items":created,"applications_executed":False})

    def api_cases(self):
        self.handshake(ConsoleLifecycle(ROOT),"api")
        created=json.loads((self.folder/"calibrations/result.json").read_bytes())["items"]
        sast=created[0];sid=sast["snapshot_id"]
        listing,_=self.get("projects/"+sid+"/findings")
        require(listing["items"],"NO_CALIBRATION_OBSERVATION_FOR_REVIEW")
        issue=listing["items"][0]["id"]
        assessment,raw=self.get("projects/"+sid+"/findings/"+issue+"/assessment");self.save("api/initial-assessment.json",raw)
        occurrence=assessment["occurrences"][0]
        require(occurrence["explanation"]["review_write_authority"] is False
                and occurrence["explanation"]["evidence"]["source"]["sha256"]==occurrence["source"]["sha256"],"EXPLANATION_AUTHORITY_OR_SOURCE")
        body={"schema":"security-review-request/v1","occurrence_id":occurrence["id"],"expected_result_sha256":occurrence["result_ref"]["sha256"],
              "expected_previous_id":None,"decision":"needs_context","reason":"阶段6工程验收专用，不作实际项目结论。",
              "evidence_note":"核对来源和追加机制；原分类保持candidate_only。","origin":"automated_acceptance"}
        path="projects/"+sid+"/findings/"+issue+"/reviews"
        key="d28-review-"+uuid.uuid4().hex
        _,first,raw=self.post(path,body,key);self.save("api/review-first.json",raw)
        _,replayed,_=self.post(path,body,key);require(first==replayed,"REVIEW_REPLAY")
        _,second,raw=self.post(path,{**body,"expected_previous_id":first["id"],"decision":"false_positive"});self.save("api/review-second.json",raw)
        self.post(path,body,expected=(409,))
        wrong={**body,"expected_previous_id":second["id"],"expected_result_sha256":"0"*64}
        self.post(path,wrong,expected=(409,))
        race=[]
        def submit(number):
            race_body={**body,"expected_previous_id":second["id"],"reason":"工程并发对照"+str(number)}
            key="d28-race-"+uuid.uuid4().hex
            response=self.post_raw(path,race_body,key,expected=(200,409))
            return {"status":response[0],"value":response[1]}
        with ThreadPoolExecutor(max_workers=2) as pool:race=list(pool.map(submit,(1,2)))
        require(sorted(row["status"] for row in race)==[200,409],"COMPARE_AND_APPEND_RACE")
        self.save("api/concurrent-reviews.json",race)
        history,raw=self.get(path);self.save("api/review-history.json",raw)
        require(sorted(row["revision"] for row in history["items"])==[1,2,3],"REVIEW_HISTORY_OVERWRITTEN")
        details,raw=self.get("projects/"+sid+"/findings/"+issue+"/assessment");self.save("api/assessment-after-reviews.json",raw)
        require(all(row["classification"]=="candidate_only" for row in details["occurrences"]),"ORIGINAL_PROMOTED")
        body_eval={"schema":"security-calibration-evaluate/v1","expected_dataset_sha256":load(ROOT,sast["dataset_id"])["sha256"],"task_id":sast["task_id"]}
        _,after,raw=self.post("calibration/datasets/"+sast["dataset_id"]+"/evaluate",body_eval);self.save("api/evaluation-after-opinions.json",raw)
        before=json.loads((self.folder/"calibrations"/sast["dataset_id"]/"evaluation.json").read_bytes())
        require(before["groups"]==after["groups"] and before["cases"]==after["cases"],"OPINIONS_ALTERED_ORACLE_SCORE")
        real,_=self.get("projects/"+PY+"/findings?engine=semgrep-ce")
        real_id=real["items"][0]["id"]
        real_detail,raw=self.get("projects/"+PY+"/findings/"+real_id+"/assessment");self.save("api/actual-project-assessment.json",raw)
        require(all(value is None for name,value in real_detail["accuracy"].items() if name!="reason"),"ACTUAL_PROJECT_FAKE_ACCURACY")
        real_occ=real_detail["occurrences"][0]
        self.post("projects/"+PY+"/findings/"+real_id+"/reviews",{**body,"occurrence_id":real_occ["id"],"expected_result_sha256":real_occ["result_ref"]["sha256"]},expected=(409,))
        self.post("calibration/datasets/"+sast["dataset_id"]+"/evaluate",{**body_eval,"task_id":"st-7905cd75270655719bdf7da3a0bc52dc"},expected=(409,))
        self.post("calibration/datasets/"+sast["dataset_id"]+"/evaluate",{**body_eval,"expected_dataset_sha256":"0"*64},expected=(409,))
        self.save("api/result.json",{"passed":True,"review_source":sid,"issue_id":issue,"occurrence_id":occurrence["id"],
                                     "revision_count":3,"concurrency_statuses":[row["status"] for row in race],"original_project_scores_unknown":True})

    def restart(self):
        self.handshake(ConsoleLifecycle(ROOT),"restart/before")
        before={}
        for endpoint in ("tasks","projects","calibration/catalog"):
            value,raw=self.get(endpoint);before[endpoint]=value;self.save("restart/before/"+endpoint.replace("/","-")+".json",raw)
        lifecycle=ConsoleLifecycle(ROOT);self.save("restart/stop.json",lifecycle.stop());self.save("restart/start.json",lifecycle.start())
        self.handshake(lifecycle,"restart/after")
        for endpoint,expected in before.items():
            value,raw=self.get(endpoint);self.save("restart/after/"+endpoint.replace("/","-")+".json",raw)
            require(value==expected,"RESTART_CHANGED:"+endpoint)
        old=json.loads((self.folder/"before/tasks.json").read_bytes())["items"]
        value,_=self.get("tasks");by_id={row["id"]:row for row in value["items"]}
        require(all(by_id[row["id"]]==row for row in old),"OLD_TASK_CHANGED")
        for item in json.loads((self.folder/"before/projects.json").read_bytes())["items"]:
            value,raw=self.get("projects/"+item["id"]);self.save("restart/old-projects/"+item["id"]+".json",raw)
            require(value==json.loads((self.folder/"before/projects"/(item["id"]+".json")).read_bytes()),"OLD_SOURCE_PLAN_CHANGED")
        self.save("restart/result.json",{"passed":True,"old_tasks_unchanged":len(old),"new_tasks":len(by_id)-len(old),"catalog_reviews_evaluations_equal":True})


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase",choices=("before","upgrade","schema","run_calibrations","api_cases","restart"))
    parser.add_argument("--folder",type=Path,required=True);parser.add_argument("--execute",action="store_true")
    parser.add_argument("--label",default="upgrade")
    args=parser.parse_args()
    if not args.execute:
        print(json.dumps({"executed":False,"phase":args.phase}));return 0
    acceptance=Acceptance(args.folder)
    try:
        if args.phase=="upgrade":
            require(args.label.replace('-','').isalnum() and args.label.isascii(),"LABEL_SCOPE")
            acceptance.upgrade(args.label)
        else:getattr(acceptance,args.phase)()
    except Exception as exc:
        acceptance.save("failure-"+args.phase+"-"+str(time.time_ns())+".json",{"error":str(exc),"type":type(exc).__name__,"traceback":traceback.format_exc()})
        raise
    print(json.dumps({"phase":args.phase,"passed":True,"folder":str(args.folder),"version":__version__}));return 0


if __name__=="__main__":raise SystemExit(main())
