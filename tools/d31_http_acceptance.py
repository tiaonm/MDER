"""Live Stage8B acceptance only on local console and fixed header fixtures."""
import argparse
import base64
from collections import Counter
from datetime import datetime,timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import subprocess
import time
import traceback
import uuid
from product_console import __version__
from product_console.__main__ import ConsoleLifecycle
from product_console.environment import read_credentials
from product_console.local_projects import save_new
from product_console.store import Store
from product_console.security.contracts import encoded,digest
from tools.run_d31_authorized import ROOT,folder,require,save

class Acceptance:
    def __init__(self,root):
        self.root=folder(root);self.cookie=self.csrf=None
    def handshake(self):
        identity,self.cookie,self.csrf=ConsoleLifecycle(ROOT).handshake()
        return identity
    def request(self,path,body=None,key=None,expected=(200,),*,authenticate=True,origin=None):
        require(path in ("/","/api/session") or path.startswith("/api/security/v1/"),"API_SCOPE")
        c=http.client.HTTPConnection("127.0.0.1",18769,timeout=90)
        raw=None if body is None else encoded(body)
        headers={}
        if authenticate and self.cookie:headers["Cookie"]=self.cookie
        if body is not None:
            headers.update({"Content-Type":"application/json","Origin":origin or "http://127.0.0.1:18769",
                "X-Console-CSRF":self.csrf or "","Idempotency-Key":key or "d31-"+uuid.uuid4().hex})
        try:
            c.request("GET" if body is None else "POST",path,body=raw,headers=headers)
            r=c.getresponse();data=r.read(48*1024*1024+1);require(len(data)<=48*1024*1024,"API_LIMIT")
            with (self.root/"api-trace.jsonl").open("ab") as f:
                f.write(encoded({"path":path,"method":"GET" if body is None else "POST","status":r.status,
                                 "response_sha256":digest(data),"bytes":len(data),
                                 "request_sha256":digest(raw) if raw is not None else None})+b"\n")
            if r.status not in expected:
                save(self.root/("http-failure-"+str(time.time_ns())+".json"),data)
                raise AssertionError("HTTP_STATUS:"+str(r.status)+":"+path+":"+data[:500].decode("utf-8",errors="replace"))
            return r.status,None if '/artifacts/' in path else json.loads(data),data
        finally:c.close()
    def get(self,suffix):
        return self.request("/api/security/v1/"+suffix)[1:]
    def post(self,suffix,body,key=None,expected=(200,)):
        return self.request("/api/security/v1/http/"+suffix,body,key,expected)
    def snapshot(self,label):
        directory=self.root/label
        self.handshake()
        for name in ("tasks","projects"):
            value,raw=self.get(name);save(directory/(name+".json"),raw)
            if name=="projects":
                for row in value["items"]:
                    detail,raw=self.get("projects/"+row["id"]);save(directory/"sources"/(row["id"]+".json"),raw)
        store=Store.from_root(ROOT,"d31-acceptance-readonly")
        with store.connect() as db:
            facts={}
            for table in ("security_assessments","security_retests"):
                rows=db.execute("SELECT kind,id,payload,payload_sha256 FROM "+table+" WHERE workspace=%s ORDER BY kind,id",
                                (store.workspace,)).fetchall()
                facts[table]=rows
            save(directory/"old-persistent-records.json",facts)
        return {"tables":{k:dict(Counter(row["kind"] for row in v)) for k,v in facts.items()}}
    def before(self,label):
        owner=json.loads((ROOT/"runtime/d9/http-owner.json").read_bytes())
        life=ConsoleLifecycle(ROOT,expected_version=owner["version"])
        identity,self.cookie,self.csrf=life.handshake()
        save(self.root/label/"identity.json",identity)
        for name in ("tasks","projects"):
            value,raw=self.get(name);save(self.root/label/(name+".json"),raw)
            if name=="projects":
                for row in value["items"]:
                    _,raw=self.get("projects/"+row["id"]);save(self.root/label/"sources"/(row["id"]+".json"),raw)
        store=Store.from_root(ROOT,"d31-acceptance-readonly")
        with store.connect() as db:
            facts={}
            for table in ("security_assessments","security_retests"):
                facts[table]=db.execute("SELECT kind,id,payload,payload_sha256 FROM "+table+" WHERE workspace=%s ORDER BY kind,id",
                                       (store.workspace,)).fetchall()
            save(self.root/label/"old-persistent-records.json",facts)
        admin=read_credentials(ROOT)["admin"];private=self.root/"private";private.mkdir(exist_ok=True)
        dump=private/"database-before.dump"
        if not dump.exists():
            env={**os.environ,"PGPASSWORD":admin["password"],"PGCLIENTENCODING":"UTF8"}
            args=[str(ROOT/"tools/postgres16/pgsql/bin/pg_dump.exe"),"--host",admin["host"],"--port",str(admin["port"]),
                  "--username",admin["user"],"--dbname",admin["dbname"],"--format=custom","--no-password","--file",str(dump)]
            p=subprocess.run(args,env=env,capture_output=True,timeout=120,creationflags=subprocess.CREATE_NO_WINDOW)
            env.pop("PGPASSWORD",None);save(private/"pg-dump.stderr.log",p.stderr)
            require(p.returncode==0 and dump.stat().st_size>0,"DATABASE_BACKUP")
            save(private/"backup.json",{"bytes":dump.stat().st_size,"sha256":digest(dump.read_bytes()),
                                      "restoration_tested":False,"customer_export":False})
        report={"old_version":owner["version"],"tables":{k:dict(Counter(row["kind"] for row in v)) for k,v in facts.items()}}
        save(self.root/label/"result.json",report);return report
    def upgrade(self,label):
        owner=json.loads((ROOT/"runtime/d9/http-owner.json").read_bytes())
        stopped=ConsoleLifecycle(ROOT,expected_version=owner["version"]).stop()
        save(self.root/label/"stop.json",stopped)
        started=ConsoleLifecycle(ROOT).start()
        save(self.root/label/"start.json",started)
        identity=self.handshake();save(self.root/label/"identity.json",identity)
        _,session,_=self.request("/api/session")
        require(session["version"]==__version__,"VERSION_BINDING")
        return {"version":__version__,"started":True}
    def payload(self,normal):
        value=json.loads((ROOT/"calibration/http-headers-v1"/("normal.har" if normal else "positive.har")).read_bytes())
        value["log"]["creator"]={"name":"platform-header-projection","version":"1"}
        for entry in value["log"]["entries"]:
            for row in entry["response"]["headers"]:
                if row["name"]=="content-security-policy":row["value"]="[redacted-present]"
                if row["name"]=="set-cookie":row["value"]="cookie_0=redacted; HttpOnly; Path=/" if normal else "cookie_0=redacted; Path=/"
        return {"schema":"security-http-intake/v1","name":"D31独立API正常对照" if normal else "D31独立API正例",
            "target_version":"http-headers-v1 hand-authored; not a deployed target","source_kind":"calibration",
            "collector":"固定人工头部事实，API接线验收，非实际项目采集","captured_at":"2026-10-30T00:00:00Z",
            "headers_complete":True,"redaction_confirmed":True,"local_original_sha256":None,
            "original_entry_count":1,"excluded_entry_count":0,
            "har_base64":base64.b64encode(encoded(value)).decode("ascii")}
    def admit(self,label,normal=False,body_override=None):
        self.handshake();prefix=self.root/label
        body=self.payload(normal) if body_override is None else body_override
        key="d31-source-"+uuid.uuid4().hex
        _,source,raw=self.post("sources",body,key,expected=(201,));save(prefix/"source.json",raw)
        _,replay,raw=self.post("sources",body,key,expected=(201,));require(source==replay,"SOURCE_REPLAY")
        sid=source["source"]["id"];plan=source["plan"]
        require(len(plan["methods"])==3 and all(m["reason"] and m["conditions"] and m["gaps"] for m in plan["methods"]),"PLATFORM_PLAN")
        confirm={"schema":"security-http-confirm/v1","source_sha256":source["source"]["har_sha256"],
                 "plan_sha256":plan["sha256"],"confirmed":True}
        _,approval,raw=self.post("sources/"+sid+"/confirm",confirm);save(prefix/"approval.json",raw)
        ready,_=self.get("http/catalog");save(prefix/"readiness.json",ready);require(ready["readiness"]["ready"],"TOOL_READINESS")
        run={"schema":"security-http-run/v1","source_id":sid,"approval_id":approval["id"],
             "source_sha256":confirm["source_sha256"],"plan_sha256":plan["sha256"],
             "tool_receipt_sha256":ready["readiness"]["receipt_sha256"],"confirm_no_target_requests":True}
        key="d31-run-"+uuid.uuid4().hex
        save(prefix/"run-intent.json",{"key":key,"body":run})
        _,task,raw=self.post("tasks",run,key,expected=(202,));save(prefix/"admission.json",raw)
        _,replay,raw=self.post("tasks",run,key,expected=(202,))
        require(task["id"]==replay["id"],"TASK_REPLAY_ID")
        save(prefix/"admission-replay.json",raw)
        return task["id"]
    def wait(self,tid,label,*,cancel=False):
        self.handshake();limit=time.monotonic()+420;sent=False
        while time.monotonic()<limit:
            state,raw=self.get("http/tasks/"+tid)
            if cancel and not sent and state["status"]=="running" and state.get("started_at"):
                save(self.root/label/"running-before-cancel.json",raw)
                _,ack,raw=self.post("tasks/"+tid+"/stop",{"schema":"security-http-control/v1"})
                save(self.root/label/"cancel-ack.json",raw);sent=True
            if state["status"] in {"completed","failed","cancelled","timed_out","execution_unknown"}:
                save(self.root/label/"final-state.json",raw)
                for name in state["artifacts"]:
                    _,_,data=self.request("/api/security/v1/http/tasks/"+tid+"/artifacts/"+name)
                    meta=state["artifacts"][name]
                    require(len(data)==meta["bytes"] and digest(data)==meta["sha256"],"DOWNLOADED_ARTIFACT_CHANGED")
                    save(self.root/label/"artifacts"/name,data)
                return state,sent
            time.sleep(.2)
        raise AssertionError("WAIT_TIMEOUT_RESPONSIBILITY_RETAINED")
    def normal(self,label,normal=False):
        tid=self.admit(label,normal)
        return self.assess(tid,label,normal)
    def ui(self,label):
        self.handshake()
        tasks=self.get('http/tasks')[0]['items']
        ready=self.get('http/catalog')[0]['readiness']
        rows=[x for x in tasks if x['request']['source_id']=='hs-649026a895e1300a5c465d9bbf392450'
              and x['request']['tool_receipt_sha256']==ready['receipt_sha256']]
        require(len(rows)==1,'UI_TASK_BINDING')
        return self.assess(rows[0]['id'],label,False)
    def assess(self,tid,label,normal=False):
        state,_=self.wait(tid,label)
        require(state["status"]=="completed" and state["exit_confirmed"],"METHOD_NOT_COMPLETED:"+str(state.get("error")))
        result=state["result"];observed=sorted({r["alert_ref"] for r in result["observations"]})
        expected=[] if normal else ["10010","10021","10038-1"]
        for row in result["observations"]:
            value,raw=self.get("http/tasks/"+tid+"/observations/"+row["id"])
            require(value["source_sha256"]==state["request"]["source_sha256"],"EVIDENCE_SHA")
            save(self.root/label/"locations"/(row["id"]+".json"),raw)
        report={"task_id":tid,"workflow_passed":True,"expected_header_facts":expected,
                "observed_rules":observed,"not_reported_facts":sorted(set(expected)-set(observed)),
                "unexpected_rules":sorted(set(observed)-set(expected)),"accuracy_generalized":False}
        save(self.root/label/"result.json",report);return report
    def cancel(self,label):
        tid=self.admit(label,False);state,sent=self.wait(tid,label,cancel=True)
        require(sent and state["status"]=="cancelled" and state["exit_confirmed"],"ACTUAL_CANCEL_NOT_COVERED_OR_UNCONFIRMED")
        events=ROOT/"runtime/security/http/v1"
        report={"task_id":tid,"actual_running_observed":True,"cancel_requested":state["cancel_requested"],
                "status":state["status"],"exit_confirmed":state["exit_confirmed"]}
        save(self.root/label/"result.json",report);return report
    def multi(self,label):
        body=self.payload(False);har=json.loads(base64.b64decode(body['har_base64']))
        normal=json.loads(base64.b64decode(self.payload(True)['har_base64']))
        har['log']['entries'].extend(normal['log']['entries'])
        body.update(name='D31两个固定材料的消息映射对照',original_entry_count=2,
                    har_base64=base64.b64encode(encoded(har)).decode())
        save(self.root/label/'frozen-expectation.json',{'entries':2,'distinct_import_message_ids':2,
            'candidate_only_entry':0,'basis':'original positive plus normal fixture, unchanged headers and empty bodies'})
        tid=self.admit(label,body_override=body);state,_=self.wait(tid,label)
        require(state['status']=='completed' and state['exit_confirmed'],'MULTI_NOT_COMPLETED')
        result=state['result'];mapping=result['entry_map']
        require(len(mapping)==2 and len({row['message_id'] for row in mapping})==2,'MULTI_IDS')
        require(all(row['source_pointer']=='/log/entries/0/response/headers' for row in result['observations']),'MULTI_CANDIDATE_BINDING')
        require({r['alert_ref'] for r in result['observations']}=={'10010','10038-1'},'MULTI_FROZEN_RULES')
        report={'passed':True,'task_id':tid,'entries':2,'distinct_message_ids':2,'candidate_entry_indices':[0],
                'not_reported_fact':'10021 remains a method gap, not a workflow pass claim'}
        save(self.root/label/'result.json',report);return report
    def negatives(self,label):
        self.handshake();results=[]
        bad=self.payload(False);bad["unexpected"]=True
        self.post("sources",bad,expected=(400,));results.append("unknown_field_rejected")
        bad=self.payload(False);bad["schema"]="unknown/v0"
        self.post("sources",bad,expected=(400,));results.append("unknown_schema_rejected")
        bad=self.payload(False);h=json.loads(base64.b64decode(bad["har_base64"]));h["log"]["entries"][0]["request"]["url"]="http://127.0.0.1:18769/"
        bad["har_base64"]=base64.b64encode(encoded(h)).decode()
        self.post("sources",bad,expected=(400,));results.append("foreign_origin_rejected_before_engine")
        self.request("/api/security/v1/http/catalog",authenticate=False,expected=(401,));results.append("no_session_rejected")
        self.request("/api/security/v1/http/sources",self.payload(False),origin="http://foreign.invalid",expected=(403,));results.append("foreign_origin_control_rejected")
        report={"passed":True,"cases":results};save(self.root/label/"result.json",report);return report
    def restart(self,label):
        self.handshake();before,raw=self.get("http/tasks");save(self.root/label/"tasks-before.json",raw)
        require(all(x["exit_confirmed"] for x in before["items"]),"RESTART_WITH_RESPONSIBILITY")
        sources,raw=self.get("http/sources");save(self.root/label/"sources-before.json",raw)
        identity=self.handshake()
        save(self.root/label/"stop.json",ConsoleLifecycle(ROOT).stop())
        save(self.root/label/"start.json",ConsoleLifecycle(ROOT).start())
        after_identity=self.handshake();require(identity["instance_id"]!=after_identity["instance_id"],"NEW_INSTANCE")
        after,raw=self.get("http/tasks");save(self.root/label/"tasks-after.json",raw);require(before==after,"TASK_HISTORY_CHANGED")
        new_sources,raw=self.get("http/sources");save(self.root/label/"sources-after.json",raw);require(sources==new_sources,"SOURCE_HISTORY_CHANGED")
        report={"passed":True,"tasks":len(after["items"]),"sources":len(sources["items"]),"new_instance":True}
        save(self.root/label/"result.json",report);return report

    def bindings(self,label):
        self.handshake()
        intent=json.loads((self.root/"api-normal-01/run-intent.json").read_bytes())
        body=intent["body"]; initial=self.get("http/tasks")[0]
        outcomes=[]
        for name,changes,code in [
            ("source_binding",{"source_sha256":"0"*64},409),
            ("plan_binding",{"plan_sha256":"0"*64},409),
            ("tool_receipt_binding",{"tool_receipt_sha256":"0"*64},409),
            ("explicit_no_request_confirmation",{"confirm_no_target_requests":False},400)]:
            _,value,raw=self.post("tasks",{**body,**changes},expected=(code,))
            save(self.root/label/(name+".json"),raw);outcomes.append(name)
        self.post("tasks",{**body,"plan_sha256":"0"*64},intent["key"],expected=(409,))
        outcomes.append("same_key_changed_body_rejected")
        after=self.get("http/tasks")[0];require(initial==after,"INVALID_REQUEST_CREATED_TASK")
        report={"passed":True,"cases":outcomes,"no_task_created":True}
        save(self.root/label/"result.json",report);return report

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("action",choices=["before","upgrade","negatives","bindings","ui","multi","positive","normal","cancel","restart","snapshot"])
    p.add_argument("--folder",type=Path,required=True);p.add_argument("--label",required=True);a=p.parse_args()
    require(a.label.replace("-","").isalnum(),"LABEL");obj=Acceptance(a.folder)
    try:
        if a.action in ("positive","normal"):out=obj.normal(a.label,a.action=="normal")
        else:out=getattr(obj,a.action)(a.label)
        print(json.dumps(out,ensure_ascii=False));return 0
    except Exception:
        raw=traceback.format_exc();save(obj.root/a.label/("failure-"+str(time.time_ns())+".log"),raw.encode())
        print(raw);return 1

if __name__=="__main__":raise SystemExit(main())

