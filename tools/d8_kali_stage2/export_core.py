"""Three-gate offline export. No target access. Fixture exports stay fixtures."""
from __future__ import annotations
import ast
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import re
import struct
import uuid
import zipfile
import artifact_contract as contract
from evaluate import evaluate_case, ordinary, relative, strict_json, timestamp
from shape_scan import scan_public_zip

class DeliveryBlocked(RuntimeError):
    pass

def need(value,reason):
    if not value: raise DeliveryBlocked(reason)

def sha(raw): return hashlib.sha256(raw).hexdigest()

def require_closed_fields(value,schema):
    need(type(value) is dict and type(schema) is dict and set(value)==set(schema),"unknown_or_missing_derived_field")
    for key,expected in schema.items():
        if type(expected) is dict: require_closed_fields(value[key],expected)
        else: need(expected in (str,bool,int,float,type(None)) and type(value[key]) is expected,"derived_field_type_mismatch")

def checked_json(raw,kind):
    value=strict_json(raw);contract.validate_named(value,kind);return value

def descriptor(name,raw): return {"path":name,"sha256":sha(raw),"size_bytes":len(raw)}

def file_set(root):
    ordinary(root,directory=True);data={};seen=set()
    for p in sorted(root.rglob("*")):
        ordinary(p,directory=p.is_dir())
        if p.is_file():
            name=relative(p.relative_to(root).as_posix())
            need(name.casefold() not in seen,"casefold_collision");seen.add(name.casefold());data[name]=p.read_bytes()
    need(len(data)<=128 and sum(map(len,data.values()))<=8*1024*1024,"case_evidence_limit")
    return data

def scan_commitment(records):
    h=hashlib.sha256()
    for name,raw in sorted(records.items()):
        key=name.encode();h.update(len(key).to_bytes(8,"big")+key+len(raw).to_bytes(8,"big")+hashlib.sha256(raw).digest())
    return h.hexdigest()

def binding(case,metadata,allow_retest=True):
    contract.verify_frozen_contract_files(Path(__file__).parent)
    need(set(metadata)<={"workspace_root","producer_release","producer_baseline"},"unknown_export_metadata")
    data=file_set(case)
    need(all(n.startswith("original/") or n in {"capture-index.json","literal-scan.json","closure.json","runtime-cleanup.json"} for n in data),"unclassified_case_member")
    scope=strict_json(data["original/scope.json"])
    profile=checked_json(data["original/inputs/profile.json"],"profile")
    identity=checked_json(data["original/management/identities.json"],"identity")
    index=checked_json(data["capture-index.json"],"index")
    receipt=checked_json(data["literal-scan.json"],"literal")
    closure=checked_json(data["closure.json"],"closure")
    aid,nonce=scope["analysis_id"],scope["instance_nonce"]
    for value in (identity,index,closure): need(value["analysis_id"]==aid and value["instance_nonce"]==nonce,"cross_case_binding")
    need(scope["method_id"]==contract.METHOD and scope["profile_sha256"]==sha(data["original/inputs/profile.json"]),"profile_scope_binding")
    for key in ("profile_id","evidence_origin"): need(profile[key]==identity[key]==closure[key],"profile_identity_closure_binding")
    need(profile["execution_domain"]==identity["execution_domain"],"execution_domain_binding")
    origin=profile["evidence_origin"]
    need("runtime-cleanup.json" not in data or origin=="controlled_run","runtime_cleanup_requires_controlled_producer")
    sample=scope.get("sample_id")
    need(sample in {"V","N","F","I"},"declared_sample_required")
    need(profile["stage"]=="four-case" or sample=="V","sample_outside_stage")
    need((origin=="offline_fixture")== (profile["execution_domain"]=="offline_fixture"),"fixture_cannot_be_runtime")
    if origin=="controlled_run":
        need(profile["execution_domain"]=="docker" and profile["profile_id"]=="d8-kali-v1","runtime_profile_not_admitted")
        need("producer_release" in metadata and "producer_baseline" in metadata,"frozen_producer_required")
        workspace=Path(metadata["workspace_root"]).resolve();release=ordinary(Path(metadata["producer_release"]),directory=True)
        base=ordinary(Path(metadata["producer_baseline"]))
        need(release.resolve().is_relative_to(workspace/"releases") and base.resolve().is_relative_to(workspace/"runtime/d8/baselines"),"producer_location")
        raw=base.read_bytes();need(sha(raw)==scope["source_baseline_sha256"],"producer_baseline_binding")
        frozen=strict_json(raw)
        need(data.get("original/inputs/source-baseline.json")==raw,"public_producer_baseline_changed")
        need({p.relative_to(release).as_posix():sha(p.read_bytes()) for p in release.rglob("*") if p.is_file()}==frozen["files"],"producer_files_changed")
        need(re.search(r"(?m)^def main\(payload\)",(release/"guest.py").read_text(encoding="utf-8")) is not None,"producer_entry_missing")
    need([x["path"] for x in index["files"]]==sorted(n for n in data if n.startswith("original/")),"sealed_set_mismatch")
    for row in index["files"]:
        name=relative(row["path"]);need(row==descriptor(name,data[name]),"sealed_bytes_changed")
    collection=strict_json(data["original/http/collection.json"]);ids={x["request_id"] for x in collection["requests"]}
    fixed={"original/scope.json","original/inputs/profile.json","original/inputs/binding.json","original/management/identities.json","original/session/audit.jsonl","original/http/collection.json"}
    if origin=="controlled_run":
        fixed.update({"original/management/kali-proof.json", "original/inputs/source-baseline.json", "original/inputs/source-lineage.json"})
        fixed.update("original/inputs/"+name for name in ("startup.yaml","business_rules.yaml","identity_data.yaml"))
        if sample=="F":fixed.update("original/repair/"+name for name in ("before.py","after.py","change.diff"))
    for n in (n for n in data if n.startswith("original/")):
        parts=n.split("/")
        need(n in fixed or len(parts)==4 and parts[:2]==["original","http"] and parts[2] in ids and parts[3] in {"observation.json","body.bin"}
             or sample=="F" and allow_retest and n.startswith("original/retest-baseline/"),"unclassified_original_member")
    sealed={row["path"]:data[row["path"]] for row in index["files"]};sealed["capture-index.json"]=data["capture-index.json"]
    need(receipt["passed"] is True and not receipt["finding_indexes"],"literal_scan_not_passed")
    issued=set()
    for entry in collection["requests"]:
        raw=data.get("original/http/"+entry["request_id"]+"/observation.json")
        if raw is not None:
            fp=strict_json(raw).get("response",{}).get("set_cookie_session_fp")
            if fp is not None:issued.add(fp)
    need(receipt["secret_slots_checked"]==2+len(issued),"literal_secret_slot_count_mismatch")
    need(receipt["files_scanned"]==len(sealed) and receipt["bytes_scanned"]==sum(map(len,sealed.values())) and receipt["content_set_sha256"]==scan_commitment(sealed),"literal_receipt_set_mismatch")
    need(timestamp(closure["finished_at"])>=timestamp(receipt["finished_at"]),"closure_precedes_scan")
    before={x["role"]:x for x in identity["processes"]};after={x["role"]:x for x in closure["processes"]}
    need(len(identity["processes"])==len(closure["processes"])==2 and set(before)==set(after)=={"target","collector"},"two_process_roles_required")
    need(before["target"]["resource_ref"]!=before["collector"]["resource_ref"],"process_resources_not_distinct")
    for role in before:
        for key in ("role","resource_ref","pid","start_token"):need(before[role][key]==after[role][key],"forged_process_identity")
        need(after[role]["exit_code"]==0 and all(after[role][k] is True for k in ("exited","original_process_gone","endpoint_absent","domain_released","resource_removed")),"actual_stop_not_confirmed")
    need(closure["target_database_closed"] and not closure["pending_transaction"] and closure["temporary_files_absent"] and closure["private_material_domain_released"] and closure["network_removed"] and closure["confirmed"],"cleanup_not_confirmed")
    if origin=="controlled_run":
        from kali_proof import validate_proof
        proof=strict_json(data["original/management/kali-proof.json"])
        need(validate_proof(data,scope,identity,closure)==proof,"validated_kali_proof_binding")
    for item in closure["attempts"]:
        timestamp(item["at"]);need(item["role"]=="network" or item["resource_ref"]==before[item["role"]]["resource_ref"],"attempt_resource_mismatch")
    for role in before:need(any(x["role"]==role and x["action"]=="remove" and x["outcome"]=="confirmed" for x in closure["attempts"]),"remove_attempt_missing")
    need(any(x["role"]=="collector" and x["action"] in {"observe","remove"} and timestamp(x["at"])>=timestamp(receipt["finished_at"]) for x in closure["attempts"]),"collector_stop_after_scan_not_proven")
    result=evaluate_case(case);need(result["analysis_id"]==aid and result["instance_nonce"]==nonce,"observation_case_mismatch")
    retest={"status":"not_bound","baseline_analysis_id":None,"baseline_scope_sha256":None,"baseline_collection_sha256":None,"baseline_audit_sha256":None}
    if sample=="F":
        need(allow_retest,"nested_retest_not_allowed")
        base_case=case/"original/retest-baseline"
        base_data,_,base_scope,base_profile,_,base_result,_=binding(base_case,metadata,False)
        need(base_scope.get("sample_id")=="V" and base_result["normalized_code"]=="finding","baseline_not_confirmed_v")
        need(scope.get("retest_of")==base_scope["analysis_id"],"baseline_identity_mismatch")
        for key in ("source_baseline_sha256","profile_sha256","account_seed_sha256"):
            need(scope[key]==base_scope[key],"baseline_scope_contract_mismatch")
        need(profile==base_profile and base_scope["analysis_id"]!=scope["analysis_id"],"baseline_common_profile_mismatch")
        retest={"status":"bound","baseline_analysis_id":base_scope["analysis_id"],
                "baseline_scope_sha256":sha(base_data["original/scope.json"]),"baseline_collection_sha256":sha(base_data["original/http/collection.json"]),
                "baseline_audit_sha256":sha(base_data["original/session/audit.jsonl"])}
    return data,sealed,scope,profile,identity,result,retest

def report(result):
    view={k:result[k] for k in contract.schema_contract()["definitions"]["report"]["required"]}
    contract.validate_named(view,"report");result=view
    warning="离线夹具验证 · 非真实HTTP或V/N/F/I执行" if result["evidence_origin"]=="offline_fixture" else "受控自建靶场自测 · 未经独立复核"
    c=result["secret_verification"]
    lines=["# 安全检查结果 · d8_session_lab","","**"+warning+"**","","真实样例执行数："+str(result["real_sample_executions"])+" · 声明样例："+result["sample_id"],
           "目标：`d8_session_lab` · 批次 `"+result["analysis_id"]+"` · profile `"+result["profile_id"]+"`","",
           "统一判定："+result["verdict"]+"；原判定："+result["raw_verdict"],"正式请求："+str(result["formal_requests_executed"])+" / 20；请求数不等于能力数。","",
           "| 轮次 | 重放HTTP | TTL秒 | 服务端退出后状态 |","| --- | --- | --- | --- |"]
    for x in result["replay_observations"]:lines.append("| "+" | ".join(str(x[k]) for k in ("round","replay_status","ttl_seconds","server_state_after_logout"))+" |")
    lines += ["", "时间原件（直接引用服务端审计字段，不由渲染器计算时差）：", "",
              "| 轮次 | logout(seq) | 重放(seq) | logout开始UTC | logout结束UTC | 重放开始UTC | 重放结束UTC | logout会话年龄秒 | 重放会话年龄秒 | 客户端自登录响应完成秒 |",
              "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for x in result["timing"]:
        lines.append("| "+" | ".join("未交付" if x[k] is None else str(x[k]) for k in contract.TIMING["required"] if k not in {"logout_request_id", "replay_request_id"})+" |")
    lines += ["", "服务端会话年龄以原审计创建会话为起点；客户端年龄以成功登录响应完成为起点，两者不混用。审计未交付时保持未知。", "",
              "秘密核验范围：","","- "+str(c["sealed_literal_scanned"])+"个封存成员逐值扫描"+("；夹具批次仅代表测试回执。" if result["evidence_origin"]=="offline_fixture" else "，由实际秘密持有者执行。"),
              "- "+str(c["derived_closed_and_bound"])+"个后生/派生成员按封闭字段和来源核对。",
              "- 全包"+str(c["package_members_shape_scanned"])+"个成员做形态扫描；未做全包秘密逐值比对。","","缺口："+"；".join(result["not_covered"]),"","证据："]
    lines += ["- ["+x["path"]+"](./"+x["path"]+")" for x in result["evidence"]]
    lines += ["","[结构与来源映射](./provenance.v1.json) · [冻结schema](./schemas.v1.json) · [计划oracle](./oracle.v1.json)","",
              "平台RC7与模板v4未改；D8 Kali工具 "+contract.VERSION+" · 生成于 "+result["generated_at"],""]
    if result["retest"]["status"]=="bound":
        lines += ["复测基线：`"+result["retest"]["baseline_analysis_id"]+"`；绑定不代表修复成功，判定仍来自本次原件。",
                  "[原V范围](./original/retest-baseline/original/scope.json) · [原HTTP](./original/retest-baseline/original/http/collection.json) · [原审计](./original/retest-baseline/original/session/audit.jsonl)",""]
    return "\n".join(lines).encode()

def write_zip(members,path):
    with zipfile.ZipFile(path,"x",compression=zipfile.ZIP_STORED) as archive:
        for name,raw in sorted(members.items()):
            info=zipfile.ZipInfo(name,(1980,1,1,0,0,0));info.external_attr=0o100644<<16;archive.writestr(info,raw)

_FROZEN_REPORT=report

def raw_location(raw,infos,offset,length):
    for i,info in enumerate(infos):
        n,e=struct.unpack_from("<HH",raw,info.header_offset+26);start=info.header_offset+30+n+e
        if start<=offset and offset+length<=start+info.file_size:return i,"member_body",offset-start
        if info.header_offset+30<=offset and offset+length<=info.header_offset+30+n:return i,"member_name",offset-(info.header_offset+30)
    pos=raw.find(b"PK\x01\x02",infos[-1].header_offset+30+len(infos[-1].filename.encode())+infos[-1].file_size)
    for i,info in enumerate(infos):
        need(pos>=0,"canonical_zip_directory_missing");n,e,c=struct.unpack_from("<HHH",raw,pos+28)
        if pos+46<=offset and offset+length<=pos+46+n:return i,"member_name",offset-(pos+46)
        pos+=46+n+e+c
    raise DeliveryBlocked("unexplained_archive_region")

def shape_review(path,members,sealed,scope,identity):
    receipt=scan_public_zip(path);names=sorted(members)
    known={sha(raw) for raw in members.values()}
    known.update(scope[k] for k in ("source_baseline_sha256","profile_sha256","account_seed_sha256","fingerprint_salt_hex","instance_nonce","analysis_id"))
    known.update(p["resource_ref"] for p in identity["processes"])
    known.update(p["executable_sha256"] for p in identity["processes"])
    def add_kali_facts(prefix=""):
        profile=strict_json(sealed[prefix+"original/inputs/profile.json"])
        if profile["evidence_origin"]!="controlled_run":return
        from kali_proof import validate_proof,public_shape_facts
        source={n[len(prefix):]:r for n,r in members.items() if n.startswith(prefix) and (n[len(prefix):].startswith("original/") or n[len(prefix):] in {"capture-index.json","literal-scan.json","closure.json","runtime-cleanup.json"})}
        nested_scope=strict_json(source["original/scope.json"])
        nested_identity=checked_json(source["original/management/identities.json"],"identity")
        nested_closure=checked_json(source["closure.json"],"closure")
        proof=validate_proof(source,nested_scope,nested_identity,nested_closure)
        need(proof==strict_json(source["original/management/kali-proof.json"]),"shape_proof_binding")
        facts=public_shape_facts(proof)
        need(type(facts) is set and all(type(x) is str for x in facts),"invalid_public_shape_facts")
        known.update(facts)
        # binding() already requires this complete byte sequence to equal the frozen producer baseline.
        baseline=strict_json(source["original/inputs/source-baseline.json"])
        need(type(baseline.get("files")) is dict and all(re.fullmatch(r"[0-9a-f]{64}",x) for x in baseline["files"].values()),"invalid_baseline_shape_facts")
        known.update(baseline["files"].values())
    add_kali_facts()
    collection=strict_json(sealed["original/http/collection.json"])
    for entry in collection["requests"]:
        known.add(entry["request_id"])
        raw=sealed.get("original/http/"+entry["request_id"]+"/observation.json")
        if raw is not None:
            obs=strict_json(raw)
            for value in (obs.get("request",{}).get("session_fp"),obs.get("response",{}).get("set_cookie_session_fp")):
                if type(value) is str:known.add(value)
    base_prefix="original/retest-baseline/"
    if base_prefix+"original/scope.json" in sealed:
        add_kali_facts(base_prefix)
        base_scope=strict_json(sealed[base_prefix+"original/scope.json"])
        known.update(base_scope[k] for k in ("source_baseline_sha256","profile_sha256","account_seed_sha256","fingerprint_salt_hex","instance_nonce","analysis_id"))
        base_identity=strict_json(sealed[base_prefix+"original/management/identities.json"])
        for p in base_identity["processes"]:known.update((p["resource_ref"],p["executable_sha256"]))
        base_collection=strict_json(sealed[base_prefix+"original/http/collection.json"])
        for entry in base_collection["requests"]:
            known.add(entry["request_id"])
            raw=sealed.get(base_prefix+"original/http/"+entry["request_id"]+"/observation.json")
            if raw is not None:
                obs=strict_json(raw)
                for value in (obs.get("request",{}).get("session_fp"),obs.get("response",{}).get("set_cookie_session_fp")):
                    if type(value) is str:known.add(value)
    static=[]
    frozen_targets=[Path(__file__).parent/'targets'/name for name in ('v.py','n.py','f.py')]
    for source in [*Path(__file__).parent.glob("*.py"),*frozen_targets]:
        static.extend(x.value for x in ast.walk(ast.parse(source.read_text(encoding="utf-8"))) if isinstance(x,ast.Constant) and type(x.value) is str)
    rawzip=path.read_bytes()
    with zipfile.ZipFile(path) as archive:infos=archive.infolist()
    explanations=[]
    for hit in receipt["shape_hits"]:
        i,loc,offset=hit["member_index"],hit["location"],hit["byte_offset"]
        if loc=="archive_raw_bytes":i,loc,offset=raw_location(rawzip,infos,offset,hit["byte_length"])
        need(i is not None and i<len(names),"unclassified_shape_member");name=names[i]
        if loc=="member_name":
            need(hit['kind'] in {'lowercase_hex_64','long_base64'},'unexplained_credential_shape')
            basis="bound-member-name"
        else:
            need(loc=="member_body","unexpected_zip_metadata");part=members[name][offset:offset+hit["byte_length"]].decode("ascii")
            repair_sources={"original/repair/before.py":"targets/v.py","original/repair/after.py":"targets/f.py","original/repair/change.diff":"repair.diff"}
            if scope['sample_id']=='F' and name in repair_sources and members[name]==(Path(__file__).parent/repair_sources[name]).read_bytes() and hit['kind']!='private_key_marker':basis='exact-frozen-repair-source'
            elif hit["kind"] not in {"lowercase_hex_64","long_base64"}:raise DeliveryBlocked("unexplained_credential_shape")
            elif name not in sealed:basis="exact-derived-bytes"
            elif part in known or hit["kind"]=="long_base64" and any(part in fact for fact in known):basis="bound-public-fact"
            elif hit["kind"]=="long_base64" and (any(part in n for n in names) or any(part in x for x in static)):basis="bound-path-or-static"
            else:raise DeliveryBlocked("unexplained_shape_hit")
        explanations.append({**hit,"basis":basis})
    receipt.update(explanations=explanations,unexplained_hits=0);return receipt

def timing_projection(data,observation):
    raw=data.get("original/session/audit.jsonl")
    events={}
    if raw is not None:
        for line in raw.splitlines():
            if not line.strip():continue
            event=strict_json(line)
            need(type(event) is dict and type(event.get("request_id")) is str,"timing_audit_record_invalid")
            need(event["request_id"] not in events,"timing_audit_request_not_unique")
            events[event["request_id"]]=event
    rows=[]
    for replay in observation["replay_observations"]:
        row={"round":replay["round"],"logout_request_id":replay["logout_request_id"],"replay_request_id":replay["replay_request_id"],
             "client_replay_age_seconds_from_login_response":replay["replay_age_seconds_from_login"]}
        for role in ("logout","replay"):
            event=events.get(replay[role+"_request_id"])
            row[role+"_sequence"]=None if event is None else event["sequence"]
            row[role+"_started_at"]=None if event is None else event["started_at"]
            row[role+"_finished_at"]=None if event is None else event["finished_at"]
            row[role+"_session_age_seconds"]=None if event is None else event["replay_age_seconds"]
            if event is not None:
                timestamp(row[role+"_started_at"]);timestamp(row[role+"_finished_at"])
        contract.validate(row,contract.TIMING);rows.append(row)
    return rows

def project_result(data,sealed,scope,profile,observation,retest,generated_at):
    timestamp(generated_at)
    count=len(data)+6;origin=profile["evidence_origin"]
    result={"schema":"d8-delivery-result/v1","tool_version":contract.VERSION,"method_id":contract.METHOD,"target_ref":"d8_session_lab",
            "analysis_id":scope["analysis_id"],"instance_nonce":scope["instance_nonce"],"profile_id":profile["profile_id"],"execution_domain":profile["execution_domain"],
            "evidence_origin":origin,"real_sample_executions":0 if origin=="offline_fixture" else 1,"sample_id":scope["sample_id"],"generated_at":generated_at,
            **{k:observation[k] for k in ("normalized_code","verdict","raw_code","raw_verdict","candidate","formal_requests_executed","formal_requests_planned","readiness_requests","reasons","replay_observations")},
            "timing":timing_projection(data,observation),
            "evidence":[descriptor(n,r) for n,r in sorted(data.items())],"secret_verification":{"sealed_literal_scanned":len(sealed),"derived_closed_and_bound":count-len(sealed),"package_members_shape_scanned":count,"whole_package_literal_scanned":False},
            "cleanup_confirmed":True,"retest":retest,"review":"离线夹具，非真实执行" if origin=="offline_fixture" else "受控自测，未经独立复核",
            "not_covered":contract.oracle_contract()["not_covered"]+["公开HTTP为入口保密处理后的观察，不是完整raw报文"]}
    contract.validate_named(result,"result")
    need(set(contract.provenance_contract()["result"])=={"/"+k for k in result},"result_source_map_incomplete")
    return result

def deliver_case(case_root,output,metadata=None):
    metadata={} if metadata is None else metadata;need(type(metadata) is dict,"metadata_object_required")
    need(set(metadata)<={"workspace_root","producer_release","producer_baseline"},"unknown_export_metadata")
    case=Path(case_root).absolute();output=Path(output).absolute()
    workspace=ordinary(Path(metadata.get("workspace_root",Path.cwd())),directory=True).resolve()
    need(output.resolve().is_relative_to(workspace/"runtime/d8"),"output_outside_d8_runtime")
    for parent in output.parents:
        if parent.exists():ordinary(parent,directory=True)
    need(not output.exists() and not output.with_suffix(".zip").exists(),"refuse_overwrite")
    try:
        data,sealed,scope,profile,identity,observation,retest=binding(case,metadata);origin=profile["evidence_origin"]
        members=dict(data)
        for name in ("schemas.v1.json","provenance.v1.json","oracle.v1.json"):members[name]=(Path(__file__).parent/name).read_bytes()
        count=len(members)+3
        result=project_result(data,sealed,scope,profile,observation,retest,datetime.now(timezone.utc).isoformat())
        members["result.json"]=contract.encoded(result);members["report.md"]=report(result)
        need(members["report.md"]==_FROZEN_REPORT(result),"report_projection_changed")
        manifest={"schema":"d8-delivery-manifest/v1","analysis_id":scope["analysis_id"],"evidence_origin":origin,"files":[descriptor(n,r) for n,r in sorted(members.items())]}
        contract.validate_named(manifest,"manifest");members["manifest.json"]=contract.encoded(manifest)
        need(len(members)==count and count<=128 and sum(map(len,members.values()))<=8*1024*1024,"package_evidence_limit")
        output.parent.mkdir(parents=True,exist_ok=True);stage=output.parent/(".d8-stage-"+uuid.uuid4().hex);stage.mkdir();candidate=stage/"candidate.zip"
        write_zip(members,candidate);audit=shape_review(candidate,members,sealed,scope,identity)
        need(audit["members_scanned"]==count,"shape_member_count_mismatch");need(file_set(case)==data,"case_changed_after_scan")
        with zipfile.ZipFile(candidate) as archive:need(archive.namelist()==sorted(members) and all(archive.read(n)==r for n,r in members.items()),"zip_roundtrip_mismatch")
        for name,raw in members.items():
            target=stage/"contents"/name;target.parent.mkdir(parents=True,exist_ok=True)
            with target.open("xb") as handle:handle.write(raw)
        audit.update(schema="d8-export-audit/v1",published_members=count,real_sample_executions=result["real_sample_executions"],receipt_storage="private-detached-audit",all_public_members_shape_reviewed=True)
        with (stage/"export_audit.json").open("xb") as handle:handle.write(contract.encoded(audit))
        # Private failed stages are retained. No public path exists until all gates pass.
        contract.verify_frozen_contract_files(Path(__file__).parent)
        candidate.rename(stage/"delivery.zip");stage.rename(output)
        return {"schema":"d8-export-receipt/v1","status":"exported","zip":str(output/"delivery.zip"),"report":str(output/"contents/report.md"),"archive_sha256":sha((output/"delivery.zip").read_bytes()),"real_sample_executions":result["real_sample_executions"],"evidence_origin":origin}
    except (OSError,ValueError,KeyError,TypeError,AttributeError) as exc:
        if isinstance(exc,DeliveryBlocked):raise
        raise DeliveryBlocked("missing_or_invalid_export_fact:"+type(exc).__name__) from None

def delivery_status(case_root):
    try:binding(Path(case_root),{});reason="output_and_shape_gates_not_yet_run"
    except (DeliveryBlocked,OSError,ValueError,KeyError,TypeError) as exc:reason=str(exc) if isinstance(exc,DeliveryBlocked) else "missing_or_invalid_producer_fact"
    return {"schema":"d8-delivery-readiness/v1","status":"blocked","reason":reason,"published":False,"full_package_secret_scan_confirmed":False,"evaluation":evaluate_case(case_root)}
