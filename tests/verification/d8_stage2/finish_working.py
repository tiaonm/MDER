# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Apply finite Stage2 admission changes to the new working copy only."""
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3];D=ROOT/'tools/d8_local_stage2'

def replace(text,before,after):
    assert text.count(before)==1,before[:100]
    return text.replace(before,after)

p=D/'artifact_contract.py';text=p.read_text(encoding='utf-8')
text=replace(text,'    value = schemas()\n','    value = schemas()\n    import stage2_contract as extra\n    value["delivery_control"]=extra.schema()\n')
text=replace(text,'            "closure":"local Windows', '''            "external_delivery_control":{"schema":"definitions:delivery_control","unknown_fields":"reject-recursively","scope_sha256":"sha256:original/scope.json-before-bootstrap","source_snapshot":"bind:sample-source-and-frozen-target-bytes","target_source_sha256":"observe:trusted-worker-loaded-source","private_audit_present":"observe:owned-private-file-after-target-exit","public_session_members":"enumerate:actual-public-session-bytes","audit_delivery":"bind:pre-start-scope-and-actual-member-set","at":"clock:UTC","analysis_id":"scope:/analysis_id","instance_nonce":"scope:/instance_nonce","profile_id":"scope:/profile_id","operator":"constant:trusted-external-controller"},
            "source_lineage":"exact:frozen-target-source-hashes-and-repair-diff; F includes before/after/diff exact bytes",
            "closure":"local Windows''')
p.write_text(text,encoding='utf-8',newline='\n')
p=D/'export_core.py';text=p.read_text(encoding='utf-8')
text=text.replace("profile['profile_id']=='d8-local-windows-v1'","profile['profile_id']=='d8-local-windows-v2'")
text=replace(text,"need(sample=='V' and profile['stage']=='v-only','local_stage_one_v_only')","need(profile['stage']=='four-case','local_stage_two_profile_required')")
text=replace(text,"    fixed.update({'original/management/channel-proof.json','original/management/target-closed.json'})","    fixed.update({'original/management/channel-proof.json','original/management/target-closed.json','original/management/delivery-control.json','original/inputs/source-lineage.json'})\n    if sample=='F':fixed.update({'original/repair/before.py','original/repair/after.py','original/repair/change.diff'})")
text=replace(text,'    result=evaluate_case(case);need(result["analysis_id"]==aid', '    import stage2_contract as extra\n    extra.validate(case,data,scope)\n    timestamp(strict_json(data["original/management/delivery-control.json"])["at"])\n    result=evaluate_case(case);need(result["analysis_id"]==aid')
text=replace(text,'        need(hit["kind"] in {"lowercase_hex_64","long_base64"},"unexplained_credential_shape")\n','')
text=replace(text,'            if name not in sealed:basis="exact-derived-bytes"','''            repair_sources={"original/repair/before.py":"targets/v.py","original/repair/after.py":"targets/f.py","original/repair/change.diff":"repair.diff"}
            if name in repair_sources and members[name]==(Path(__file__).parent/repair_sources[name]).read_bytes() and hit["kind"]!="private_key_marker":basis="exact-frozen-repair-source"
            elif hit["kind"] not in {"lowercase_hex_64","long_base64"}:raise DeliveryBlocked("unexplained_credential_shape")
            elif name not in sealed:basis="exact-derived-bytes"''')
text=replace(text,'    for x in result["replay_observations"]:lines.append("| "+" | ".join(str(x[k]) for k in ("round","replay_status","replay_age_seconds_from_login","ttl_seconds","server_state_after_logout"))+" |")','''    for x in result["replay_observations"]:lines.append("| "+" | ".join("未交付" if x[k] is None else str(x[k]) for k in ("round","replay_status","replay_age_seconds_from_login","ttl_seconds","server_state_after_logout"))+" |")
    if result["normalized_code"]=="inconclusive":lines += ["","证据不足："+"；".join(result["reasons"])+"；HTTP表现只保留候选，不能升级确认。"]''')
p.write_text(text,encoding='utf-8',newline='\n')
(D/'README.md').write_text('''# D8 本地四例工具 0.2.0rc1

仅已确认 d8-local-windows-v2：127.0.0.1:18768、单账户、退出后旧会话重放。
入口 local_runner.py --workspace <根> --baseline <本版基线>；仅准备，--execute-four 才创建真实四例。执行必须经过正常沙箱权限审批，拒绝就 blocked；不提供绕过路径。
同版 V→N→F→I，四例共80正式请求、最多12就绪，独立进程/会话库/Job/nonce，同一只读合成seed的副本；F嵌入本批已确认且停止的V原件，附冻结前后源码和最小diff。
三个目标源码快照固定；F只改logout撤销及提交，新连接读回。N是独立实例的正常参考，判定器不读样例角色决定结论。
所有目标真实产生私有审计；外部管理端在启动前scope声明交付，停止后按实际文件集合交付。I不交付会话审计、私有材料不参与公开判定，HTTP候选仅无法判定。
stdin秘密通道、三层公开门、15秒停止、180秒累计收尾、每例120秒/整批600秒不减；unknown保留原锁/责任，不强杀、不重试旧业务、不打开其他端口。
非容器隔离，分页/转储与容器资源限额未覆盖，不计原Kali验收，不是独立复核或原生安全Run。旧RC7/v4、旧发布、旧报告和基线不变。
''',encoding='utf-8')
print('stage2 working contracts completed; no target started')
