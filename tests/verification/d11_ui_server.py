# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Isolated UI wiring profile using real imported history, never target execution."""
from pathlib import Path
from datetime import datetime,timezone
import getpass,json,sys
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from product_console import history
from product_console.history_presentation import presentation_for
from product_console.server import ConsoleServer,CAPABILITIES
from product_console.store import Store
from product_console.plans import PlanRepository

base=Store.from_root(ROOT,getpass.getuser())
store=Store(base.connection,'d11-browser-engineering',getpass.getuser())
records=[]
for source in history._sources():
    bundle=history.load_source(ROOT,source['id'])
    store.import_source(bundle,'d11-ui-import:'+source['id'])
    records.extend(bundle['records'])
plans=PlanRepository(store,CAPABILITIES)
created=[]
for kind,skind,capability,method,label in [('quality','project','d4-pytest','d4:pytest','质量历史对照'),('security','asset_group','d8-method','d8-server-session-logout-v1','会话历史对照')]:
    record=next(item for item in records if item['method']==method)
    view=presentation_for(ROOT,record)
    fields=view['fields']
    subject=store.create_subject({'kind':skind,'name':label+' · 界面工程对象','target':record['target'],
        'revision':fields['target_version']['value'] or '自建方法样例，无外部产品版本',
        'profile':fields['profile']['value'] or '', 'identity_ref':'', 'notes':'隔离工程工作区；只核已有历史与计划接线，不执行目标。'},'d11-ui-subject:'+kind)
    body={'subject_id':subject['id'],'kind':kind,'title':label+' · 界面接线验证（未执行）',
        'purpose':'验证历史参考关联和证据导航；工程样例不进入正式工作区。','scope':'已有历史材料','exclusions':'真实执行、新安全实验','constraints':'执行入口关闭',
        'checks':[{'id':'historical-reference','capability_id':capability,'selection_reason':'验证具名方法历史对照',
                   'target':record['target'],'expected':'仅核资料值，不作当前目标结论','expected_source':'具名冻结历史原件',
                   'evidence_required':['原报告及可追溯文件摘要'],'unknowns':'历史观察不能证明当前目标状态'}]}
    plan=plans.create(body,'d11-ui-plan:'+kind)
    created.append({'kind':kind,'plan_id':plan['plan']['id']})
server=ConsoleServer(('127.0.0.1',18770),ROOT,store)
server.workspace_label='历史接线验证 · 隔离工作区'
started=datetime.now(timezone.utc).isoformat()
owner={'started_at':started,'url':server.origin,'workspace':store.workspace,'plans':created,**server.process_identity}
folder=ROOT/'runtime/d11/ui-server'/server.instance_id;folder.mkdir(parents=True,exist_ok=False)
(folder/'owner.json').write_text(json.dumps(owner,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
print(json.dumps(owner,ensure_ascii=False),flush=True)
try:server.serve_forever(poll_interval=.1)
finally:
    server.server_close()
    value={'requests_drained':server.drain(),'active_requests':server.active_requests,**server.process_identity,'ended_at':datetime.now(timezone.utc).isoformat()}
    (folder/'exit.json').write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
