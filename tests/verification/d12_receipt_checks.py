# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
# 真实原生Run的事后回读入口，不重发公告查询；本轮只补注释，不执行数据库或进程核验。
"""Read back one actual D12 native run; never sends a source query or reruns it."""
import argparse
from datetime import datetime,timezone
from hashlib import sha256
import json
from pathlib import Path
import sys
import uuid
import psutil

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from product_console.store import Store
from product_console.execution_core import D12Repository,PROFILE
from product_console.execution_evidence import verify_evidence
from product_console.execution_activation import execution_status


# 先要求终态及Observation存在，再核账本、证据、预算和旧进程世代；接线通过不等于正式清单已全部查询。
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-id',required=True)
    args=parser.parse_args()
    store=Store.from_root(ROOT,'D12本次结果回读')
    repo=D12Repository(store,ROOT)
    detail=repo.detail(args.run_id)
    if detail['execution_state'] not in ('completed','error','cancelled') or detail['observation'] is None:
        print(json.dumps({'passed':False,'code':'NATIVE_OBSERVATION_PENDING','execution_state':detail['execution_state'],
                          'cleanup_state':detail['cleanup_state'],'message':'任务或证据提交尚未达到终态；请保留责任，待提交完成后回读。'},ensure_ascii=False))
        return 1
    checks=[]
    # 逐项具名断言，不把失败的回读写成成功收尾。
    def check(name,value):
        checks.append({'name':name,'passed':bool(value)})
        if not value:raise AssertionError(name)
    check('final_frozen_working_files',execution_status(ROOT)['execution_available'])
    check('native_observation_not_history',detail['source_kind']=='native_run' and detail['observation']['origin_kind']=='platform_execution')
    check('actual_terminal_and_cleanup_separate',detail['execution_state'] in ('completed','error','cancelled') and detail['cleanup_state']=='cleaned')
    check('no_formal_verdict',detail['formal_verdict'] is None and detail['observation']['payload']['formal_verdict'] is None)
    with store.connect() as db:
        row=db.execute('SELECT * FROM d12_core.operations WHERE workspace=%s AND run_id=%s',(store.workspace,args.run_id)).fetchone()
        receipt=row['receipt']['receipt'];manifest=row['manifest']
        actions=db.execute('SELECT * FROM d12_core.actions WHERE operation_id=%s',(detail['operation_id'],)).fetchall()
        source_actions=[x for x in actions if x['body']['kind'] in ('osv_query','osv_detail')]
        lock=db.execute('SELECT * FROM d12_core.locks WHERE run_id=%s',(args.run_id,)).fetchone()
        formal=db.execute("SELECT count(*) AS n FROM d12_core.entities WHERE workspace_id=%s AND scope_id=%s AND kind IN('Evaluation','Publication')",(manifest['workspace_id'],manifest['scope_id'])).fetchone()['n']
        check('closed_lock_released',lock is None)
        check('no_evaluation_publication_created',formal==0)
    # 采用父观察事实核源请求及子进程退出，不单信分析子进程自报。
    proof=receipt['parent_observation']
    result=receipt['result']
    check('only_fixed_public_advisory_actions',all(x['body']['host']=='api.osv.dev' for x in source_actions))
    check('source_ledger_equals_parent_facts',len(source_actions)==proof['source_requests'])
    check('actual_source_call_exists',proof['source_requests']>0)
    check('parent_confirms_all_owned_children_stopped',proof['exit_confirmed'] is True and proof['no_live_children'] is True and receipt['responsibility_retained'] is False)
    check('target_service_never_accessed',proof['target_access_count']==0 and proof['listener_created'] is False)
    current_processes=[]
    for fact in [proof,*proof.get('child_facts',[])]:
        if not fact.get('pid') or not fact.get('process_create_time_utc'):continue
        created=datetime.fromisoformat(fact['process_create_time_utc']).timestamp()
        # PID须连创建时间比较，防止PID复用把新进程误判为原资源残留。
        try:alive=abs(psutil.Process(fact['pid']).create_time()-created)<.001
        except psutil.NoSuchProcess:alive=False
        current_processes.append({'pid':fact['pid'],'same_generation_alive':alive})
    check('original_process_generations_absent',all(not x['same_generation_alive'] for x in current_processes))
    # 先核封存精确文件集合，再逐文件通过产品读取入口核SHA，避免仅校一张索引。
    verify_evidence(ROOT,manifest,receipt['evidence'])
    check('sealed_exact_evidence_filemap',True)
    all_bytes=0
    for entry in detail['files']:
        _,raw=repo.read_file(args.run_id,entry['id'])
        check('file:'+entry['path'],sha256(raw).hexdigest()==entry['sha256'])
        all_bytes+=len(raw)
    # 分母保留所有清单组件，无法判定／未执行不能被过滤出汇总。
    check('full_component_denominator_preserved',len(detail['components'])==165 and sum(detail['conclusion_counts'].values())==165)
    check('five_level_reservations_settled',len(detail['budgets'])==10 and all(x['settled'] and x['reserved']==0 for x in detail['budgets']))
    report_entry,report=repo.read_file(args.run_id,detail['report_file_id'])
    check('report_is_actual_member',report_entry['path'].endswith('.md') and '本次'.encode() in report)
    folder=ROOT/'runtime/d12/receipt-checks'/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:8])
    folder.mkdir(parents=True)
    value={'passed':True,'run_id':args.run_id,'checks':checks,'source_requests':proof['source_requests'],
           'execution_state':detail['execution_state'],'cleanup_state':detail['cleanup_state'],
           'formal_state':result['formal']['state'],'formal_queried_components':result['formal'].get('queried_components'),
           'conclusion_counts':detail['conclusion_counts'],'blocked_reason':result.get('blocked_reason'),
           'stages':[{k:v for k,v in stage.items() if k!='components'} for stage in result.get('stages',[])],
           'evidence_files':len(detail['files']),'evidence_payload_bytes':all_bytes,
           'evidence':receipt['evidence']['relative_root'],'processes':current_processes,
           'report_path':receipt['evidence']['relative_root']+'/'+report_entry['path'],
           'interpretation':'检查通过仅代表本次接线及收尾可核；正式清单是否执行以formal_state和当前阶段原件为准。'}
    (folder/'result.json').write_text(json.dumps(value,ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps({k:v for k,v in value.items() if k not in ('checks','processes','stages')},ensure_ascii=False))
    print(str(folder/'result.json'))


if __name__=='__main__':raise SystemExit(main())
