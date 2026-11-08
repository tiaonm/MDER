"""D43 quota gate only: file hashes and one read-only database transaction.

No product import, migration, quota update, build, service or engine operation.
"""
from pathlib import Path
from datetime import datetime,timezone
import argparse,ast,hashlib,json,uuid

ROOT=Path(__file__).resolve().parents[1]
BASE='实施记录/D42_rc1_源码与制品基线_20261031.json'
BASE_SHA='16f157166127086d07eb9ea845401c775d460f1eb520ddaf6b3f9a1f562cb1d2'
BIND='规划/冻结计划/D42_process_crypto_artifact_binding_v1.json'
BIND_SHA='8fc3e372ffa0afff8ce987f51b240a0afe7d02e8e9dfd287eaa638b802857663'
MODEL_DATA='calibration/security-baseline-v1/d42-process-crypto-models.json'

def now():return datetime.now(timezone.utc).isoformat()
def read(p):return json.loads(Path(p).read_text(encoding='utf-8-sig'))
def sha(p):
    h=hashlib.sha256()
    with Path(p).open('rb') as s:
        for b in iter(lambda:s.read(1024*1024),b''):h.update(b)
    return h.hexdigest()
def ref(p):
    p=Path(p);return {'path':p.relative_to(ROOT).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p)}
def canonical(v):return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode('utf-8')
def save(p,v):
    p=Path(p);p.parent.mkdir(parents=True,exist_ok=True)
    raw=v if isinstance(v,bytes) else (json.dumps(v,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode('utf-8')
    with p.open('xb') as s:s.write(raw)
def require(ok,why):
    if not ok:raise ValueError(why)
def folder():
    f=Path((ROOT/'_work/d43_current.txt').read_text(encoding='utf-8').strip()).resolve()
    require(f.is_relative_to(ROOT/'runtime/d43/quota'),'QUOTA_FOLDER_SCOPE');return f

def bootstrap():
    require(sha(ROOT/BASE)==BASE_SHA and sha(ROOT/BIND)==BIND_SHA,'D42_PINS')
    f=ROOT/'runtime/d43/quota'/('gate-'+datetime.now().strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:8]);f.mkdir(parents=True)
    previous=read(ROOT/BASE)
    for row in previous['files']:
        require(ref(ROOT/row['path'])==row,'D42_SOURCE_CHANGED:'+row['path'])
        save(f/'before/source'/row['path'],(ROOT/row['path']).read_bytes())
    save(f/'before/source-manifest.json',previous['files'])
    originals=[]
    for prefix in ('runtime/security','runtime/d34/acceptance','runtime/d35/review','runtime/d36','runtime/d37',
                   'runtime/d38','runtime/d39','runtime/d40','runtime/d41','runtime/d42','rules','calibration','releases'):
        originals.extend(ref(p) for p in sorted((ROOT/prefix).rglob('*')) if p.is_file())
    save(f/'before/originals.json',originals)
    save(f/'scope.json',{'schema':'d43-quota-prerequisite-scope/v1','created_at':now(),'D42_binding_sha256':BIND_SHA,
        'authorization':'用户授权A0/A1/A2及必要构建启停，但先核来源额度；不足先交容量方案确认。',
        'current_operation':'read-only quota gate; no acceptance action before sufficient capacity or new approval',
        'quota_change_authorized':False,'history_deletion_authorized':False,'workspace_switch_authorized':False,
        'on_insufficient':'record capacity proposal and stop before A0/A1/A2/build/start/import',
        'excluded':['target application','8 upstream units','SQL16','original28','special lifecycle'],
        'prior_reference_files':len(previous['files']),'protected_original_files':len(originals)})
    (ROOT/'_work/d43_current.txt').write_text(str(f),encoding='utf-8')
    print(json.dumps({'folder':str(f),'references_verified':len(previous['files']),'old_original_files':len(originals)},ensure_ascii=False))

def quota():
    import psycopg
    from psycopg.rows import dict_row
    f=folder();require(sha(ROOT/BIND)==BIND_SHA,'D42_BINDING_CHANGED')
    policy_path=ROOT/'product_console/security/contracts.py'
    # Reading a literal configuration is not importing product/test code.
    tree=ast.parse(policy_path.read_text(encoding='utf-8'))
    node=next(n.value for n in tree.body if isinstance(n,ast.Assign)
              and any(isinstance(t,ast.Name) and t.id=='LIMITS' for t in n.targets))
    def literal_integer(expr,depth=0):
        require(depth<=8,'LIMIT_LITERAL_DEPTH')
        if isinstance(expr,ast.Constant) and type(expr.value) is int:
            value=expr.value
        elif isinstance(expr,ast.BinOp) and isinstance(expr.op,ast.Mult):
            value=literal_integer(expr.left,depth+1)*literal_integer(expr.right,depth+1)
        else:raise ValueError('LIMIT_NOT_A_BOUNDED_INTEGER_PRODUCT')
        require(0<=value<=2**40,'LIMIT_LITERAL_RANGE');return value
    require(isinstance(node,ast.Dict),'LIMITS_NOT_DICTIONARY')
    limits={ast.literal_eval(k):literal_integer(v) for k,v in zip(node.keys,node.values)}
    ds=read(ROOT/MODEL_DATA);ds_sha=sha(ROOT/MODEL_DATA)
    bind=read(ROOT/BIND)
    require(any(x.get('id')==ds['id'] and x['sha256']==ds_sha for x in bind['datasets']),'D42_MODEL_DATA_PIN')
    workspace=hashlib.sha256(str(ROOT.resolve()).casefold().encode('utf-8')).hexdigest()
    settings=read(ROOT/'runtime/d9/private/database.json')['app']
    queries=[
        "SELECT current_database() AS database,current_user AS role,current_setting('transaction_read_only') AS read_only,current_setting('transaction_isolation') AS isolation,clock_timestamp()::text AS database_observed_at",
        "SELECT kind,id,payload,payload_sha256 FROM d9_product.security_objects WHERE workspace=%s ORDER BY kind,id",
        "SELECT count(*) AS count FROM d9_product.security_jobs WHERE workspace=%s",
    ]
    intent={'schema':'d43-read-only-quota-query/v1','started_at':now(),'workspace':workspace,'queries':queries,
        'credential_source':'existing app role, secret values not recorded',
        'connection_options':'default_transaction_read_only=on; statement_timeout=10s',
        'transaction_control':['BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY','ROLLBACK'],
        'database_write_or_import_requested':False}
    save(f/'query-intent.json',intent)
    try:
        with psycopg.connect(**settings,row_factory=dict_row,connect_timeout=5,autocommit=True,
                options='-c default_transaction_read_only=on -c statement_timeout=10000') as db:
            db.execute(intent['transaction_control'][0])
            meta=db.execute(queries[0]).fetchone();require(meta['read_only']=='on','DATABASE_NOT_READ_ONLY')
            rows=db.execute(queries[1],(workspace,)).fetchall()
            task_count=db.execute(queries[2],(workspace,)).fetchone()['count']
            for row in rows:
                require(row['payload']['id']==row['id'] and row['payload'].get('workspace')==workspace
                        and hashlib.sha256(canonical(row['payload'])).hexdigest()==row['payload_sha256'],'SOURCE_RECORD_BINDING')
            # Repeat in the same read-only snapshot. No admission or trial upload.
            again=db.execute(queries[1],(workspace,)).fetchall();require(again==rows,'READ_ONLY_SNAPSHOT_CHANGED')
            db.execute(intent['transaction_control'][1])
        save(f/'database-records.json',rows)
        save(f/'query-receipt.json',{'schema':'d43-quota-query-receipt/v1','started_at':intent['started_at'],
            'finished_at':now(),'database_metadata':meta,'workspace':workspace,
            'read_queries_completed':len(queries)+1,'read_only_transaction_rolled_back':True,
            'read_only_enforced':True,'records_sha256':sha(f/'database-records.json'),
            'no_database_write_requested':True,'no_product_import':True})
        uploads=[r['payload'] for r in rows if r['kind']=='upload'];snaps=[r['payload'] for r in rows if r['kind']=='snapshot']
        matched=[x for x in snaps if x.get('calibration')=={'dataset_id':ds['id'],'dataset_sha256':ds_sha}
                 and x.get('files')==ds['source_files'] and not x.get('excluded')]
        additional=0 if matched else 1
        current_bytes=sum(x['total_bytes'] for x in uploads)
        new_bytes=0 if matched else sum(x['bytes'] for x in ds['source_files'])
        available=max(0,limits['uploads']-len(uploads))
        sufficient=available>=additional and current_bytes+new_bytes<=limits['workspace_bytes'] and len(snaps)+additional<=limits['snapshots']
        result={'schema':'d43-source-quota-result/v1','observed_utc':now(),'D42_binding_sha256':BIND_SHA,
            'workspace':workspace,'database_read_only_enforced':True,'source_policy':ref(policy_path),
            'quota_check':{'upload_limit':limits['uploads'],'uploads_registered':len(uploads),'upload_slots_available':available,
                'snapshots_registered':len(snaps),'snapshot_limit':limits['snapshots'],
                'declared_workspace_bytes':current_bytes,'workspace_bytes_limit':limits['workspace_bytes'],
                'security_task_count':task_count,'task_limit':50},
            'A2_source':{'id':ds['id'],'manifest':ref(ROOT/MODEL_DATA),'files':len(ds['source_files']),
                'matching_snapshot_ids':[x['id'] for x in matched],'new_uploads_needed':additional,'new_declared_bytes':new_bytes},
            'capacity_sufficient':sufficient,'gate':'sufficient' if sufficient else 'awaiting_capacity_confirmation',
            'recommendation':{'new_upload_limit':max(limits['uploads'],len(uploads)+additional),
                'additional_slots_only_this_A2':additional,'other_limits_unchanged':True,
                'quota_changed':False,'requires_user_confirmation':not sufficient},
            'not_executed':['A0','A1','A2','build','platform stop/start','dataset import','target application'],
            'no_delete_or_workspace_switch':True}
        save(f/'quota-result.json',result);print(json.dumps(result,ensure_ascii=False))
    except Exception as exc:
        save(f/'query-failure.json',{'type':type(exc).__name__,'finished_at':now(),
            'operation':'read-only quota prerequisite','result':'not completed; no acceptance started'})
        raise

def seal():
    f=folder();quota_result=read(f/'quota-result.json')
    require(quota_result['capacity_sufficient'] is False,'ONLY_INSUFFICIENT_QUOTA_CLOSEOUT')
    require(sha(ROOT/BIND)==BIND_SHA and sha(ROOT/BASE)==BASE_SHA,'D42_ORIGINAL_BINDING_AND_BASELINE')
    originals=read(f/'before/originals.json')
    for row in originals:require(ref(ROOT/row['path'])==row,'OLD_ORIGINAL_CHANGED:'+row['path'])
    before=read(f/'before/source-manifest.json');allowed={'DEVELOPMENT.md','规划/路线.md'}
    for row in before:
        if row['path'] not in allowed:require(ref(ROOT/row['path'])==row,'PRODUCT_CHANGED:'+row['path'])
    require(len((ROOT/'DEVELOPMENT.md').read_text(encoding='utf-8').splitlines())<=60,'MANUAL_LINE_BUDGET')
    summary={'schema':'d43-capacity-gate-summary/v1','completed_utc':now(),'capacity_gate':'awaiting_user_confirmation',
        'quota_result_sha256':sha(f/'quota-result.json'),'D42_binding_unchanged':BIND_SHA,
        'old_files_unchanged':len(originals),'previous_source_references':len(before),
        'prior_source_references_unchanged_except_two_closeout_documents':len(before)-2,
        'actions':{'A0':0,'A1':0,'A2':0,'tests':0,'engine':0,'build':0,'platform_lifecycle':0,
                   'import':0,'quota_change':0,'deletion':0,'target_application':0,'new_evaluation':0},
        'human_person_days':None,'not_acceptance_complete':True}
    save(f/'summary.json',summary)
    names={x['path'] for x in before}|{'tools/record_d43_quota.py','实施记录/D43_来源额度前置任务卡.md',
        '实施记录/D43_来源额度核实与容量待确认_20261031.md','规划/冻结计划/D43_来源容量最小调整待确认_v1.json'}
    baseline=ROOT/'实施记录/D43_额度审查与引用基线_20261031.json'
    save(baseline,{'schema':'d43-quota-review-baseline/v1','product_source_version':'0.25.0rc1','new_release':False,
        'prior_baseline':{'path':BASE,'sha256':BASE_SHA},'summary_sha256':sha(f/'summary.json'),
        'D42_actual_binding_sha256':BIND_SHA,'allowed_documentation_changes':sorted(allowed),
        'files':[ref(ROOT/n) for n in sorted(names)]})
    index=[{'path':p.relative_to(f).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p)} for p in sorted(f.rglob('*')) if p.is_file()]
    save(f/'evidence-index.json',{'schema':'d43-quota-evidence-index/v1','private_local_not_customer_export':True,
        'reference_baseline_sha256':sha(baseline),'files':index})
    print(json.dumps({'capacity_confirmation_required':True,'old_files_unchanged':len(originals),
        'reference_files':len(names),'reference_baseline_sha256':sha(baseline)},ensure_ascii=False))

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=['bootstrap','quota','seal']);a=p.parse_args()
    {'bootstrap':bootstrap,'quota':quota,'seal':seal}[a.action]()
