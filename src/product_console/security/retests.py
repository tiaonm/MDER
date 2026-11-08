# 处理声明与显式复测比较分开追加，保存记录本身不运行引擎或改写旧候选。
"""Evidence-bound repair claims and immutable, explicitly requested comparisons."""
from copy import deepcopy
from datetime import datetime
from pathlib import PurePosixPath
import re
import uuid
from ..store import timestamp
from . import contracts as c
from . import task_records
from .reviews import review_text
from .retest_repository import RetestRepository
from .retest_comparison import compare_runs, reference

REPAIR_ID=re.compile(r'^rp-[0-9a-f]{32}$')


class Retests:
    def __init__(self,findings):
        self.findings,self.projects=findings,findings.projects
        self.manager,self.store=findings.manager,findings.manager.store
        self.repository=RetestRepository(self.store)

    # 实际项目与校准来源分列候选新快照及任务，关系须由操作者显式关联。
    def context(self,snapshot_id,issue_id):
        snapshot=self.projects.detail(snapshot_id,verify_sources=False)['snapshot']
        if type(issue_id) is not str or not re.fullmatch(r'fi-[0-9a-f]{64}',issue_id):c.fail('FINDING_ID','候选标识无效。')
        ready=self.repository.ready()
        repairs=[row for row in self.repository.list('repair') if row['base_snapshot']['id']==snapshot_id and row['issue_id']==issue_id] if ready else []
        ids={row['id'] for row in repairs}
        comparisons=[row for row in self.repository.list('comparison') if row['repair_id'] in ids] if ready else []
        targets=[row for row in self.projects.list() if bool(row.get('calibration'))==bool(snapshot.get('calibration'))]
        target_ids={row['id'] for row in targets};tasks=[]
        for state in self.manager.list():
            if state['snapshot_id'] in target_ids:
                request=self.manager.indexed(state['id'])
                tasks.append({key:deepcopy(state.get(key)) for key in ('id','snapshot_id','status','observed_status','cleanup_state','created_at','artifacts','request_sha256')})
                tasks[-1]['engine']='semgrep-ce' if request['schema'] in {'security-semgrep-task-request/v1','security-semgrep-task-request/v2','security-semgrep-task-request/v3','security-semgrep-task-request/v4','security-semgrep-task-request/v5'} else 'osv-scanner' if request['schema']=='security-osv-task-request/v1' else 'unknown'
        return {'schema':'security-retest-context/v1','schema_ready':ready,'repairs':repairs,'comparisons':comparisons,
                'targets':targets,'tasks':tasks,'notice':'来源关系由本条处理记录显式声明，不据名称自动推断。历史不因原件暂不可读而删除；保存和比较不会运行引擎。'}

    # 只允许计划／声明已改／待资料；原观察与目标来源摘要当前可核，前版冲突就拒绝覆盖。
    def append(self,snapshot_id,issue_id,payload,key):
        c.fields(payload,{'schema','occurrence_id','expected_result_sha256','expected_previous_id','target_snapshot_id',
                          'expected_target_source_sha256','expected_target_selection_sha256','target_path','status','summary','evidence_note','origin'})
        c.schema(payload['schema'],'security-repair-request/v1')
        for field in ('expected_result_sha256','expected_target_source_sha256','expected_target_selection_sha256'):c.sha(payload[field])
        c.identifier(payload['target_snapshot_id'],'snapshot')
        target_path=c.relative_path(payload['target_path'])
        if type(payload['occurrence_id']) is not str or not re.fullmatch(r'fo-[0-9a-f]{64}',payload['occurrence_id']):c.fail('REPAIR_OCCURRENCE','原观察标识无效。')
        if type(payload['status']) is not str or payload['status'] not in {'planned','applied','needs_context'}:c.fail('REPAIR_STATUS','处理状态只能是计划、声明已改或待补资料，不可直接确认修复。')
        if type(payload['origin']) is not str or payload['origin'] not in {'operator','automated_acceptance'}:c.fail('REPAIR_ORIGIN','记录来源无效。')
        previous=payload['expected_previous_id']
        if previous is not None and (type(previous) is not str or not REPAIR_ID.fullmatch(previous)):c.fail('REPAIR_PREVIOUS','前版记录标识无效。')
        summary=review_text(payload['summary'],'处理说明');note=review_text(payload['evidence_note'],'处理依据')
        def operation(db):
            self.repository.lock(db,'repair:'+payload['occurrence_id'])
            detail=self.findings.detail(snapshot_id,issue_id)
            occurrence=next((row for row in detail['occurrences'] if row['id']==payload['occurrence_id']),None)
            if occurrence is None or occurrence['result_ref']['sha256']!=payload['expected_result_sha256'] or not occurrence['source_evidence']['available']:
                c.fail('REPAIR_EVIDENCE','原观察、结果或来源当前无法核实，未采用旧缓存。',409)
            target=self.projects.detail(payload['target_snapshot_id'])['snapshot']
            if target['source_sha256']!=payload['expected_target_source_sha256'] or target['selection_sha256']!=payload['expected_target_selection_sha256']:
                c.fail('REPAIR_TARGET_CHANGED','新来源或选择范围发生变化，未关联其他字节。',409)
            if bool(target.get('calibration'))!=bool(detail['snapshot'].get('calibration')):
                c.fail('REPAIR_PURPOSE','实际项目与校准来源不能混合作为修复关系。',409)
            if payload['origin']=='automated_acceptance' and not target.get('calibration'):
                c.fail('REPAIR_ORIGIN','工程验收记录只能用于独立校准来源。',409)
            base_path=occurrence['source']['path']
            original=self.projects.detail(snapshot_id,verify_sources=False)['snapshot']
            if target_path!=base_path and any(row['path']==target_path for row in original['files']):
                c.fail('REPAIR_PATH_AMBIGUOUS','映射目标已是另一个旧文件；不能让两个旧路径强并成一个。',409)
            history=[row for row in self.repository.list('repair',db) if row['base']['id']==occurrence['id']]
            prior=max(history,key=lambda row:row['revision']) if history else None
            if (prior['id'] if prior else None)!=previous:c.fail('REPAIR_CONFLICT','已有新处理记录，请刷新后追加，不覆盖旧版。',409)
            state=self.manager.detail(occurrence['task_id'])
            value={'schema':'security-repair/v1','id':'rp-'+uuid.uuid5(uuid.NAMESPACE_URL,self.store.workspace+':repair:'+key).hex,
                   'workspace':self.store.workspace,'actor':self.store.actor,'created_at':timestamp(),'revision':prior['revision']+1 if prior else 1,
                   'previous_id':previous,'issue_id':issue_id,'base':reference({**occurrence,'issue_id':issue_id}),
                   'base_request_sha256':state['artifacts']['request.json']['sha256'],'base_snapshot':deepcopy(detail['snapshot']),
                   'target_snapshot':self.projects.public(target),'target_path':target_path,
                   'target_source':deepcopy(next((row for row in target['files'] if row['path']==target_path),None)),
                   'status':payload['status'],'summary':summary,'evidence_note':note,'origin':payload['origin'],
                   'fixed_confirmed':False,'notice':'仅操作者处理声明，未证明部署或修复；原问题与旧结果未改写。'}
            self.repository.insert(db,'repair',value);return value
        return self.store.command(key,'security.repair.append',{'snapshot_id':snapshot_id,'issue_id':issue_id,**payload},operation)

    # 单侧只收可用原结果及相应原输出，来源读取器回到该快照的确切文件，不用缓存补齐。
    def side(self,snapshot_id,task_id):
        snapshot,plan,runs,groups,_=self.findings.collect(snapshot_id)
        request=self.manager.indexed(task_id);state=self.manager.detail(task_id)
        if request['snapshot']['id']!=snapshot_id or state['snapshot_id']!=snapshot_id:c.fail('RETEST_TASK_SOURCE','新运行不属于本条明确关联的新来源。',409)
        run=next((row for row in runs if row['id']==task_id),{'id':task_id,'usable':False,'gaps':['该运行没有可核投影。']})
        rows=[{**row,'issue_id':identity} for identity,values in groups.items() for row in values if row['task_id']==task_id]
        if len(rows)>5000:c.fail('RETEST_BUDGET','单侧超过5000观察预算，未截断为完整比较。',409)
        normalized=self.findings.read_json(state,'result.json',64*1024*1024) if run.get('usable') else {}
        raw=self.findings.read_json(state,'stdout.json',32*1024*1024) if run.get('usable') else {}
        def read(path):
            entry=next((row for row in snapshot['files'] if row['path']==path),None)
            if entry is None:c.fail('RETEST_SOURCE_MISSING','对应来源文件未纳入。',409)
            return self.projects.sources.read(snapshot['upload_id'],entry)
        return {'snapshot':snapshot,'plan':plan,'request':request,'state':state,'run':run,'rows':rows,'normalized':normalized,'raw':raw,'read_source':read}

    # 保存比较所用的身份、覆盖和制品引用；空字段保留未知，不推断缺失版本。
    @staticmethod
    def public_side(side):
        run=side['run'];state=side['state']
        return {'snapshot':{key:deepcopy(side['snapshot'].get(key)) for key in ('id','project_id','source_sha256','selection_sha256','version_label','calibration')},
                'plan_sha256':side['plan']['sha256'],'task_id':state['id'],'request_sha256':state['artifacts']['request.json']['sha256'],
                'result_sha256':state['artifacts'].get('result.json',{}).get('sha256'),
                'identity':{key:deepcopy(run.get(key)) for key in ('engine','engine_version','adapter_version','execution_profile','tool_sha256','image_id','manifest_digest','config_digest','identity_policy','rule_pack','rule_pack_sha256','knowledge_version','interval')},
                'coverage':{key:deepcopy(run.get(key)) for key in ('usable','analysis_state','coverage','denominators','unscanned_files','tool_errors','gaps')},
                'artifacts':deepcopy(run.get('artifacts',[])),'status':state['observed_status'],'cleanup_state':state['cleanup_state']}

    # 新任务必须独立且晚于原任务，双方请求／结果／快照摘要均须与声明一致。
    # 只追加两运行delta和局限，旧处理记录及评价不会自动变成已修复。
    def compare(self,repair_id,payload,key):
        c.fields(payload,{'schema','target_task_id','expected_target_request_sha256','expected_target_result_sha256'})
        c.schema(payload['schema'],'security-retest-compare/v1')
        if type(payload['target_task_id']) is not str or not task_records.ID.fullmatch(payload['target_task_id']):c.fail('RETEST_TASK_ID','新运行标识无效。')
        c.sha(payload['expected_target_request_sha256'])
        if payload['expected_target_result_sha256'] is not None:c.sha(payload['expected_target_result_sha256'])
        def operation(db):
            self.repository.lock(db,'comparison:'+repair_id)
            repair=self.repository.get('repair',repair_id,db)
            if payload['target_task_id']==repair['base']['task_id']:c.fail('RETEST_SAME_TASK','需要独立的新运行，不能拿旧任务与自身作复测。',409)
            base=self.side(repair['base_snapshot']['id'],repair['base']['task_id'])
            target=self.side(repair['target_snapshot']['id'],payload['target_task_id'])
            for side,binding in ((base,repair['base_snapshot']),(target,repair['target_snapshot'])):
                if any(side['snapshot'][key]!=binding[key] for key in ('source_sha256','selection_sha256')):c.fail('RETEST_SOURCE_BINDING','记录与当前来源摘要不一致，未自动移到新版。',409)
            if base['state']['artifacts']['request.json']['sha256']!=repair['base_request_sha256'] or base['state']['artifacts'].get('result.json',{}).get('sha256')!=repair['base']['result_ref']['sha256']:
                c.fail('RETEST_BASE_BINDING','旧任务请求/原结果与处理记录不一致。',409)
            artifacts=target['state']['artifacts']
            if artifacts['request.json']['sha256']!=payload['expected_target_request_sha256'] or artifacts.get('result.json',{}).get('sha256')!=payload['expected_target_result_sha256']:
                c.fail('RETEST_TARGET_BINDING','新任务请求/结果已经变化，请核对后再比较。',409)
            if target['state']['observed_status'] not in {'completed','failed','cancelled','timed_out'}:c.fail('RETEST_NOT_ENDED','新任务尚未结束，不能把进行中当作复测结果。',409)
            if datetime.fromisoformat(target['request']['created_at'])<=datetime.fromisoformat(base['request']['created_at']):c.fail('RETEST_ORDER','选择的目标任务不晚于旧运行，不是本关系的新复测。',409)
            path_map={repair['base']['source']['path']:repair['target_path']}
            delta=compare_runs(base,target,path_map,repair['base']['id'])
            value={'schema':'security-retest-comparison/v1','id':'rc-'+uuid.uuid5(uuid.NAMESPACE_URL,self.store.workspace+':comparison:'+key).hex,
                   'workspace':self.store.workspace,'created_at':timestamp(),'actor':self.store.actor,'repair_id':repair_id,
                   'repair_revision':repair['revision'],'repair_status':repair['status'],'origin':repair['origin'],
                   'base':self.public_side(base),'target':self.public_side(target),'path_map':path_map,'delta':delta,
                   'fixed_confirmed':False,'notice':'保存时的两份原件比较；不自动把处理记录、原候选或准确性成绩改成已修复。'}
            self.repository.insert(db,'comparison',value);return value
        return self.store.command(key,'security.retest.compare',{'repair_id':repair_id,**payload},operation)

    # 按处理记录的明确base／target及原摘要下载；目标文件未纳入就报缺口，不找同名替身。
    def source(self,repair_id,which):
        if which not in {'base','target'}:c.fail('REPAIR_SOURCE_KIND','来源侧无效。')
        repair=self.repository.get('repair',repair_id)
        binding=repair[which+'_snapshot'];snapshot=self.projects.detail(binding['id'],verify_sources=False)['snapshot']
        if any(snapshot[key]!=binding[key] for key in ('source_sha256','selection_sha256')):c.fail('REPAIR_SOURCE_BINDING','处理记录与原快照不符，未提供替代来源。',409)
        entry=repair['base']['source'] if which=='base' else repair['target_source']
        if entry is None:c.fail('REPAIR_SOURCE_MISSING','目标文件未纳入新快照；保留覆盖缺口，不提供替代文件。',409)
        raw=self.projects.sources.read(snapshot['upload_id'],entry)
        extension=PurePosixPath(entry['path']).suffix.lower()
        if extension not in {'.py','.js','.json','.txt'}:extension='.bin'
        return raw,'repair-'+which+'-'+entry['sha256'][:16]+extension
