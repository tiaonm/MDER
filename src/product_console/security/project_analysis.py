# 工作区只读项目地图，原生结果、源码和组合身份复核后分页展示，不触发新分析或模型。
"""Workspace-scoped immutable analysis views. GET never starts/replays work."""
import json,re
from . import contracts as c,task_records as records
from .native_adapter import NativeAdapter
from .projects import SecurityProjects
from .findings import Findings
from ..local_projects import ordinary
from .native_tool import installation, project_format

PACK='native-source/0.2.0-rc1'
SECTIONS={'files','functions','imports','calls','gaps','plans','contexts'}

class ProjectAnalysisViews:
    def __init__(self,manager,projects):self.manager,self.projects=manager,projects
    def runs(self,snapshot_id):
        self.projects.detail(snapshot_id,verify_sources=False)
        with self.manager.store.connect()as db:
            self.manager.require_schema(db)
            rows=db.execute("SELECT id,request FROM security_jobs WHERE workspace=%s AND request->'snapshot'->>'id'=%s AND request->>'schema'='security-native-task-request/v1' ORDER BY created_at DESC,id",(self.manager.store.workspace,snapshot_id)).fetchall()
        return rows
    # 只接受已提交正常完成的新格式运行，重新解析原stdout并与规范结果逐项核对，不由部分输出补地图。
    def load(self,snapshot_id,tid):
        detail=self.projects.detail(snapshot_id);snapshot=detail['snapshot'];request=self.manager.indexed(tid)
        if request.get('schema')!='security-native-task-request/v1' or request['snapshot']['id']!=snapshot_id or request['workspace']!=self.manager.store.workspace:
            c.fail('PROJECT_ANALYSIS_NOT_FOUND','当前工作区没有这个项目分析。',404)
        state=self.manager.detail(tid)
        if not(state['index_state']=='committed'and state['status']=='completed'and state['observed_status']=='completed'and state['exit_confirmed']and not state['cancel_requested']and state.get('result')):
            c.fail('PROJECT_ANALYSIS_NOT_COMPLETED','该任务未正常完成；不从部分stdout补出地图或零问题。',409)
        if not project_format(request['specification'].get('rule_pack')):
            c.fail('PROJECT_ANALYSIS_LEGACY','旧运行保留原结果，没有此版项目地图；需显式选择新版分析。',409)
        if any(request['snapshot'][k]!=snapshot[k]for k in ('id','project_id','source_sha256','selection_sha256','upload_id')):
            c.fail('PROJECT_ANALYSIS_SOURCE_CHANGED','分析与当前快照绑定不符，未换成相似来源。',409)
        fs=Findings(self.manager,self.projects)
        original=fs.read_json(state,'request.json',4*1024*1024)
        if original!=request:c.fail('PROJECT_ANALYSIS_REQUEST','请求原件不一致。',409)
        result=fs.read_json(state,'result.json',64*1024*1024)
        raw=self.manager.download(tid,'stdout.json')
        directory=records.folder(self.manager.root,tid)
        parsed=NativeAdapter().parse({'stdout':raw,'request':request,'reader':lambda e:ordinary(directory/'job/source'/c.relative_path(e['path'])).read_bytes()})
        if any(result.get(k)!=value for k,value in parsed.items()):c.fail('PROJECT_ANALYSIS_NORMALIZED','规范化结果与原件不一致。',409)
        if result.get('raw_stdout_sha256')!=state['artifacts']['stdout.json']['sha256']:c.fail('PROJECT_ANALYSIS_RAW','原输出摘要不符。',409)
        return parsed['project_analysis'],request,state
    # 选择可核的新格式运行；旧格式和失败原因留在视图，当前安装组合是否一致另列。
    def overview(self,snapshot_id):
        rows=self.runs(snapshot_id);runs=[];selected=None;failures=[]
        for row in rows:
            state=self.manager.detail(row['id']);request=row['request']
            eligible=project_format(request['specification'].get('rule_pack'))
            runs.append({'id':row['id'],'status':state['observed_status'],'rule_pack':request['specification'].get('rule_pack'),'has_project_format':eligible})
            if selected is None and eligible and state['status']=='completed':
                try:selected=self.load(snapshot_id,row['id'])
                except (ValueError,KeyError,OSError,TypeError,c.StoreError)as exc:failures.append({'task_id':row['id'],'error':str(exc)[:200]})
        if selected is None:
            return {'schema':'security-project-analysis-view/1','available':False,'runs':runs,'failures':failures,
                'notice':'尚无已核实的新格式项目分析；旧结果照常保留。新版方法准入并显式分析后生成地图、计划及本地上下文；旧版不补造地图，读取本页不会运行。','execution_enabled':False}
        analysis,request,state=selected
        try:
            revision=request['specification'].get('engine_revision')
            if revision is None:
                installed=installation(self.manager.root)[0]
            else:
                from .native_candidate import load
                installed=load(self.manager.root,revision)[0]
            current=installed['composition_sha256']==analysis['composition_sha256']
        except (ValueError,OSError,KeyError):current=False
        return {'schema':'security-project-analysis-view/1','available':True,'runs':runs,'failures':failures,'task_id':request['id'],
            'analysis_id':analysis['id'],'current_method':current,'rule_pack':request['specification']['rule_pack'],
            'basis':{k:analysis[k]for k in ('workspace','snapshot_id','project_id','input_sha256','composition_sha256','rule_pack_sha256','model_pack_sha256')},
            'state':analysis['processing_state'],'coverage':analysis['coverage'],'counts':{k:len(analysis[k])for k in SECTIONS},
            'execution_rules':analysis['execution_rules'],'limitations':analysis['limitations'],'model_calls':0,'dispatch_allowed':False,'execution_enabled':False}
    # 只接受登记分区和有限页码，分页响应携带同analysis_id和摘要，不能拼接不同运行的页面。
    def section(self,snapshot_id,tid,section,page):
        if section not in SECTIONS or not re.fullmatch(r'0|[1-9][0-9]{0,3}',page):c.fail('PROJECT_ANALYSIS_PAGE','分区或页码无效。')
        data,_,_=self.load(snapshot_id,tid);rows=data[section];at=int(page)*50
        return {'schema':'security-project-analysis-page/1','analysis_id':data['id'],'section':section,'page':int(page),'total':len(rows),'items':rows[at:at+50],'has_more':at+50<len(rows),
                'summary':{'task_id':tid,'analysis_id':data['id'],'state':data['processing_state'],'coverage':data['coverage'],
                'counts':{k:len(data[k])for k in SECTIONS},'execution_rules':data['execution_rules'],'limitations':data['limitations'],
                'basis':{k:data[k]for k in ('workspace','snapshot_id','project_id','input_sha256','composition_sha256','rule_pack_sha256','model_pack_sha256')}}}
    # 引用须有确切span并回读该输入的原摘要；输出本地脱敏片段而非向外发送源码。
    def source(self,snapshot_id,tid,ref):
        data,request,_=self.load(snapshot_id,tid)
        row=next((e for key in ('calls','functions','gaps')for e in data[key]if e['id']==ref),None)
        if row is None or row.get('span')is None:c.fail('PROJECT_ANALYSIS_LOCATION','该引用没有可核精确源码位置。',404)
        entry=next(e for e in request['specification']['inputs']if e['path']==row['path'])
        raw=ordinary(records.folder(self.manager.root,tid)/'job/source'/c.relative_path(entry['path'])).read_bytes()
        if len(raw)!=entry['bytes']or c.digest(raw)!=entry['sha256']:c.fail('PROJECT_ANALYSIS_SOURCE','源码原件不符。',409)
        from security_engine.project.context import snippet
        return {'schema':'security-project-source/1','analysis_id':data['id'],'reference':ref,'source':snippet(row['path'],row['span'],raw),'notice':'本地脱敏片段，原坐标指向原始字节；未外发。'}
    def download(self,snapshot_id,tid):
        data,_,_=self.load(snapshot_id,tid);return c.encoded(data)
