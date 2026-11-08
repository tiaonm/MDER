# 从已核AI原件派生经验提案，审核/否决/撤回都追加版本；经验提示与正式规则、已确认漏洞分开。
# 取回提示时仍核源结果和适用范围，不能因曾approved就永久跨项目复用。
"""Evidence-derived proposals, explicit review, revocation and conservative reuse."""
from copy import deepcopy
from datetime import datetime,timezone,timedelta
import re
import uuid
from ...store import timestamp
from .. import contracts as c
from .contracts import text,texts
from . import recipe_registry

STATUSES={'pending','approved','rejected','withdrawn','expired'}
REVIEW_ORIGINS={'operator','delegated_source_review'}


def _version_order(version):
    """只比较已支持的数字版本/rc，不把未知版本字符串按字典序猜成更新。"""
    match=re.fullmatch(r'(\d+)\.(\d+)\.(\d+)(?:-rc(\d+))?',version)
    if not match:c.fail('AI_EXPERIENCE_VERSION','目标版本无法按当前封闭版本规则核对。',409)
    major,minor,patch,rc=match.groups()
    return (int(major),int(minor),int(patch),1 if rc is None else 0,int(rc or 0))


def _active_review(row,workspace):
    """来源审核是当前精确版本，不凭状态标签或无时区期限放行。"""
    try:
        expiry=datetime.fromisoformat(row['expires_at'])
        valid=expiry.tzinfo is not None and expiry>datetime.now(timezone.utc)
    except (KeyError,ValueError,TypeError):valid=False
    return row.get('workspace')==workspace and row.get('status')=='approved' and valid

# 按experience_id选revision最大项；旧版本仍留在输入历史，不覆盖持久记录。
def current(rows):
    output={}
    for row in rows:
        old=output.get(row['experience_id'])
        if old is None or old['revision']<row['revision']:output[row['experience_id']]=row
    return output

# 仅approved、未到期、同workspace且语言相交，并要求模型包/组合摘要完全相等。
# 不根据框架或版本相似度猜测适用性；此处只决定是否能作为提示取回。
def applicable(row,context,now=None):
    now=now or datetime.now(timezone.utc)
    if row['status']!='approved'or row['workspace']!=context['basis']['workspace']:return False
    if datetime.fromisoformat(row['expires_at'])<=now:return False
    scope=row['scope']
    # No fuzzy version/framework inference: exact analysis/model method plus a
    # language intersection. These are review hints, never a formal rule/model.
    return (bool(set(scope['languages'])&set(context['languages']))and
        scope['model_pack_sha256']==context['basis']['model_pack_sha256']and
        scope['composition_sha256']==context['basis']['composition_sha256'])

# 复用Broker对源任务的核验，Store提供幂等事务，Repository只追加经验和比较原件。
class Experiences:
    # 绑定同一Broker/Store/Repository，避免审核视图与源任务使用不同工作区。
    def __init__(self,broker):self.broker=broker;self.store=broker.store;self.repo=broker.repo
    # 当前视图计算effective_status=expired，不把到期改写回历史approved原件。
    def history(self):
        if not self.repo.ready():return {'items':[],'history':[],'schema_ready':False,'rule_recipes':recipe_registry.catalog()}
        rows=self.repo.list('experience');items=list(current(rows).values())
        for r in items:
            r['effective_status']='expired'if r['status']=='approved'and datetime.fromisoformat(r['expires_at'])<=datetime.now(timezone.utc)else r['status']
            # 新版本只列显式可复核目标；不会把旧批准扩大到整个配方家族。
            r['version_derivation_targets']=self._version_targets(r)
            if r.get('derived_from_experience_version') and r['status']=='approved':
                try:self.verify_version_lineage(r)
                except c.StoreError:r['effective_status']='source_inactive'
        return {'schema':'security-ai-experience-view/1','items':items,'history':rows,'schema_ready':True,
            'rule_recipes':recipe_registry.catalog(),
            'notice':'经验为有适用范围的审核提示，不是发布规则或已确认漏洞；撤回/到期后不再用于新任务，旧引用保留。'}

    def _version_target(self,source,identity,expected_sha=None):
        """目标必须是原已审核配方的同机制更新版；语言相同不能替代机制相同。"""
        if type(identity)is not str or not identity:
            c.fail('AI_EXPERIENCE_VERSION','新版本复核必须显式指定准确配方ID，不能回落默认方法。',409)
        target=recipe_registry.recipe(identity)
        target_sha=c.digest(c.encoded(target))
        if expected_sha is not None and target_sha!=expected_sha:
            c.fail('AI_EXPERIENCE_RECIPE_CHANGED','所选配方准确摘要已变化，未改为其它版本。',409)
        scopes=recipe_registry.experience_scope(source)
        if identity in scopes:
            c.fail('AI_EXPERIENCE_VERSION','该经验已审核此准确版本，不能重复制造新分支。',409)
        same=[]
        for old_id in scopes:
            old=recipe_registry.recipe(old_id)
            if (old['id']==target['id'] and old['language']==target['language'] and
                _version_order(target['version'])>_version_order(old['version'])):
                same.append(old_id)
        if not same or target['language']not in source.get('scope',{}).get('languages',[]):
            c.fail('AI_EXPERIENCE_FAMILY','新版本复核只允许已审核的同机制、同语言家族，不跨机制套用。',409)
        return target,target_sha,sorted(same)

    def _version_targets(self,source):
        """纯读取候选目录；缺包或来源失效不发模型，也不默认选择新目标。"""
        if not _active_review(source,self.store.workspace) or source.get('kind')!='risk_pattern':return []
        if source.get('derived_from_experience_version'):
            try:self.verify_version_lineage(source)
            except c.StoreError:return []
        choices=[]
        for item in recipe_registry.catalog():
            if not item['ready']:continue
            try:target,sha,_=self._version_target(source,item['id'],item['recipe_sha256'])
            except c.StoreError:continue
            choices.append({'id':item['id'],'recipe_sha256':sha,'language':target['language']})
        return choices

    def _reviewed_source(self,version,db=None):
        """重核来源原件、当前批准和AI结果；不以被复制的提案或旧审核代替。"""
        source=self.repo.get('experience',version,db)
        if source.get('workspace')!=self.store.workspace:
            c.fail('AI_EXPERIENCE_NOT_FOUND','当前工作区没有此来源经验。',404)
        self.repo.lock(db,'experience:'+source['experience_id'])
        rows=self.repo.list('experience',source['experience_id'],db)
        latest=current(rows).get(source['experience_id'])
        if latest is None or latest['id']!=version or not _active_review(latest,self.store.workspace):
            c.fail('AI_EXPERIENCE_SOURCE_INACTIVE','来源不是当前仍批准、未过期的准确经验版本。',409)
        if source.get('kind')!='risk_pattern':
            c.fail('AI_EXPERIENCE_FAMILY','仅已审核的风险模式可起同机制规则新版本复核。',409)
        detail=self.broker.detail(source['source_job'])
        try:
            valid=(detail.get('result')is not None and detail.get('state',{}).get('state')=='completed' and
                detail['state']['manifest']['artifacts']['result.json']['sha256']==source['source_result_sha256'])
        except (KeyError,TypeError):valid=False
        if not valid:
            c.fail('AI_EXPERIENCE_SOURCE_CHANGED','来源AI结果未完成或准确原件摘要不符。',409)
        return source

    def verify_version_lineage(self,row,db=None):
        """派生批准仍依赖准确源审核；供规则准入/检索共用，不修改历史记录。"""
        if 'derived_from_experience_version'not in row:return row
        if db is None:
            with self.store.connect()as conn:return self.verify_version_lineage(row,conn)
        seen=set();current_row=row
        for _ in range(8):
            version=current_row.get('derived_from_experience_version')
            if version is None:return row
            if type(version)is not str or version in seen:
                c.fail('AI_EXPERIENCE_LINEAGE','经验新版本谱系循环或标识无效。',409)
            seen.add(version)
            source=self._reviewed_source(version,db)
            if c.digest(c.encoded(source))!=current_row.get('derived_from_experience_sha256'):
                c.fail('AI_EXPERIENCE_SOURCE_CHANGED','经验复核分支的来源字节已变化。',409)
            c.sha(current_row.get('requested_recipe_sha256'))
            target,sha,_=self._version_target(source,current_row.get('requested_recipe_id'),current_row.get('requested_recipe_sha256'))
            if current_row.get('status')=='approved' and current_row.get('rule_recipe_ids')!=[recipe_registry.full_id(target)]:
                c.fail('AI_EXPERIENCE_RECIPE_SCOPE','派生批准没有绑定所请求的准确新版本。',409)
            current_row=source
        c.fail('AI_EXPERIENCE_LINEAGE','经验新版本谱系超过8层，未截断后放行。',409)

    def derive_scope(self,eid,payload,key):
        """显式创建待复核的新family；不改旧批准、不调用模型、不自动批准或发布。"""
        c.fields(payload,{'expected_previous_id','recipe_id','expected_recipe_sha256','confirm_derivation'})
        if payload['confirm_derivation']is not True:
            c.fail('AI_EXPERIENCE_CONFIRM','新版本复核分支须明确确认，旧批准不会自动扩张。',409)
        c.sha(payload['expected_recipe_sha256'])
        if type(eid)is not str or not eid or len(eid)>160:
            c.fail('AI_ID','经验标识无效。')
        def op(db):
            self.repo.lock(db,'experience:'+eid)
            source=self._reviewed_source(payload['expected_previous_id'],db)
            if source['experience_id']!=eid:
                c.fail('AI_EXPERIENCE_CONFLICT','准确来源版本不属于所请求的经验，未改为最新版本。',409)
            self.verify_version_lineage(source,db)
            target,target_sha,source_ids=self._version_target(source,payload['recipe_id'],payload['expected_recipe_sha256'])
            if any(row.get('derived_from_experience_version')==source['id'] and
                   row.get('requested_recipe_id')==payload['recipe_id'] for row in self.repo.list('experience',db=db)):
                c.fail('AI_EXPERIENCE_DERIVATION_EXISTS','同一准确来源和目标已有复核分支，请读取现有记录。',409)
            identity='aix-'+uuid.uuid4().hex
            row={**deepcopy(source),'id':identity+':1','experience_id':identity,'revision':1,'previous_id':None,
                'created_at':timestamp(),'actor':self.store.actor,'status':'pending','expires_at':None,'origin':'versioned_recipe_scope_proposal',
                'review_origin':None,'review_actor':None,'review_note':None,'review_statement':None,
                'derived_from_experience_version':source['id'],
                'derived_from_experience_sha256':c.digest(c.encoded(source)),
                'derived_from_recipe_ids':source_ids,'requested_recipe_id':payload['recipe_id'],
                'requested_recipe_sha256':target_sha,'new_model_inference':False,'rule_publication':False,
                'confirmed_vulnerability':False}
            # 已批准范围、旧更正身份及上一代谱系不可伪装成新一轮审核；准确源由上面单独绑定。
            for name in ('rule_recipe_ids','original_proposal_id','content_origin'):
                row.pop(name,None)
            self.repo.insert(db,'experience',identity,row);return row
        return self.store.command(key,'ai.experience.derive-recipe-scope:'+eid,payload,op)
    # 仅能从正常结果中的精确finding派生pending提案；同源finding已有经验则拒绝重复起草。
    # 经验ID由工作区/源任务/候选确定；源结果摘要、规则/模型组合和未泛化条件一并保存。
    def propose(self,identity,finding_id,key):
        def op(db):
            self.repo.lock(db,'experience:'+identity+':'+finding_id)
            detail=self.broker.detail(identity);result=detail['result']
            row=next((x for x in(result or{}).get('findings',[])if x['id']==finding_id),None)
            if row is None:c.fail('AI_EXPERIENCE_SOURCE','只能从已正常完成且已核引用的AI候选生成经验草稿。',409)
            if any(x['source_job']==identity and x['finding_id']==finding_id for x in self.repo.list('experience',db=db)):
                c.fail('AI_EXPERIENCE_EXISTS','该观察已有经验历史，请在原条目复核，不重复起草。',409)
            context=detail['context'];eid='aix-'+uuid.uuid5(uuid.NAMESPACE_URL,self.store.workspace+':'+identity+':'+finding_id).hex
            kind='false_positive'if row['disposition']=='likely_false_positive'else'model_gap'if detail['job']['mode']=='gap_followup'else'risk_pattern'
            value={'schema':'security-ai-experience/1','id':eid+':1','experience_id':eid,'workspace':self.store.workspace,
                'revision':1,'previous_id':None,'created_at':timestamp(),'status':'pending','kind':kind,
                'title':row['title'],'explanation':row['explanation'],'conditions':row['conditions'],'exceptions':row['unknowns'],
                'references':row['references'],'source_job':identity,'finding_id':finding_id,'basis':detail['job']['basis'],
                'source_result_sha256':detail['state']['manifest']['artifacts']['result.json']['sha256'],
                'model':detail['job']['model'],'provider':detail['job']['provider'],'scope':{'languages':context['languages'],
                    'model_pack_sha256':context['basis']['model_pack_sha256'],'composition_sha256':context['basis']['composition_sha256'],
                    'frameworks':'not_independently_generalized','runtime_versions':'not_verified'},
                'origin':'platform_evidence_proposal','review_origin':None,'review_note':None,'expires_at':None,
                'rule_publication':False,'confirmed_vulnerability':False}
            self.repo.insert(db,'experience',eid,value);return value
        return self.store.command(key,'ai.experience.propose',{'job_id':identity,'finding_id':finding_id},op)
    # 校验明确状态、审核来源、前序ID和有效期；锁内追加revision，冲突不能覆盖旧审核。
    # approved要回核源任务；委托源码意见与操作员意见都不自动成为独立人工结论。
    # 修复对只能来自已存在的比较关系，不能仅改kind标签制造修复证据。
    def revise(self,eid,payload,key):
        c.fields(payload,{'expected_previous_id','status','note','days'}|({'refinement'}if 'refinement'in payload else set())|({'origin'}if 'origin'in payload else set()))
        if type(payload['status'])is not str or payload['status']not in {'approved','rejected','withdrawn','expired'}:c.fail('AI_EXPERIENCE_STATUS','经验只能明确审核、否决、撤回或到期。')
        origin=payload.get('origin','operator')
        if type(origin)is not str or origin not in REVIEW_ORIGINS:
            c.fail('AI_EXPERIENCE_REVIEW_ORIGIN','审核来源只能是操作员复核或明确委托的源码复核。')
        note=text(payload['note']);days=payload['days']
        if type(days)is not int or not 1<=days<=730:c.fail('AI_EXPERIENCE_EXPIRY','有效期应为1至730天。')
        def op(db):
            self.repo.lock(db,'experience:'+eid);rows=self.repo.list('experience',eid,db)
            if not rows:c.fail('AI_EXPERIENCE_NOT_FOUND','当前工作区没有此经验。',404)
            prev=max(rows,key=lambda r:r['revision'])
            if prev['id']!=payload['expected_previous_id']:c.fail('AI_EXPERIENCE_CONFLICT','经验已变化，请刷新；未覆盖旧审核。',409)
            if payload['status']=='approved':
                if prev.get('derived_from_experience_version'):
                    self.verify_version_lineage(prev,db)
                    refinement=payload.get('refinement')
                    if type(refinement)is not dict or refinement.get('recipe_ids')!=[prev['requested_recipe_id']]:
                        c.fail('AI_EXPERIENCE_RECIPE_SCOPE','新版本复核须明确只批准本分支请求的准确配方。',409)
                self.broker.detail(prev['source_job']) # Source authority cannot be replaced by a cached proposal.
                if prev['status']not in {'pending','rejected'}:c.fail('AI_EXPERIENCE_TRANSITION','已审核/撤回经验不能静默重新激活。',409)
            elif payload['status']=='rejected'and prev['status']!='pending':c.fail('AI_EXPERIENCE_TRANSITION','只能否决待确认提案；已审核项请撤回。',409)
            row={**deepcopy(prev),'revision':prev['revision']+1,'previous_id':prev['id'],'id':eid+':'+str(prev['revision']+1),
                'created_at':timestamp(),'status':payload['status'],'review_origin':origin,'review_actor':self.store.actor,'review_note':note,
                'expires_at':(datetime.now(timezone.utc)+timedelta(days=days)).isoformat()if payload['status']=='approved'else prev['expires_at']}
            refinement=payload.get('refinement')
            if refinement is not None:
                c.fields(refinement,{'kind','conditions','exceptions'}|({'recipe_ids'}if 'recipe_ids'in refinement else set()))
                if type(refinement['kind'])is not str or refinement['kind']not in {'risk_pattern','false_positive','model_gap','repair_pair'}:
                    c.fail('AI_EXPERIENCE_KIND','经验类型无效。')
                if refinement['kind']=='repair_pair'and not prev.get('comparison_id'):
                    c.fail('AI_EXPERIENCE_REPAIR','修复对须来自有原件的比较，不能只改标签。',409)
                row.update(kind=refinement['kind'],conditions=texts(refinement['conditions']),exceptions=texts(refinement['exceptions']),
                    content_origin=origin+'_refinement',original_proposal_id=prev.get('original_proposal_id',eid+':1'))
                # 仅审核者明确给出的闭合目录项进入规则准入；缺字段不扩张旧经验范围。
                if 'recipe_ids' in refinement:
                    row['rule_recipe_ids']=recipe_registry.experience_scope({'rule_recipe_ids':refinement['recipe_ids']})
            row['review_statement']=('delegated_source_opinion_not_independent_human_verdict'if origin=='delegated_source_review'
                else'operator_opinion_not_independent_verdict')
            self.repo.insert(db,'experience',eid,row);return row
        return self.store.command(key,'ai.experience.revise:'+eid,payload,op)
    # 先筛当前有效版本，再逐条回核源结果/比较摘要；失效或不闭合的记录不进入新提示。
    # 优先同快照并最多取5条，保留审核人/来源/条件/例外，历史引用不因停用被删除。
    def retrieve(self,context):
        if not self.repo.ready():return []
        candidates=[r for r in current(self.repo.list('experience')).values()if applicable(r,context)]
        accepted=[]
        for row in sorted(candidates,key=lambda r:(r['basis']['snapshot_id']!=context['basis']['snapshot_id'],-r['revision'],r['experience_id'])):
            try:
                self.verify_version_lineage(row)
                detail=self.broker.detail(row['source_job'])
                if detail['state']['manifest']['artifacts']['result.json']['sha256']!=row['source_result_sha256']:continue
                if row.get('comparison_id'):
                    comp=self.repo.get('comparison',row['comparison_id'])
                    if c.digest(c.encoded(comp))!=row['comparison_sha256']:continue
                    self.broker.detail(comp['old_job']['id'])
            except (c.StoreError,OSError,ValueError,KeyError):continue
            accepted.append({**{k:deepcopy(row[k])for k in ('id','experience_id','revision','kind','title','explanation','conditions','exceptions','scope','source_job','source_result_sha256','expires_at')},
                **({'rule_recipe_ids':deepcopy(row['rule_recipe_ids'])}if 'rule_recipe_ids'in row else {}),
                'review_note':row.get('review_note'),'review_origin':row.get('review_origin'),'review_actor':row.get('review_actor'),
                'content_origin':row.get('content_origin',row['origin']),
                'comparison_id':row.get('comparison_id'),'review_statement':row.get('review_statement')})
            if len(accepted)==5:break
        return accepted
    # 比较须两份不同且引用已核的正常结果；跨快照必须有精确修复记录及源码摘要绑定。
    # 只用标题/路径/引用文本做精确对应；旧候选未重报明确不等于已修复。
    def compare(self,payload,key):
        c.fields(payload,{'old_job_id','new_job_id','repair_id','repair_note'})
        note=text(payload['repair_note'])
        def op(db):
            old=self.broker.detail(payload['old_job_id']);new=self.broker.detail(payload['new_job_id'])
            if old['result']is None or new['result']is None:c.fail('AI_COMPARE_COMPLETED','比较需要两个引用已核的正常结果。',409)
            if old['job']['id']==new['job']['id']:c.fail('AI_COMPARE_PROJECT','比较需要两个不同运行。',409)
            repair=None
            if old['job']['snapshot_id']!=new['job']['snapshot_id']:
                if payload['repair_id']is None:c.fail('AI_COMPARE_PROJECT','新旧源码须有现有修复记录的明确关联，不能按相似名称合并。',409)
                from ..retest_repository import RetestRepository
                repair=RetestRepository(self.store).get('repair',payload['repair_id'])
                if repair['base_snapshot']['id']!=old['job']['snapshot_id']or repair['target_snapshot']['id']!=new['job']['snapshot_id']:
                    c.fail('AI_COMPARE_REPAIR_BINDING','修复记录不是这两个源码版本的关联。',409)
                for label,job in (('base_snapshot',old['job']),('target_snapshot',new['job'])):
                    snapshot=self.broker.builder().projects.detail(job['snapshot_id'])['snapshot']
                    if any(repair[label][k]!=snapshot[k]for k in ('id','source_sha256','selection_sha256')):
                        c.fail('AI_COMPARE_REPAIR_SOURCE','修复关联与实际源码摘要不符。',409)
            # 以规范编码的标题与原引用构造精确匹配键，不用模型打分或相似度合并问题。
            def fingerprint(row):return c.digest(c.encoded([row['title'],[(r['path'],r['quote'])for r in row['references']]]))
            before={fingerprint(r):r for r in old['result']['findings']};after={fingerprint(r):r for r in new['result']['findings']}
            value={'schema':'security-ai-comparison/1','id':'aicmp-'+uuid.uuid4().hex,'workspace':self.store.workspace,'created_at':timestamp(),
                'old_job':old['job'],'new_job':new['job'],'repair_note':note,'repair_reference':deepcopy(repair),
                'matching_method':'exact_title_path_quote_only',
                'retained':[{'old':before[x]['id'],'new':after[x]['id']}for x in sorted(before.keys()&after.keys())],
                'not_reproduced_not_proven_fixed':[before[x]['id']for x in sorted(before.keys()-after.keys())],
                'new_or_unmatched':[after[x]['id']for x in sorted(after.keys()-before.keys())],
                'old_coverage_limits':old['result']['coverage_limits'],'new_coverage_limits':new['result']['coverage_limits'],
                'limitations':['非确定性AI未重报不是修复证明。','这里只做精确文本引用对齐，不合并规则事实。','范围/源码/模型变化保留双方身份；缺口不清零。']}
            self.repo.insert(db,'comparison',old['job']['basis']['project_id'],value);return value
        return self.store.command(key,'ai.compare',payload,op)
    # 从可核新旧比较起草pending修复对线索，保存双方限制；不是自动签发修复结论。
    def propose_comparison(self,identity,key):
        def op(db):
            self.repo.lock(db,'experience-comparison:'+identity);comparison=self.repo.get('comparison',identity,db)
            old=self.broker.detail(comparison['old_job']['id']);new=self.broker.detail(comparison['new_job']['id'])
            if old['result']is None or new['result']is None:c.fail('AI_EXPERIENCE_COMPARISON','比较两侧须有正常、引用已核的原件。',409)
            if any(r.get('comparison_id')==identity for r in self.repo.list('experience',db=db)):
                c.fail('AI_EXPERIENCE_EXISTS','该比较已有经验历史，未重复生成。',409)
            ctx=new['context'];eid='aix-'+uuid.uuid5(uuid.NAMESPACE_URL,self.store.workspace+':comparison:'+identity).hex
            row={'schema':'security-ai-experience/1','id':eid+':1','experience_id':eid,'workspace':self.store.workspace,'created_at':timestamp(),
                'revision':1,'previous_id':None,'status':'pending','kind':'repair_pair','title':'新旧运行比较线索（尚未证明修复）',
                'explanation':f"保留对应{len(comparison['retained'])}项，旧候选本次未重报{len(comparison['not_reproduced_not_proven_fixed'])}项，新出现或未对齐{len(comparison['new_or_unmatched'])}项。仅以固定原件作复核线索，非确定性差异不能证明修复。",
                'conditions':['同时核对新旧源码、规则/模型、选区及修复说明。','未重报不能单独判定修复，变化须有源码依据。'],
                'exceptions':deepcopy(comparison['limitations']),'references':[deepcopy(r)for side in (old,new)for finding in side['result']['findings']for r in finding['references']],
                'source_job':new['job']['id'],'finding_id':None,'basis':new['job']['basis'],'source_result_sha256':new['state']['manifest']['artifacts']['result.json']['sha256'],
                'model':new['job']['model'],'provider':new['job']['provider'],'scope':{'languages':ctx['languages'],
                    'model_pack_sha256':ctx['basis']['model_pack_sha256'],'composition_sha256':ctx['basis']['composition_sha256'],
                    'frameworks':'not_independently_generalized','runtime_versions':'not_verified'},
                'origin':'platform_comparison_proposal','review_origin':None,'review_note':None,'expires_at':None,
                'comparison_id':identity,'comparison_sha256':c.digest(c.encoded(comparison)),
                'rule_publication':False,'confirmed_vulnerability':False}
            self.repo.insert(db,'experience',eid,row);return row
        return self.store.command(key,'ai.experience.comparison-propose',{'comparison_id':identity},op)
    # 仅列同快照或既有修复记录明确关联的完成任务，不按项目名称猜同源版本。
    def comparison_options(self,snapshot):
        if not self.repo.ready():return {'items':[]}
        from ..retest_repository import RetestRepository
        repository=RetestRepository(self.store);links={snapshot:[None]}
        if repository.ready():
            for r in repository.list('repair'):
                if r['target_snapshot']['id']==snapshot:links.setdefault(r['base_snapshot']['id'],[]).append(r['id'])
        return {'items':[{'job_id':j['id'],'snapshot_id':j['snapshot_id'],'model':j['model'],'mode':j['mode'],'repair_id':link}
            for j in self.repo.list('job')if j['snapshot_id']in links and self.broker.events(j['id'])[-1]['state']=='completed'
            for link in links[j['snapshot_id']]],'notice':'跨源码版本仅列出现有修复记录的明确关联；不按项目名称猜测同一项目。'}
