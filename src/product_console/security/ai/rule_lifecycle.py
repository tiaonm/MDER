# 草稿、评估、发布、通道和运行都是追加事实；内部资料通过不等于外部独立准入。
"""经验规则生命周期：只编译已登记的数据配方，不执行目标或模型生成代码。"""
from copy import deepcopy
from datetime import datetime,timezone
from pathlib import Path
import json,time,uuid
from ...store import timestamp
from .. import contracts as c
from ..projects import SecurityProjects
from .experience import current, Experiences
from .rule_repository import RuleRepository
from . import rule_engine as engine
from . import recipe_registry as recipes
from .rule_datasets import Datasets
from .packaged_analysis import scored_source_identity, retained_evidence, prepare_analysis
import base64

DATASET='rules/experience-review-corpus/0.1.0-rc1/corpus.json'
DATASET_SHA='86046730f26f100cfea843868322b0836bb7ad6788e82060d77d272f4a326c24'
CHANNELS={'experimental','production'}
EXTERNAL_POLICY='external-review-admission/1'
# rc2引用式材料只有这份已交回计划授权；它是评估输入，不冒充E算法运行依赖。
JS_RC2_CORPUS_PLAN = {
    'path': '实施记录/引擎窗口/E0026_D157_JS数据对象修复/revision-02/author_plan.json',
    'bytes': 102402, 'sha256': '88ab081587081c806996fa9b149532105ce9b79a69edb0146de992fa127e172e'}
_RC2_REFERENCE = 'rules/javascript-request-flow/0.3.0-rc2/corpus.json'
_RC2_OLD_CORPUS = 'rules/javascript-request-flow/0.3.0-rc1/corpus.json'
_RC2_NEW_CORPUS = 'tests/verification/d157_r2/js_engine_materials/lexical-corpus-frozen-v1.json'


def _corpus_json(raw):
    """引用材料严格解码：重复键、非JSON常数或损坏输入不能被后值悄悄覆盖。"""
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('duplicate_json_key')
            result[key] = value
        return result
    try:
        return json.loads(raw, object_pairs_hook=pairs,
            parse_constant=lambda value: (_ for _ in ()).throw(ValueError('non_json_constant')))
    except (ValueError, UnicodeError, RecursionError):
        c.fail('RULE_CORPUS_FORMAT', '内部评估材料不是严格JSON，未补空案例。', 409)


def _read_corpus_member(root, ref):
    """按准确相对路径/字节数/SHA读取本地评估原件，不跟随到工作根以外。"""
    c.fields(ref, {'path', 'bytes', 'sha256'})
    c.relative_path(ref['path']); c.sha(ref['sha256'])
    if type(ref['bytes']) is not int or not 0 < ref['bytes'] <= 256 * 1024:
        c.fail('RULE_CORPUS_CHANGED', '内部评估原件大小无效或超限。', 409)
    base = Path(root).resolve(); path = base / ref['path']
    try:
        if not path.is_file() or path.is_symlink() or not path.resolve().is_relative_to(base):
            c.fail('RULE_CORPUS_CHANGED', '内部评估原件缺失或越出准确工作根。', 409)
        raw = path.read_bytes()
    except OSError:
        c.fail('RULE_CORPUS_CHANGED', '内部评估原件不可读。', 409)
    if len(raw) != ref['bytes'] or c.digest(raw) != ref['sha256']:
        c.fail('RULE_CORPUS_CHANGED', '内部评估原件字节或摘要已变化。', 409)
    return raw


def _rc2_internal_corpus(root, recipe):
    """纯读取rc2的45+12作者回归，保存两层原件；不派发解析器或平台任务。

    descriptor只引用来源，不是案例本身。计划授权、来源原字节、案例集合及组合身份
    分别记录；作者资料既不是未见独立评价，也不授予production晋级。
    """
    plan = _corpus_json(_read_corpus_member(root, JS_RC2_CORPUS_PLAN))
    if type(plan) is not dict or plan.get('recipe_id') != recipes.JS_FLOW_V3_R2_ID:
        c.fail('RULE_CORPUS_PLAN', '引用式内部资料缺准确rc2冻结计划。', 409)
    def member(name):
        rows = [row for key in ('production_files', 'dependency_refs')
                for row in plan.get(key, []) if type(row) is dict and row.get('path') == name]
        if len(rows) != 1:
            c.fail('RULE_CORPUS_PLAN', '内部资料不在冻结计划的准确白名单或引用重复。', 409)
        return deepcopy(rows[0])
    descriptor_ref = member(_RC2_REFERENCE)
    reference = _corpus_json(_read_corpus_member(root, descriptor_ref))
    c.fields(reference, {'schema', 'regression_corpus_ref', 'expectations_unchanged',
                         'source_execution', 'security_confirmation', 'new_materials_path'})
    if (reference['schema'] != 'E0026-js-lexical-regression-reference/1'
            or reference['expectations_unchanged'] is not True
            or reference['source_execution'] is not False or reference['security_confirmation'] is not False
            or reference['new_materials_path'] != _RC2_NEW_CORPUS
            or reference['regression_corpus_ref'] != member(_RC2_OLD_CORPUS)):
        c.fail('RULE_CORPUS_REFERENCE', 'rc2引用身份/路径/原预期声明与冻结计划不符。', 409)
    layers, all_cases, refs, seen = [], [], [], set()
    for layer_id, path, schema, count in (
            ('regression', _RC2_OLD_CORPUS, 'E0026-js-data-object-author-corpus/1', 45),
            ('new_author', _RC2_NEW_CORPUS, 'E0026-rc2-lexical-author-corpus/1', 12)):
        source_ref = member(path)
        corpus = _corpus_json(_read_corpus_member(root, source_ref))
        c.fields(corpus, {'schema', 'origin', 'frozen_before_author_execution',
                          'source_execution', 'security_confirmation', 'cases'})
        if (corpus['schema'] != schema or corpus['frozen_before_author_execution'] is not True
                or corpus['source_execution'] is not False or corpus['security_confirmation'] is not False
                or type(corpus['origin']) is not str or not corpus['origin']
                or type(corpus['cases']) is not list or len(corpus['cases']) != count):
            c.fail('RULE_CORPUS_FORMAT', '作者回归材料类型、范围或具名案例数不符。', 409)
        for case in corpus['cases']:
            required = {'id', 'path', 'source', 'expected', 'expected_path', 'mechanism', 'origin'}
            optional = {'materials', 'gap_marker', 'required_gap'}
            if type(case) is not dict or not required.issubset(case) or set(case) - required - optional:
                c.fail('RULE_CORPUS_FORMAT', '作者案例缺字段或含未批准字段。', 409)
            for key in ('id', 'source', 'expected_path', 'mechanism', 'origin'):
                if type(case[key]) is not str or not case[key] or len(case[key].encode('utf8')) > 256 * 1024:
                    c.fail('RULE_CORPUS_FORMAT', '作者案例文本无效或超限。', 409)
            if case['id'] in seen or case['expected'] not in {'candidate', 'no_candidate', 'gap'}:
                c.fail('RULE_CORPUS_FORMAT', '作者案例身份重复或预期类型未登记。', 409)
            seen.add(case['id']); c.relative_path(case['path']); c.relative_path(case['expected_path'])
            materials = case.get('materials', {})
            if type(materials) is not dict or len(materials) > 16:
                c.fail('RULE_CORPUS_MATERIALS', '作者案例辅助材料须为有界原文本映射。', 409)
            inputs = {case['path']: case['source']}
            for name, text in materials.items():
                c.relative_path(name)
                if name in inputs or type(text) is not str or len(text.encode('utf8')) > 256 * 1024:
                    c.fail('RULE_CORPUS_MATERIALS', '作者辅助材料冲突或不是有界文本。', 409)
                inputs[name] = text
            if (case['expected_path'] not in inputs
                    or any(recipes.intake_kind(name, recipe) != 'source' for name in inputs)
                    or ('required_gap' in case and type(case['required_gap']) is not bool)
                    or ('gap_marker' in case and (type(case['gap_marker']) is not str
                        or not case['gap_marker'] or case['gap_marker'] not in case['source']))):
                c.fail('RULE_CORPUS_FORMAT', '作者案例路径、缺口声明或原位标记不符。', 409)
        refs.append(source_ref)
        layers.append({'id': layer_id, 'origin': corpus['origin'], 'source_ref': source_ref,
                       'count': count, 'case_ids': [case['id'] for case in corpus['cases']]})
        all_cases.extend(deepcopy(corpus['cases']))
    collection_sha = c.digest(c.encoded(all_cases))
    binding = {'schema': 'm.rule-author-corpus-binding/1', 'recipe_id': recipes.full_id(recipe),
               'descriptor_ref': descriptor_ref, 'plan_ref': deepcopy(JS_RC2_CORPUS_PLAN),
               'layers': layers, 'case_collection_sha256': collection_sha}
    dataset = {'path': _RC2_REFERENCE, 'sha256': c.digest(c.encoded(binding)), **binding}
    corpus = {'schema': 'm.rule-author-regression-corpus/1', 'id': 'E0026/0.3.0-rc2/author-regression',
        'origin': 'author_regression_not_independent_evaluation', 'cases': all_cases,
        'layers': layers, 'material_refs': refs, 'descriptor_ref': descriptor_ref,
        'plan_ref': deepcopy(JS_RC2_CORPUS_PLAN), 'case_collection_sha256': collection_sha,
        'independent_external': False, 'promotion_eligible': False}
    return dataset, corpus


# 算法按当前实际文件字节绑定；即使只改注释，旧算法评估也不能用于新身份。
def engine_identity(recipe=None):
    """按配方绑定实际制品；无参数时严格保持旧文件SHA的历史约定。"""
    return recipes.identity(recipe)


def corpus_identity(root, recipe):
    """旧配方沿冻结常量，新配方用自身版本化语料；不混用评估分母。"""
    if recipes.full_id(recipe) == recipes.DEFAULT_ID:
        return {'path': DATASET, 'sha256': DATASET_SHA}
    if recipes.full_id(recipe) == recipes.JS_FLOW_V3_R2_ID:
        return _rc2_internal_corpus(root, recipe)[0]
    return recipes.internal_corpus(recipe)


def load_internal_corpus(root, recipe):
    """M平台与预检共用的纯读入口，返回(dataset身份, corpus内容)，绝不派任务。

    准确rc2解析冻结引用并保留45+12分层；其他已支持配方沿原内联读取，不补空cases。
    """
    if recipes.full_id(recipe) == recipes.JS_FLOW_V3_R2_ID:
        return _rc2_internal_corpus(root, recipe)
    dataset = corpus_identity(root, recipe)
    raw = (Path(root) / dataset['path']).read_bytes()
    if len(raw) > 256 * 1024 or c.digest(raw) != dataset['sha256']:
        c.fail('RULE_CORPUS_CHANGED', '评估资料未冻结或摘要不符。', 409)
    return dataset, json.loads(raw)


def _rc2_case_verdict(case, project, inputs):
    """只核作者材料已声明的预期；不把缺口/未知降成正常，也不代替完整作者方法。

    no_candidate表示没有候选，允许仍有明确覆盖缺口；candidate须在准确评分文件命中机制。
    required_gap及gap_marker独立守住有关未知，基础设施失败不能用任意gap充数。
    """
    outputs = project['files']
    candidates = [item for row in outputs for item in row['candidates']]
    gaps = [item for row in outputs for item in row['gaps']]
    matched = [item for row in outputs if row['path'] == case['expected_path']
               for item in row['candidates'] if item.get('mechanism') == case['mechanism']]
    expected_ok = {'candidate': bool(matched), 'no_candidate': not candidates,
                   'gap': not candidates and bool(gaps)}[case['expected']]
    required_ok = not case.get('required_gap') or bool(gaps)
    marker_ok = True
    if 'gap_marker' in case:
        raw = inputs[case['path']]; marker = case['gap_marker'].encode('utf8')
        lo = raw.index(marker); hi = lo + len(marker)
        marker_ok = any(item.get('path') == case['path'] and type(item.get('start_byte')) is int
            and type(item.get('end_byte')) is int and item['start_byte'] < hi and lo < item['end_byte']
            for item in gaps)
    infrastructure_ok = not any(type(item.get('reason')) is str and item['reason'].startswith(
        ('parser_dependency', 'parser_process', 'parser_cleanup', 'js_analysis_job_deadline')) for item in gaps)
    checks = {'declared_expected': expected_ok, 'required_gap': required_ok,
              'related_gap_marker': marker_ok, 'no_infrastructure_failure': infrastructure_ok}
    return all(checks.values()), checks


# 核规则制品自身封闭载荷摘要；无密钥摘要是完整性检查，不是独立签名。
def verified(row):
    if row.get('sha256')!=c.digest(c.encoded({k:v for k,v in row.items()if k!='sha256'})):
        c.fail('RULE_RECORD_DIGEST','规则制品摘要不符；未补齐或重跑。',409)
    return row


# 显式动作服务：页面GET只读，编译只接受固定配方，模型文本不能变成可执行规则。
class RuleLifecycle:
    # 共享Broker的工作区／来源回读能力，生命周期记录写入独立规则表。
    def __init__(self,broker):
        self.broker,self.root,self.store=broker,broker.root,broker.store
        self.repo=RuleRepository(self.store)

    # 每次生成新ID、时间及摘要，通道切换也追加事件；不提供覆盖历史版本的UPDATE。
    def _save(self,db,kind,subject,values):
        # 每次动作追加独立记录；通道指针也是历史事件，不做UPDATE。
        row={'schema':'experience-rule-'+kind+'/1','id':'er-'+kind+'-'+uuid.uuid4().hex,
            'workspace':self.store.workspace,'created_at':timestamp(),'actor':self.store.actor,**values}
        row['sha256']=c.digest(c.encoded(row));self.repo.insert(db,kind,subject,row)
        return row

    # 数据库层核存储摘要后再核制品内摘要，来源身份与内容一致性分别守住。
    def _get(self,kind,identity,db=None):
        return verified(self.repo.get(kind,identity,db))

    # 只接最新、approved、未过期且适用Python风险模式的经验；原AI结果摘要还须真实回读匹配。
    def _experience(self,version,db=None,recipe=None):
        """必须是仍生效的准确经验版本；拒绝旧批准、已撤回或失效原件。"""
        # 静态来源具有独立命名空间与回核路径，不能伪装成AI结果。
        if type(version)is str and version.startswith('static:'):
            from .static_feedback import StaticFeedback
            return StaticFeedback(self.broker).active(version,db=db,recipe=recipe)
        row=self.broker.repo.get('experience',version,db)
        # 新版本复核是独立pending分支；原来源失效时不能借派生批准继续放行。
        Experiences(self.broker).verify_version_lineage(row,db)
        if db is not None:self.broker.repo.lock(db,'experience:'+row['experience_id'])
        latest=current(self.broker.repo.list('experience',row['experience_id'],db))[row['experience_id']]
        if(latest['id']!=version or latest['status']!='approved'
            or datetime.fromisoformat(latest['expires_at'])<=datetime.now(timezone.utc)):
            c.fail('RULE_EXPERIENCE_INACTIVE','来源经验已变化、未批准或已失效。',409)
        language=(recipe if recipe is not None else recipes.recipe())['language']
        if row['kind']!='risk_pattern'or language not in row['scope']['languages']:
            c.fail('RULE_RECIPE_SCOPE','风险经验必须明确审核为所选配方语言和机制适用。',409)
        # Python/risk_pattern不是跨机制授权；旧记录无显式范围只可沿旧配方使用。
        if recipes.full_id(recipe if recipe is not None else recipes.recipe()) not in recipes.experience_scope(row):
            c.fail('RULE_RECIPE_SCOPE','此经验未明确审核为所选规则配方适用，不能跨机制套用。',409)
        detail=self.broker.detail(row['source_job'])
        if detail['state']['manifest']['artifacts']['result.json']['sha256']!=row['source_result_sha256']:
            c.fail('RULE_EXPERIENCE_SOURCE','经验原始结果摘要不符。',409)
        return row

    # 草稿同时绑定固定配方、算法字节及准确经验版本，任何一层变化都要求另建而非套用旧评估。
    def _draft(self,identity,expected=None,db=None):
        row=self._get('draft',identity,db)
        if expected is not None and row['sha256']!=expected:c.fail('RULE_DRAFT_CHANGED','规则草稿摘要已变化。',409)
        recipes.validate(row['recipe'])
        if row['engine_sha256']!=engine_identity(row['recipe']):c.fail('RULE_ENGINE_CHANGED','算法已修订，须新草稿与评估。',409)
        source=self._experience(row['experience_version'],db,row['recipe'])
        if c.digest(c.encoded(source))!=row['experience_sha256']:c.fail('RULE_EXPERIENCE_CHANGED','经验字节身份不符。',409)
        return row

    # 按追加revision取通道当前指针；无指针返回None，不默认某个旧release生效。
    def pointer(self,channel,db=None):
        if type(channel)is not str or channel not in CHANNELS:c.fail('RULE_CHANNEL','规则通道不存在。')
        rows=self.repo.list('channel',channel,db)
        return verified(max(rows,key=lambda r:r['revision']))if rows else None

    # 先锁工作区通道，再比较准确前驱ID；两个发布者不能静默覆盖对方指针。
    def _cas(self,db,channel,expected):
        if type(channel)is not str or channel not in CHANNELS:c.fail('RULE_CHANNEL','规则通道不存在。')
        self.repo.lock(db,'channel:'+channel)
        prior=self.pointer(channel,db)
        if(prior['id']if prior else None)!=expected:c.fail('RULE_CHANNEL_CONFLICT','发布通道已变化，请刷新；未覆盖。',409)
        return prior

    # 表未准备时返回明确schema_ready=false和空视图，不因GET自动建表或运行评估。
    def view(self):
        ready=self.repo.ready();recipe=engine.recipe()
        empty={k:[]for k in ('drafts','evaluations','releases','runs','experiences')}
        if ready:
            empty.update({k:[verified(r)for r in self.repo.list(kind)]for k,kind in
                [('drafts','draft'),('evaluations','evaluation'),('releases','release'),('runs','run')]})
            empty['experiences']=[r for r in current(self.broker.repo.list('experience')).values()
                if r['status']=='approved'and r['kind']=='risk_pattern'and bool({'python','javascript'}&set(r['scope']['languages']))
                and datetime.fromisoformat(r['expires_at'])>datetime.now(timezone.utc)]
        from .static_feedback import StaticFeedback
        feedback=StaticFeedback(self.broker).history()
        # 只列仍获准风险模式；真正创建和运行仍由active重新核来源/期限/摘要。
        empty['experiences'] += [row for row in feedback.get('items',[])
            if row.get('effective_status',row.get('status'))=='approved'and row.get('kind')=='risk_pattern']
        catalog=recipes.catalog()
        for item in catalog:
            # 后端按每个明确方法给出适用经验版本；UI换方法只选这一组，不靠标题猜机制。
            item['experience_versions']=[row['id']for row in empty['experiences']
                if item['id']in recipes.experience_scope(row)]
        return {'schema':'experience-rule-workbench/1','schema_ready':ready,'recipe':recipe,
            'recipe_sha256':c.digest(c.encoded(recipe)),'recipes':catalog,**empty,
            'datasets':Datasets(self.broker).history(),
            'channels':{ch:self.pointer(ch)if ready else None for ch in sorted(CHANNELS)},
            'notice':'经验到固定配方的映射是待审草稿，不是模型生成代码。内部隔离资料不是外部保留集；正式准入仍待独立外部评估。所有运行只读源码，候选不代表已确认漏洞。'}

    # 操作者显式把当前获准经验映射为待审固定配方；经验获准不会自动发布规则。
    def create(self,payload,key):
        """保存待审的固定配方映射；不会因经验已批准就自动发布。"""
        c.fields(payload,{'experience_version','expected_recipe_sha256'}|({'recipe_id'}if 'recipe_id'in payload else set()))
        recipe=recipes.recipe(payload.get('recipe_id'));recipe_sha=c.digest(c.encoded(recipe))
        if recipe_sha!=payload['expected_recipe_sha256']:c.fail('RULE_RECIPE_CHANGED','方法已变化，请刷新。',409)
        # 草稿计数与经验状态在事务锁内检查，100条上限不靠删除历史释放。
        def op(db):
            self.repo.lock(db,'draft')
            if len(self.repo.list('draft',db=db))>=100:c.fail('RULE_DRAFT_LIMIT','草稿达100条；保留历史，不自动扩容。',409)
            source=self._experience(payload['experience_version'],db,recipe)
            return self._save(db,'draft',source['experience_id'],{
                'experience_version':source['id'],'experience_sha256':c.digest(c.encoded(source)),
                'recipe':recipe,'recipe_sha256':recipe_sha,'engine_sha256':engine_identity(recipe),
                'conditions':source['conditions'],'exceptions':source['exceptions'],'source_basis':source['basis'],
                'mapping_state':'proposed_fixed_recipe_requires_review','formal_publication':False})
        return self.store.command(key,'rule.create',payload,op)

    # 对固定摘要的内部语料实算；本组评估明确不具production晋级资格。
    def evaluate(self,identity,payload,key):
        """用冻结的内部复核资料实算，结果与准确草稿/算法/资料摘要绑定。"""
        c.fields(payload,{'expected_draft_sha256'}|({'dataset_version'}if 'dataset_version'in payload else set()))
        if 'dataset_version'in payload:
            return self._evaluate_external(identity,payload,key)
        # 候选、无候选且无缺口、明确缺口三类预期各自求值，空结果不能自动通过。
        def op(db):
            draft=self._draft(identity,payload['expected_draft_sha256'],db)
            dataset,corpus=load_internal_corpus(self.root,draft['recipe']);results=[]
            author_reference=recipes.full_id(draft['recipe'])==recipes.JS_FLOW_V3_R2_ID
            # oracle与源码同批冻结；空跑不能通过正例或预期缺口。
            for case in corpus['cases']:
                source=case['source'].encode('utf-8')
                if recipes.full_id(draft['recipe'])in{recipes.DESERIALIZATION_V4_ID,recipes.DESERIALIZATION_V5_ID,*recipes.JS_FLOW_IDS}:
                    # 版本声明是独立原件，不把标签/宿主版本伪传成目标minor；旧语料分支不变。
                    materials=case.get('materials',{})
                    if type(materials)is not dict or len(materials)>16:
                        c.fail('RULE_CORPUS_MATERIALS','内部版本材料须为有界原字节文本映射。',409)
                    inputs={case['path']:source}
                    for path,text in materials.items():
                        c.relative_path(path)
                        if path in inputs or type(text)is not str or recipes.intake_kind(path,draft['recipe'])not in{'dependency','source'}:
                            c.fail('RULE_CORPUS_MATERIALS','内部上下文不能覆盖主源码或借用未支持文件角色。',409)
                        inputs[path]=text.encode('utf8')
                    project=recipes.analyze_project(inputs,draft['recipe'])
                    # 内部评分与真实首次分析共享同一严格原位投影，保存E原工件而非改写它。
                    if recipes.is_js_flow(draft['recipe']):
                        project=prepare_analysis(project,inputs,draft['recipe'])
                    # 新跨文件内部资料显式指定评分文件；辅助输入不冒充主文件证据。
                    scored=case.get('expected_path',case['path']) if recipes.cross_file_method(draft['recipe']) else case['path']
                    if scored not in inputs or recipes.intake_kind(scored,draft['recipe'])!='source':
                        c.fail('RULE_CORPUS_SCORE_PATH','内部评分文件必须是本组实际提供的源码。',409)
                    outputs=[r for r in project['files']if r['path']==scored]
                    if len(outputs)!=1:
                        c.fail('RULE_CORPUS_ANALYSIS_COVERAGE','内部评价缺准确源码输出，未补空结果。',409)
                    result=outputs[0]
                else:
                    result=recipes.analyze(source,case['path'],draft['recipe'])
                hit=bool(result['candidates']);gap=bool(result['gaps'])
                oracle_checks={}
                if author_reference:
                    passed,oracle_checks=_rc2_case_verdict(case,project,inputs)
                else:
                    passed={'candidate':hit,'no_candidate':not hit and not gap,'gap':not hit and gap}[case['expected']]
                results.append({'id':case['id'],'expected':case['expected'],'passed':passed,
                    **({'oracle_checks':oracle_checks,'oracle_scope':'declared_author_corpus_fields_not_full_author_method'}if author_reference else {}),
                    **(scored_source_identity(source,scored,inputs[scored],result)
                       if recipes.is_js_flow(draft['recipe']) else {'source_sha256':c.digest(source)}),'result':result,
                    **({'material_references':[{'path':p,'bytes':len(b),'sha256':c.digest(b),'role':recipes.intake_kind(p,draft['recipe'])}for p,b in sorted(inputs.items())if p!=case['path']],
                        'material_outputs':[r for r in project['files']if r['path']!=scored],
                        **({'analysis_scope':project.get('analysis_scope'),
                            'cross_file_evidence':project.get('cross_file_evidence',[]),'scored_path':scored,
                            **(retained_evidence(project)if recipes.is_js_flow(draft['recipe']) else {})}
                           if recipes.cross_file_method(draft['recipe']) else {})}
                       if recipes.full_id(draft['recipe'])in{recipes.DESERIALIZATION_V4_ID,recipes.DESERIALIZATION_V5_ID,*recipes.JS_FLOW_IDS} else {})})
            return self._save(db,'evaluation',identity,{'draft_id':identity,'draft_sha256':draft['sha256'],
                'engine_sha256':engine_identity(draft['recipe']),'dataset_id':corpus['id'],'dataset_sha256':dataset['sha256'],
                'dataset_origin':corpus['origin'],'independent_external':False,'promotion_eligible':False,
                'passed':bool(results)and all(r['passed']for r in results),
                'counts':{'total':len(results),'passed':sum(r['passed']for r in results),
                    'candidate':sum(r['expected']=='candidate'for r in results),
                    'normal':sum(r['expected']=='no_candidate'for r in results),'gap':sum(r['expected']=='gap'for r in results)},
                'results':results,
                **({'dataset_reference_binding':dataset,'dataset_descriptor_ref':corpus['descriptor_ref'],
                    'dataset_plan_ref':corpus['plan_ref'],'dataset_material_refs':corpus['material_refs'],
                    'case_collection_sha256':corpus['case_collection_sha256'],
                    'dataset_layers':[{**layer,'passed':sum(row['passed']for row in results if row['id']in layer['case_ids'])}
                                      for layer in corpus['layers']],
                    'dataset_usage':'author_regression_only_not_independent_evaluation',
                    'notice':'45项旧作者回归与12项新作者资料分别保存原件身份；不等于完整作者方法或独立评价，不授权正式发布。'}
                   if author_reference else {'notice':'本组为独立编写的内部复核资料，不计算工业界准确率，不授权正式发布。'})})
        return self.store.command(key,'rule.evaluate:'+identity,payload,op)

    def _evaluate_external(self,identity,payload,key):
        """以外部原文件实算已标注区间；不执行项目、不以导入时标签代替人工声明。"""
        def op(db):
            draft=self._draft(identity,payload['expected_draft_sha256'],db)
            dataset=Datasets(self.broker).approved(payload['dataset_version'],db)
            if dataset['recipe_sha256']!=draft['recipe_sha256']:
                c.fail('RULE_DATASET_METHOD','外部资料不是当前方法的适用范围。',409)
            # 一个原文件只分析一次；cases只定位判定区间，不改写或拼接第三方源码。
            analyzed={}
            versioned_context = recipes.supports_dependency_materials(draft['recipe'])
            if versioned_context:
                # 新版聚合真实原件一次，保留版本作用域；依赖不作为源码检测区段。
                inputs={item['path']:base64.b64decode(item['content_base64'],validate=True)
                    for item in [*dataset['files'], *dataset.get('dependency_files',[])]}
                project=recipes.analyze_project(inputs,draft['recipe'])
                by_path={item['path']:item for item in project['files']}
                if set(by_path)!={item['path']for item in dataset['files']}:
                    c.fail('RULE_DATASET_ANALYSIS_COVERAGE','分析结果与实际源码集合不符，未补空结果。',409)
                analyzed={item['id']:by_path[item['path']]for item in dataset['files']}
            else:
                # 旧方法仍按原来的逐文件语义和字节身份运行，不继承新版依赖解释。
                for item in dataset['files']:
                    raw=base64.b64decode(item['content_base64'],validate=True)
                    analyzed[item['id']]=recipes.analyze(raw,item['path'],draft['recipe'])
            results=[];candidate_ranges={}
            for case in dataset['cases']:
                output=analyzed[case['file_id']]
                def overlaps(point):
                    start=point.get('start_line');end=point.get('end_line',start)
                    # 无精确位置的解析失败不能被区间过滤掉，必须保留为缺口。
                    return not isinstance(start,int)or(start<=case['end_line']and end>=case['start_line'])
                hits=[r for r in output['candidates']if overlaps(r)]
                gaps=[r for r in output['gaps']if overlaps(r)]
                expected=case['expected']
                passed={'candidate':bool(hits),'no_candidate':not hits and not gaps,'gap':not hits and bool(gaps)}[expected]
                results.append({'id':case['id'],'file_id':case['file_id'],'start_line':case['start_line'],
                    'end_line':case['end_line'],'expected':expected,'passed':passed,'candidates':hits,'gaps':gaps,
                    **({'coverage_limitations':[r for r in output.get('coverage_limitations',[])if overlaps(r)],
                        'binding_evidence':output.get('binding_evidence',[])} if versioned_context else {}),
                    **({'e_summary_evidence':output.get('e_summary_evidence',[]),
                        'type_evidence':[r for r in output.get('type_evidence',[])if overlaps(r)]}
                       if recipes.full_id(draft['recipe'])in{recipes.DESERIALIZATION_V3_ID,recipes.DESERIALIZATION_V4_ID,recipes.DESERIALIZATION_V5_ID} else {}),
                    **({'runtime_resolution':output.get('runtime_resolution'),
                    'binding_error_evidence':output.get('binding_error_evidence',[])}
                   if recipes.full_id(draft['recipe'])in{recipes.DESERIALIZATION_V4_ID,recipes.DESERIALIZATION_V5_ID} else {}),
                'source_sha256':output['source_sha256'],'oracle':case['oracle']})
                candidate_ranges.setdefault(case['file_id'],[]).append((case['start_line'],case['end_line']))
            unlabelled=[{'file_id':fid,'candidate':hit}for fid,result in analyzed.items()for hit in result['candidates']
                if not any(start<=hit['end_line']and end>=hit['start_line']for start,end in candidate_ranges.get(fid,[]))]
            counts={'total':len(results),'passed':sum(r['passed']for r in results),
                'candidate':sum(r['expected']=='candidate'for r in results),
                'normal':sum(r['expected']=='no_candidate'for r in results),'gap':sum(r['expected']=='gap'for r in results)}
            passed=bool(results)and counts['passed']==counts['total']
            # 外部作者、人工声明、上游预期和实际正负分母分别检查，不能靠客户端给布尔值放行。
            independent=dataset.get('external_independence')=='operator_attested'
            upstream=all(r['oracle']['kind']=='upstream_annotation'for r in dataset['cases'])
            eligible=passed and independent and upstream and counts['candidate']>0 and counts['normal']>0 and not unlabelled
            return self._save(db,'evaluation',identity,{'draft_id':identity,'draft_sha256':draft['sha256'],
                'engine_sha256':engine_identity(draft['recipe']),'dataset_id':dataset['dataset_id'],'dataset_version':dataset['id'],
                'dataset_sha256':dataset['sha256'],'dataset_origin':dataset['external_provenance'],
                'admission_policy':EXTERNAL_POLICY,
                'independent_external':independent,'promotion_eligible':bool(eligible),'passed':passed,'counts':counts,
                'results':results,'unlabelled_candidates':unlabelled,
                **({'dependency_evidence':project.get('dependency_evidence',[]),
                    'coverage_limitations':[r for output in analyzed.values()for r in output.get('coverage_limitations',[])],
                    'scope_semantics':'method_relevant_gaps_other_language_limits_preserved_not_full_language_proof'}if versioned_context else {}),
                **({'engine_reuse':project.get('engine_reuse'),
                    'e_summary_evidence':[r for output in analyzed.values()for r in output.get('e_summary_evidence',[])],
                    'type_evidence':[r for output in analyzed.values()for r in output.get('type_evidence',[])]}
                   if recipes.full_id(draft['recipe'])in{recipes.DESERIALIZATION_V3_ID,recipes.DESERIALIZATION_V4_ID,recipes.DESERIALIZATION_V5_ID} else {}),
                **({'runtime_evidence':project.get('runtime_evidence',[]),
                    'binding_error_evidence':[r for o in analyzed.values()for r in o.get('binding_error_evidence',[])],
                    'runtime_resolution':[{'path':o['path'],'runtime_resolution':o.get('runtime_resolution')}for o in analyzed.values()]}
                   if recipes.full_id(draft['recipe'])in{recipes.DESERIALIZATION_V4_ID,recipes.DESERIALIZATION_V5_ID} else {}),
                'scope_notice':'仅覆盖已标注文件区间及当前固定方法，不是完整项目漏洞真值或工业准确率。',
                'notice':'URL及标签不是证明；外部属性来自明确操作员声明，正式资格还须正负例、上游预期和实际结果。'})
        return self.store.command(key,'rule.evaluate.external:'+identity,payload,op)

    # 发布／回退前复查准确草稿、算法及语料原件，旧通过不能掩盖当前资料被改。
    def _evaluation(self,draft,identity,db):
        row=self._get('evaluation',identity,db)
        if(row['draft_id']!=draft['id']or row['draft_sha256']!=draft['sha256']
            or row['engine_sha256']!=engine_identity(draft['recipe'])or not row['passed']):
            c.fail('RULE_EVALUATION','评估失败、过期或不是当前准确草稿。',409)
        if row.get('dataset_version'):
            dataset=Datasets(self.broker).approved(row['dataset_version'],db)
            if(dataset['sha256']!=row['dataset_sha256']or dataset['recipe_sha256']!=draft['recipe_sha256']
                or row.get('admission_policy')!=EXTERNAL_POLICY):
                c.fail('RULE_DATASET_CHANGED','外部资料已变化或不适用，旧评估不再放行。',409)
            return row
        dataset=corpus_identity(self.root,draft['recipe'])
        if row['dataset_sha256']!=dataset['sha256']:
            c.fail('RULE_EVALUATION','内部资料版本已变化，旧评估不再放行。',409)
        # 只改数据集而不改算法，也必须重新评估；当前原件被篡改同样拒绝发布。
        if recipes.full_id(draft['recipe'])==recipes.JS_FLOW_V3_R2_ID:
            # 组合身份已逐件核原字节，不能再拿descriptor原SHA与案例集合的组合SHA相等比较。
            _,corpus=load_internal_corpus(self.root,draft['recipe'])
            if (row.get('dataset_reference_binding')!=dataset
                    or row.get('dataset_material_refs')!=corpus['material_refs']
                    or row.get('case_collection_sha256')!=corpus['case_collection_sha256']):
                c.fail('RULE_CORPUS_CHANGED','评估缺准确分层来源闭包，未借通过标签补齐。',409)
        elif c.digest((self.root/dataset['path']).read_bytes())!=dataset['sha256']:
            c.fail('RULE_CORPUS_CHANGED','评估原件已变化，旧通过不再放行。',409)
        return row

    def _release(self,identity,channel,db):
        """运行与回退都闭合发布时的准确评估摘要，且重核当前来源/正式准入。"""
        release=self._get('release',identity,db)
        if release['channel']!=channel:c.fail('RULE_RELEASE_SCOPE','不允许跨通道激活。',409)
        draft=self._draft(release['draft_id'],release['draft_sha256'],db)
        evaluation=self._evaluation(draft,release['evaluation_id'],db)
        if(evaluation['sha256']!=release['evaluation_sha256']or release['recipe_sha256']!=draft['recipe_sha256']
            or release['engine_sha256']!=draft['engine_sha256']):
            c.fail('RULE_RELEASE_BINDING','发布与草稿/评估摘要不闭合。',409)
        if channel=='production'and not(evaluation['independent_external']and evaluation['promotion_eligible']):
            c.fail('RULE_EXTERNAL_REQUIRED','正式发布缺少当前有效的外部评估准入。',409)
        return release,draft

    # 需要显式确认并CAS切通道；production还要求独立外部与promotion_eligible同时为真。
    def publish(self,identity,payload,key):
        """发布不可变版本并CAS切换通道；正式通道另需外部独立准入。"""
        c.fields(payload,{'evaluation_id','expected_draft_sha256','channel','expected_channel_id','confirm_publication'})
        if payload['confirm_publication']is not True:c.fail('RULE_CONFIRM','发布需要明确确认。',409)
        # release及新通道指针同事务追加；内部评估不满足正式条件时先拒绝，不留下半发布。
        def op(db):
            prior=self._cas(db,payload['channel'],payload['expected_channel_id'])
            draft=self._draft(identity,payload['expected_draft_sha256'],db)
            evaluation=self._evaluation(draft,payload['evaluation_id'],db)
            if payload['channel']=='production'and not(evaluation['independent_external']and evaluation['promotion_eligible']):
                c.fail('RULE_EXTERNAL_REQUIRED','内部资料不替代外部独立评估；正式发布未放行。',409)
            release=self._save(db,'release',identity,{'draft_id':identity,'draft_sha256':draft['sha256'],
                'evaluation_id':evaluation['id'],'evaluation_sha256':evaluation['sha256'],
                'recipe_id':recipes.full_id(draft['recipe']),'recipe_sha256':draft['recipe_sha256'],'engine_sha256':draft['engine_sha256'],
                'channel':payload['channel'],'confirmation':'explicit_operator_action'})
            self._save(db,'channel',payload['channel'],{'channel':payload['channel'],'release_id':release['id'],
                'previous_id':prior['id']if prior else None,'revision':prior['revision']+1 if prior else 1,'reason':'publish'})
            return release
        return self.store.command(key,'rule.publish:'+identity,payload,op)

    # 停用或回退都要求当前指针CAS；回退不是盲信旧版本，仍核其来源与评估。
    def change(self,channel,payload,key):
        """停用/回退追加新指针；回退也重核来源和评估，不盲信旧版本。"""
        c.fields(payload,{'release_id','expected_channel_id','confirm_change'})
        if payload['confirm_change']is not True:c.fail('RULE_CONFIRM','停用或回退需要明确确认。',409)
        # release为None表示停用；非空必须同通道，保留前驱ID让历史链可回读。
        def op(db):
            prior=self._cas(db,channel,payload['expected_channel_id'])
            if payload['release_id']is not None:
                self._release(payload['release_id'],channel,db)
            return self._save(db,'channel',channel,{'channel':channel,'release_id':payload['release_id'],
                'previous_id':prior['id']if prior else None,'revision':prior['revision']+1 if prior else 1,
                'reason':'rollback'if payload['release_id']else'disable'})
        return self.store.command(key,'rule.channel:'+channel,payload,op)

    def source_analysis(self,payload,key):
        """显式固定JS方法首次分析，输出真实来源，不伪造经验或发布权限。"""
        from .packaged_analysis import PackagedAnalysis
        return PackagedAnalysis(self).initial(payload,key)

    # 试用／发布运行均只读已登记快照，输出条件候选；不是核心Run，也不执行源码或调用模型。
    def run(self,identity,payload,key,*,published=False):
        """对已登记快照只读分析；published运行还须匹配当前有效通道。"""
        required={'snapshot_id','channel','expected_channel_id'}if published else{'snapshot_id','expected_draft_sha256'}
        c.fields(payload,required)
        # 发布运行还须当前通道仍指向该release；文件／字节超额逐项记not_run，不从分母消失。
        # analysis_seconds只量分析段，不把它当总用户耗时；缺口或未运行使结果partial，不称安全。
        def op(db):
            self.repo.lock(db,'run')
            release=None
            if published:
                # 与停用/回退共用通道锁：停用返回前，要么旧运行已提交，要么旧运行被拒。
                ptr=self._cas(db,payload['channel'],payload['expected_channel_id'])
                release,draft=self._release(identity,payload['channel'],db)
                if(not ptr or ptr['id']!=payload['expected_channel_id']or ptr['release_id']!=identity
                    or release['channel']!=payload['channel']):
                    c.fail('RULE_CHANNEL_INACTIVE','发布未在所选通道生效；不能绕过停用。',409)
            else:draft=self._draft(identity,payload['expected_draft_sha256'],db)
            if recipes.is_js_flow(draft['recipe']):
                # JS使用同一有界源码读者；草稿/通道上面的精确回核仍先于分析。
                from .packaged_analysis import PackagedAnalysis
                return PackagedAnalysis(self).snapshot(db,payload['snapshot_id'],draft['recipe'],
                    draft=draft,release=release)
            projects=SecurityProjects(self.root,self.store)
            snapshot=projects.detail(payload['snapshot_id'],verify_sources=False)['snapshot']
            if len(self.repo.list('run',db=db))>=100:c.fail('RULE_RUN_LIMIT','运行已达100条，未删除或自动扩容。',409)
            files={};coverage=[];used=0
            versioned_context=recipes.supports_dependency_materials(draft['recipe'])
            # 配额超界逐文件保留not_run，不能把剩余文件静默计为已检查。
            for entry in snapshot['files']:
                kind=recipes.intake_kind(entry['path'],draft['recipe']) if versioned_context else (
                    'source' if Path(entry['path']).suffix.lower()in{'.py','.pyw'}else None)
                if kind is None:
                    coverage.append({'path':entry['path'],'state':'not_applicable','reason':'python_only'});continue
                if entry['bytes']>256*1024 or len(files)>=128 or used+entry['bytes']>4*1024*1024:
                    coverage.append({'path':entry['path'],'state':'not_run','reason':'source_budget'});continue
                files[entry['path']]=projects.sources.read(snapshot['upload_id'],entry);used+=entry['bytes']
                if kind=='dependency':
                    coverage.append({'path':entry['path'],'state':'dependency_context','source_sha256':entry['sha256'],
                        'installed':False,'reason':'declared_dependency_material_not_executed_source'})
            before=time.monotonic()
            analyzed=recipes.analyze_project(files,draft['recipe'])
            candidates=[];gaps=[];limitations=[];summary_evidence=[];type_evidence=[]
            for result in analyzed['files']:
                candidates.extend(result['candidates']);gaps.extend(result['gaps'])
                limitations.extend(result.get('coverage_limitations',[]))
                summary_evidence.extend(result.get('e_summary_evidence',[]))
                type_evidence.extend(result.get('type_evidence',[]))
                coverage.append({'path':result.get('path'),'state':'partial'if result['gaps']else'complete',
                    'source_sha256':result['source_sha256'],
                    **({'completion_scope':'selected_method_only','other_language_limitations':len(result.get('coverage_limitations',[]))}
                       if versioned_context else {})})
            partial=bool(gaps)or any(r['state']=='not_run'for r in coverage)
            return self._save(db,'run',snapshot['id'],{'snapshot_id':snapshot['id'],'project_id':snapshot['project_id'],
                'source_sha256':snapshot['source_sha256'],'selection_sha256':snapshot['selection_sha256'],
                'draft_id':draft['id'],'draft_sha256':draft['sha256'],'release_id':release['id']if release else None,
                'recipe_id':recipes.full_id(draft['recipe']),'recipe_sha256':draft['recipe_sha256'],'engine_sha256':draft['engine_sha256'],
                'state':'not_applicable'if not analyzed['files']else'partial'if partial else'completed','coverage':coverage,'candidates':candidates,'gaps':gaps,
                **({'coverage_limitations':limitations,'dependency_evidence':analyzed.get('dependency_evidence',[]),
                    'scope_semantics':'method_relevant_gaps_other_language_limits_preserved_not_full_language_proof'}if versioned_context else {}),
                **({'engine_reuse':analyzed.get('engine_reuse'),'e_summary_evidence':summary_evidence,
                    'type_evidence':type_evidence}if recipes.full_id(draft['recipe'])in{recipes.DESERIALIZATION_V3_ID,recipes.DESERIALIZATION_V4_ID,recipes.DESERIALIZATION_V5_ID} else {}),
                **({'runtime_evidence':analyzed.get('runtime_evidence',[]),
                    'binding_error_evidence':[r for o in analyzed['files']for r in o.get('binding_error_evidence',[])],
                    'runtime_resolution':[{'path':o['path'],'runtime_resolution':o.get('runtime_resolution')}for o in analyzed['files']]}
                   if recipes.full_id(draft['recipe'])in{recipes.DESERIALIZATION_V4_ID,recipes.DESERIALIZATION_V5_ID} else {}),
                **({'analysis_scope':analyzed.get('analysis_scope'),
                    'cross_file_evidence':analyzed.get('cross_file_evidence',[])}
                   if recipes.cross_file_method(draft['recipe']) else {}),
                'analysis_seconds':time.monotonic()-before,'source_execution':False,'model_calls':0,
                'trial_only':not published,'security_confirmation':False,
                'summary':('已按固定源码写入配方重新计算；未运行或未知不补安全，命中仍需条件复核。'
                    if recipes.full_id(draft['recipe'])==recipes.DEFAULT_ID else
                    '已按显式选择的Python反序列化配方重新计算；未知身份或Loader保留缺口，命中仍须条件复核。')})
        return self.store.command(key,('rule.release_run:'if published else'rule.trial:')+identity,payload,op)
