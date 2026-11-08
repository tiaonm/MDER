"""D48 plans/data only. Does not implement/import validators or run checks."""
from pathlib import Path
from datetime import datetime,timezone
import copy,hashlib,json,math,re,time

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'runtime/d48/freeze-20261031-v1'
P47=ROOT/'runtime/d47/acceptance/offline-A1-20261031-v1'
PREFIX='规划/冻结计划/'
MAP=PREFIX+'D48_offline_A1_input_mapping_v1.json'
CASES=PREFIX+'D48_offline_A1_engineering_cases_v1.json'
PLAN=PREFIX+'D48_offline_A1_revision_plan_v1.json'
BIND=PREFIX+'D48_offline_A1_revision_plan_binding_v1.json'
REPORT='实施记录/D48_离线A1工具修订计划冻结记录_20261031.md'
HANDOFF='交付文档/D48_计划确认与下一步.md'
BASE='实施记录/D48_rc2_A1修订计划引用基线_20261031.json'
def read(p):return json.loads(Path(p).read_bytes())
def require(v,s):
    if not v:raise AssertionError(s)
def sha(p):
    h=hashlib.sha256()
    with Path(p).open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
    return h.hexdigest()
def ref(p):
    p=Path(p);return {'path':p.relative_to(ROOT).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p)}
def enc(v):return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def save(p,v):
    p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('xb') as f:f.write(v if isinstance(v,bytes) else (json.dumps(v,ensure_ascii=False,sort_keys=True,indent=2,allow_nan=False)+'\n').encode())
def text(p,s):save(p,s.encode('utf-8'))
def typed(v):
    if v is None:return ['null']
    if type(v) is bool:return ['bool',v]
    if type(v) is int:return ['int',str(v)]
    if type(v) is float:
        require(math.isfinite(v),'FINITE_NUMBER');return ['float',repr(v)]
    if type(v) is str:return ['string',v]
    if type(v) is list:return ['array',[typed(x) for x in v]]
    require(type(v) is dict and all(type(k) is str for k in v),'STRING_KEY_OBJECT')
    return ['object',[[k,typed(v[k])] for k in sorted(v)]]
def patterns(v,p=''):
    if type(v) is dict:
        for k,x in v.items():
            q=p+'/'+k.replace('~','~0').replace('/','~1')
            if k=='pattern' and type(x) is str:yield q,x
            else:yield from patterns(x,q)
    elif type(v) is list:
        for i,x in enumerate(v):yield from patterns(x,p+'/'+str(i))

def main():
    start=time.monotonic();prior=ROOT/'实施记录/D47_rc2_离线A1结果与引用基线_20261031.json'
    require(sha(prior)=='17959594c9c328091735862d874549cd352d7438b5c86e38d959f192a3edef33','D47_BASE')
    old_source=read(OUT/'before/source-references.json')
    old={x['path']:x for x in read(P47/'before/protected-history-files.json')}
    for manifest in (P47/'evidence-index.json',P47/'raw-run-index.json'):
        for row in read(manifest)['files']:old[row['path']]=row
    for p in (prior,P47/'evidence-index.json',ROOT/'runtime/d46/acceptance-intent.json'):
        row=ref(p);old[row['path']]=row
    for row in list(old.values())+old_source:
        p=ROOT/row['path'];require(p.is_file() and p.stat().st_size==row['bytes'] and sha(p)==row['sha256'],'OLD_FILE:'+row['path'])
    save(OUT/'before/protected-history-files.json',list(old.values()))
    raw=ROOT/read(P47/'adjudication.json')['run_directory']
    require(read(raw/'result.json')['passed'] is True and read(P47/'adjudication.json')['final_acceptance_passed'] is False,'KEEP_TWO_VERDICTS')
    require(b'no valid yaml rules to run on' in (raw/'native-stderr.log').read_bytes(),'D47_NATIVE_ORIGINAL')
    normals=[];probes=[]
    for name in ('rules.json','sql.json','baseline.json'):
        p=ROOT/'rules/python-process-crypto/0.1.0-rc1'/name;v=read(p)
        row={'source':ref(p),'source_name':name,'projected_relative_path':'normal/'+name.replace('.json','.yaml'),
            'projected_container_path':'/src/normal/'+name.replace('.json','.yaml'),'rules':len(v['rules']),
            'rule_ids':[x['id'] for x in v['rules']],'source_typed_tree_sha256':hashlib.sha256(enc(typed(v))).hexdigest(),
            'projected_bytes':None,'projected_sha256':None,'status':'projection not generated in D48'}
        normals.append(row)
        for i,item in enumerate(v['rules']):
            entries=list(patterns(item,'/rules/'+str(i)))
            require(entries,'EXISTING_PATTERN_LEAF')
            # Prefer sinks over propagators: a malformed propagator could
            # instead fail from/to variable checks and obscure the parser test.
            entries.sort(key=lambda x:(0 if '/pattern-sinks/' in x[0] else 2 if '/pattern-propagators/' in x[0] else 1,x[0]))
            pointer,value=entries[0];lang=item['languages'][0]
            require(lang in {'python','javascript'},'FIXED_PROBE_LANGUAGE')
            bad='def )' if lang=='python' else 'function )'
            case='parse-'+str(len(probes)+1).zfill(2)
            probes.append({'case_id':case,'original_config':name,'rule_id':item['id'],'language':lang,'json_pointer':pointer,
                'original_pattern_sha256':hashlib.sha256(value.encode()).hexdigest(),'replacement_pattern':bad,
                'projected_relative_path':'parser-probes/'+case+'.yaml','allowed_tree_difference':'exactly one existing pattern-string leaf at this pointer',
                'identity_changes_allowed':False,'expected':'native structured parser/invalid-pattern rejection bound to this rule ID and probe path; generic failure is insufficient',
                'allowed_native_exit_codes':[0,2],'expected_diagnostic_fields':'to be pinned from fixed-version producer schema/source before execution; missing fields cannot be filled from manifest'})
    require([x['rules'] for x in normals]==[3,2,8] and len(probes)==13,'THIRTEEN_ORIGINALS')
    meta_path=ROOT/'tools/security-engines/semgrep-offline-a1/0.1.0-rc1/metachecks.yaml';meta=read(meta_path)
    meta_ids=[x['id'] for x in meta['rules']];require(len(meta_ids)==6 and meta['missed']==0,'SIX_OLD_METACHECKS')
    def rule(id):return {'id':id,'languages':['python'],'message':'tool-validation control','severity':'WARNING','pattern':'print(...)'}
    controls=[]
    for index,kind in enumerate(('unsatisfiable','duplicate-id','missing-language','empty-message','duplicate-pattern','missing-message')):
        good={'rules':[rule('CTRL.'+str(index+1))]};bad=copy.deepcopy(good)
        if kind=='unsatisfiable':
            good['rules'][0].pop('pattern');good['rules'][0]['patterns']=[{'pattern':'print(...)'},{'pattern-not':'print("constant")'}]
            bad=copy.deepcopy(good);bad['rules'][0]['patterns'][1]['pattern-not']='print(...)'
        elif kind=='duplicate-id':
            good['rules'].append(rule('CTRL.'+str(index+1)+'.OTHER'));bad=copy.deepcopy(good);bad['rules'][1]['id']=bad['rules'][0]['id']
        elif kind=='missing-language':bad['rules'][0].pop('languages')
        elif kind=='empty-message':bad['rules'][0]['message']=''
        elif kind=='duplicate-pattern':
            good['rules'][0].pop('pattern');good['rules'][0]['patterns']=[{'pattern':'print(...)'},{'pattern':'len(...)'}]
            bad=copy.deepcopy(good);bad['rules'][0]['patterns'][1]['pattern']='print(...)'
        else:bad['rules'][0].pop('message')
        for role,value in (('bad',bad),('good',good)):
            controls.append({'case_id':'meta-'+str(index+1).zfill(2)+'-'+role,'role':role,'kind':kind,'tree':value,
                'projected_relative_path':'meta-controls/meta-'+str(index+1).zfill(2)+'-'+role+'.fixture.yaml',
                'expected_metacheck_ids':[meta_ids[index]] if role=='bad' else [],'expected_min_occurrences':1 if role=='bad' else 0,
                'tree_sha256':hashlib.sha256(enc(typed(value))).hexdigest(),'source_code_executed':False})
    mapping={'schema':'d48-offline-a1-input-mapping-plan/v1','method_proposed':'offline-a1/0.2.0-rc1','normal_configs':normals,
        'parser_rejection_probes':probes,'metacheck_source_controls':controls,'metachecks_original':ref(meta_path),'metacheck_ids':meta_ids,
        'counts':{'normal_YAML_configs':3,'original_rule_ids':13,'parser_probe_YAML_files':13,'metacheck_fixture_YAML_files':12,'total_planned_tool_YAML_files':28,
            'metacheck_source_scan_targets':15,'user_project_source_units':0},
        'typed_tree_algorithm':{'name':'TJSON/v1','description':'tag every node: null; bool; int(decimal string); finite float(repr); string; ordered array; object with Unicode-codepoint sorted string keys. Encode UTF8 JSON ensure_ascii=false, separators comma/colon, no newline. No Unicode normalization; this is not RFC8785.',
            'bool_before_int':True,'list_order_preserved':True,'field_or_metadata_drop_allowed':False},
        'projection_generation':'next implementation only; pinned host PyYAML SafeDumper in block form, UTF8/LF, no arbitrary tags/anchors/aliases, no .test.yaml names; exact package/generator and all output bytes must be pinned before execution',
        'equivalence':'strict original JSON -> host YAML parse -> fixed-image safe YAML parse -> same TJSON tree digest, same per-file ID order/count, same language/severity/mode/pattern/sanitizer/propagator/metadata fields; reject YAML duplicate keys or non-JSON types',
        'originals_unchanged':True,'generated_YAML_this_round':False,'probe_generation_this_round':False,
        'path_contract':'explicit allowlisted file argv only, no directory/glob targets; normalize only declared /src prefix vs cwd-relative paths, retain role paths, reject .., unexpected absolute roots, duplicated or missing targets; do not compare basenames only'}
    save(ROOT/MAP,mapping)
    pos=[('P01','complete expected evidence, exact run/binding/input identities','accept complete synthetic engineering fixture only'),
        ('P02','source and both YAML parses have identical typed trees','accept mapping'),('P03','all three normal native records exact, exit0 and no diagnostics','accept normal-validation component'),
        ('P04','all thirteen expected parser rejections match rule ID/path/type','accept parser-observation component, not main rules failure'),
        ('P05','meta scan actually reports all fifteen expected YAML paths','accept target coverage'),('P06','all six bad-control ID/path pairs observed, good/normal none','accept six-metacheck activation component'),
        ('P07','real exit/removal/full-ID absence and helper release receipts present','accept cleanup component'),('P08','old result/inputs immutable and new evidence separately bound','accept provenance component')]
    neg=[('N01','replay D47 actual exit0/empty JSON plus no-valid-YAML stderr','reject, never reproduce owner false pass'),
        ('N02','ANSI-colored ERROR diagnostic with otherwise empty success arrays','reject, raw stderr retained'),('N03','zero reports without native target/probe/activation coverage','unassessable, never pass'),
        ('N04','one normal YAML target missing from actual scan','reject'),('N05','duplicate target path pads the declared count','reject'),('N06','unexpected path/source outside explicit tool input set','reject'),
        ('N07','missing or deduplicated original rule ID','reject'),('N08','metacheck snapshot ID/count/missed not exact','reject'),('N09','YAML changes bool to int or string/null type','reject'),
        ('N10','projection drops metadata or changes taint/pattern list ordering','reject'),('N11','source/projection/receipt digest mismatch','reject'),('N12','.json/.test.yaml target or silent filtered input accepted','reject'),
        ('N13','parser probe diagnostic has wrong or absent rule ID','reject'),('N14','parser probe diagnostic names wrong or absent path','reject'),
        ('N15','probe fails from timeout/dependency/permission instead of expected native parse error','reject as operational failure'),('N16','one of six bad controls never activates its expected metacheck','reject'),
        ('N17','good-control file has any finding','reject'),('N18','bad-control file has unexpected metacheck identity','reject'),('N19','CLI partial output plus errors/skipped rule/version mismatch','reject'),
        ('N20','truncated output or duplicate-key/malformed JSON','reject'),('N21','native stderr original missing','reject'),('N22','container/helper cleanup unknown despite ACK','reject and retain responsibility'),
        ('N23','execution exceeds admitted command/container budget','reject before next command'),('N24','stale run original passed=true reused with current manifest','reject provenance mismatch')]
    cases={'schema':'d48-offline-a1-engineering-cases-plan/v1','suite_id':'offline-a1-v2-engineering32/v1','positive':8,'negative':24,'total':32,
        'cases':[{'id':i,'kind':'positive','scenario':s,'expected':e} for i,s,e in pos]+[{'id':i,'kind':'negative','scenario':s,'expected':e} for i,s,e in neg],
        'old_failure_replay':[ref(raw/'result.json'),ref(raw/'native-stdout.json'),ref(raw/'native-stderr.log'),ref(P47/'adjudication.json')],
        'engine_calls_in_engineering_suite':0,'executed':False,'synthetic_engineering_data_is_not_native_proof':True,'execution_pass_criteria':'32 executed, failures/errors/skips zero; no real engine/service/DB/API in this suite'}
    save(ROOT/CASES,cases)
    budget={'approved':False,'engineering_suite_runs_max':1,'engineering_cases_expected':32,'engineering_engine_calls_max':0,
        'A1_admission_max':1,'A1_container_create_start_max':1,'A1_top_level_method_runs_max':1,'direct_check_rules_normal_max':3,'direct_check_rules_probe_max':13,
        'metacheck_CLI_source_scan_max':1,'top_level_tool_command_max':17,'automatic_retries':0,'direct_command_timeout_seconds':10,'CLI_timeout_seconds':60,
        'inner_total_seconds_max':240,'outer_attach_timeout_seconds':300,'host_evidence_budget_bytes':201326592,'minimum_free_host_bytes':536870912,
        'CLI_internal_process_count':'not represented by 17; fixed CLI may create its own core/schema children; constrained by same 128 PID/2CPU/1536MiB profile, 60s CLI and 240s inner wall limit; record observable child/argv diagnostics without inventing a count',
        'A0_runs_max':0,'A2_runs_max':0,'original28_regression_max':0,'SQL16_max':0,'upstream8_max':0,'engineering28_capacity8_rerun_max':0,
        'special_lifecycle_max':0,'capacity_actions_max':0,'builds_max':0,'platform_start_stop_max':0,'target_starts_max':0,'network_pull_max':0}
    plan={'schema':'d48-offline-a1-revision-plan/v1','id':'d48-offline-a1-revision/v1','status':'frozen_plan_only_pending_confirmation','implementation_complete':False,'execution_authorized':False,
        'new_method_version':'offline-a1/0.2.0-rc1','old_method_preserved':'d46-offline-a1/0.1.0-rc1','new_container_profile':'security-offline-rule-validation/v2',
        'platform_source_version_unchanged':'0.25.0rc2','fixed_engine_image':'semgrep/semgrep@sha256:cab19964e6c93019934252a9cd591d9b27df1e5b5d1734b26f4069ae51c295f8',
        'confirmed_defect':'D46 verdict ignores native no-valid-YAML evidence and treats exit0 plus empty arrays as full validation. Preserve original passed=true and D47 final false separately.',
        'input_filter_cause':'JSON filenames are the leading hypothesis, not a source-confirmed root cause; revised acceptance must independently prove real processing rather than rely on that hypothesis.',
        'mapping':ref(ROOT/MAP),'engineering_cases':ref(ROOT/CASES),'proposed_budget':budget,
        'implementation_outputs_to_freeze':['new owner/inner/mapping/verdict code under a new versioned namespace; do not patch D46 tools','32 engineering test implementations and fixtures','serializer exact distribution/version and file hashes',
            '3 normal YAML projections, 13 exactly-one-leaf parser probes, 12 meta controls; exact bytes/SHA256/typed-tree identities and line ranges',
            'fixed-version native diagnostic field/type/exit mapping and CLI argv/output contract; missing native IDs/paths cannot be filled from local labels',
            'new input lock/profile/budget/append-only ledger contract and receipt-to-final-verdict consumer; old D47 verdict remains fail',
            'actual executable artifact binding including transitive helpers, dependency/license provenance, old failure replay refs and D47 parent result'],
        'actual_new_tool_code_sha256':None,'actual_new_YAML_sha256':None,'reason_no_actual_implementation_hash':'D48 is plan freeze only; next implementation must supply actual byte hashes and ask confirmation before any execution',
        'normal_native_contract':'one check_rules call per normal .yaml config with fixed six metachecks, full-schema and typed equivalence first; exit0, complete output, no errors/findings/skip/ERROR/fatal/no-valid-input diagnostics; all originals remain immutable',
        'rule_processing_proof':'thirteen derived exactly-one-pattern-leaf-invalid companions, one per original rule ID; same fixed core/parser path must return the expected structured parser/invalid-pattern rejection with native rule ID and probe path. Generic stderr/timeout/nonzero exit or local expected labels alone are insufficient. All 13 required.',
        'metacheck_processing_proof':'one fixed-CE CLI source scan with unchanged six metachecks on explicit 3 normal projections+12 good/bad tool-YAML fixtures; native JSON scanned set exactly all 15 and expected six (metacheck_id,bad_fixture_path) pairs nonempty, each at least one raw occurrence with valid span. Good and normal targets have zero findings; no other pair, error, skip or missing original allowed.',
        'CLI_argv_contract':['scan','--oss-only','--strict','--config=<fixed-six-metachecks-local>','--json','--metrics=off','--disable-version-check','--disable-nosem','--no-git-ignore','--no-rewrite-rule-ids','--x-ignore-semgrepignore-files','--jobs=1','<explicit exact 15 YAML paths, no dot/glob/directory/auto/registry>'],
        'commands_run_order':'after confirmed actual binding and engineering32 pass: exact-source/schema/YAML identity preflight, 3 normal direct checks, 13 expected parser rejections, 1 meta source-scan; fail/unknown immediately stops remaining steps; intended matching parser rejections are controls, not operational failure',
        'no_vacuous_success':'owner cannot trust inner passed flag; final consumer rebuilds verdict from losslessly captured native originals, all 3/13/6/15 evidence sets, binding/run IDs, budget and full cleanup. Any conflict fails closed.',
        'coverage_limits':'tool-config grammar and six-lint activation only; no proof all dataflow branches, real-project vulnerability detection, 24-model accuracy or original FN repair. Main/probe/fixture counts are separate.',
        'runtime_profile':'same fixed image, network none, read-only root and staged inputs, UID65532, cap-drop ALL/no-new-privileges, 2CPU/1536MiB/128PID, tmpfs256MiB noexec, no ports/socket, pull never, no platform/target action',
        'evidence_requirements':['per-command intent, bound argv, byte digests, native stdout and stderr including expected errors, native codes and untruncated capture','per-file mapping and both-loader typed equality; no projected digest supplied from an expectation',
            'native per-rule probe rejection identity/path, meta matched pair/span set and actual scanned target paths; cannot substitute request manifest counts','whole-resource original full ID/exit/removal/absence and bounded helper release; unknown responsibility blocks acceptance',
            'engineering JUnit separate from real A1 component receipts; parser controls and meta fixtures never counted as user project tests','old owner true and D47 final false retained, new method verdict separate; no legacy ledger deletion or result correction in place'],
        'gates':[{'id':'I','status':'awaiting user confirmation','meaning':'approve D48 plan for implementation only; no execution'},
            {'id':'II','status':'not reached','meaning':'implement new version and materialize inputs, pin diagnostics/serializer and actual artifact hashes; unresolved witness/interface blocks freeze'},
            {'id':'III','status':'not authorized','meaning':'user confirms actual executable artifact binding and proposed new budget; engineering32 first; only after pass run one admitted A1 method with <=17 commands'},
            {'id':'IV','status':'not authorized','meaning':'report native originals/final adjudication/cleanup; A2 remains closed until real accepted A1 and separate A2 plan/binding/confirmation'}],
        'all_current_execution_budgets_zero':True,'capacity_plan_unrelated_and_not_approved':True}
    save(ROOT/PLAN,plan)
    old_refs=[ref(ROOT/'规划/冻结计划/D46_offline_a1_and_archive_binding_v1.json'),ref(ROOT/'规划/冻结计划/D47_offline_A1_execution_binding_v1.json'),ref(prior),ref(raw/'result.json'),ref(raw/'native-stdout.json'),ref(raw/'native-stderr.log'),ref(P47/'adjudication.json')]
    old_refs += [ref(ROOT/p) for p in ('tools/d46_offline_a1_inner.py','tools/run_d46_offline_a1.py','tools/security-engines/semgrep-offline-a1/0.1.0-rc1/dependency-manifest.json','tools/security-engines/semgrep-offline-a1/0.1.0-rc1/metachecks.yaml')]
    old_refs += [x['source'] for x in normals]
    binding={'schema':'d48-offline-a1-revision-plan-binding/v1','status':'plan_only_pending_implementation_confirmation','created_at':datetime.now(timezone.utc).isoformat(),
        'revision_plan':ref(ROOT/PLAN),'mapping_plan':ref(ROOT/MAP),'engineering_case_specification':ref(ROOT/CASES),'parent_and_unchanged_input_references':old_refs,
        'source_platform_version':'0.25.0rc2','method_version_proposed':'offline-a1/0.2.0-rc1','authorizes_execution':False,
        'actual_new_executable_binding_available':False,'YAML_projections_materialized':False,'A2_gate_open':False,'capacity_actions_authorized':False}
    save(ROOT/BIND,binding);actual=sha(ROOT/BIND)
    record=f'''# D48：离线A1工具修订计划冻结

日期：2026-10-31。**仅计划和材料身份冻结；未实现新校验工具、未生成运行版YAML，也未执行工程或原生检查。**

## 1. 本轮结果与确认摘要

G-PLAN/G-EXEC/G-EVIDENCE：冻结D47空跑误判的独立修订，保持平台0.25.0rc2、D44规则/模型、D46旧工具/绑定及D47原result=true/最终=false全部原样。

本轮计划绑定：[D48绑定](../{BIND})，SHA256 **`{actual}`**。

| 材料 | 当前实际摘要 | 状态 |
| --- | --- | --- |
| [修订计划](../{PLAN}) | `{sha(ROOT/PLAN)}` | 计划字节已冻结 |
| [映射与对照定义](../{MAP}) | `{sha(ROOT/MAP)}` | 源JSON/typed tree/原pattern指针和工程控制树已冻结，YAML未生成 |
| [32项工程用例规范](../{CASES}) | `{sha(ROOT/CASES)}` | 8正例/24负例，仅定义未实现未跑 |
| 新工具/生成YAML实际摘要 | 尚无 | 不用计划摘要、语义摘要或占位值冒充实际制品SHA |

方法拟升为 **`offline-a1/0.2.0-rc1`**，新profile `security-offline-rule-validation/v2`，独立代码/材料/账本；不覆盖D46的0.1.0-rc1，不删除已耗预算账本。Semgrep仍是固定1.179.0镜像，本地六条元校验摘要/许可不变，仅内部校验，不随产品外发。

## 2. 修什么与不据此声称什么

已确认D46工具忽略了D47原生“无有效YAML输入”的相反诊断，只看exit0和空JSON，因此误判通过。JSON扩展名/输入选择是首要推断，尚非本轮源码或运行证实的唯一根因。修订必须证明实际处理，不能只改文件名后再次信任空数组。

不改变13条用户规则或模型逻辑，不修原三个漏项，不进入A2，也不把A1当成安全检测准确率。这个方案校验的是工具配置/规则语法及六项元校验激活，不证明全部数据流分支。

## 3. YAML输入映射

- 原3配置保持字节：rules.json 3条、sql.json 2条、baseline.json 8条，合计13个不同ID。各源大小/SHA、ID顺序及TJSON类型树摘要已列入映射计划。
- 下轮实现才生成独立block-form YAML：`normal/rules.yaml`、`normal/sql.yaml`、`normal/baseline.yaml`。不原地改名/覆盖JSON；既不是仅把JSON文件改后缀，也不往原包增删字段。
- 精确固定宿主PyYAML SafeDumper版本/文件及生成器参数；UTF8/LF、保留数组顺序、拒绝任意tag/anchor/alias/重复键。YAML由宿主与固定镜像安全解析器分别回读，必须与原JSON的**TJSON/v1类型树**完全相同，bool不当int、字符串不当null，模式/污点/传播/清洗/metadata一项不能掉。
- 宿主先生成并冻结实际YAML字节/SHA，容器只读接收后再核一次；不能在运行时产生未确认的投影摘要后自动认定已批准。
- 另定义每个原规则一个解析拒绝对照，共13份：仅修改预先固定JSON pointer的一条现有pattern字符串，Python用不完整语法`def )`、JavaScript用`function )`，不执行这些字符串，规则ID/其他字段不变。指针及原字符串摘要本轮已固定。
- 六条元校验各一坏一好，共12份普通YAML控制材料；例如缺language/缺message、空message、重复ID/pattern、不可满足pattern。它们作为**YAML源码材料**验证元校验，不被当成可运行项目或用户规则包。
- 合计拟28份工具YAML材料（3正常+13解析对照+12元校验控制），**不是原28单元回归**；实际CLI只显式接收3正常+12控制共15路径，不递归扫目录，不包含解析坏对照、Python驱动或任何用户项目源码。

## 4. 实际处理覆盖证明：必须同时满足

| 证据层 | 真正要看到什么 | 不接受什么 |
| --- | --- | --- |
| 同一输入身份 | 原JSON→YAML两种解析的类型树一致；同次源/投影/规则ID/路径/摘要绑定 | 仅声明已加载13规则，或只有请求清单计数 |
| 正常原生处理 | 3个正常YAML各一次固定核心check_rules，退出0、无错误/意外命中/跳过/ERROR或无有效输入诊断 | 只看exit0与空errors/results |
| 13个规则ID确被原生处理 | 每个单叶坏对照必须有**来自原生的解析/无效pattern拒绝**，带该规则ID、对照路径和正确错误类别；全部13个闭合 | 通用非零、超时/权限/依赖失败，或用本地标签补原生缺失ID/路径 |
| 6条元校验激活和实际目标覆盖 | 同一次固定CE源码材料检查，实际JSON scanned路径集合恰好15；六个(元校验ID,坏控制路径)组合各至少一个原生命中，范围落在冻结行段；好控制和正常配置零命中、无额外组合 | 只加载六条却没任何命中；用声明target数替代实际paths；只比较basename |
| 原件与资源 | 每条命令的原stdout/stderr、字节摘要、真实返回码/捕获完整；原容器退出/移除/完整ID不存在，helper无未知 | 内部passed=true、ACK或派生报告代替原件 |

13解析对照的退出码计划允许0或2，但必须有精确原生拒绝诊断；不能以退出码单独计预期成功。固定版本诊断字段、错误类型/定位、支持的CLI参数及行号/路径规范要在实现阶段以固定生产者源码/schema钉死，再纳入实际摘要。若原生无法提供所需ID/路径或其他必要覆盖证据，**实现冻结出口不成立**，不能改成相信脚本计数后直接运行。

本地已有[D46固定版本scan源码](../tools/security-engines/semgrep-offline-a1/0.1.0-rc1/upstream/cli/src/semgrep/commands/scan.py)可供实现对照；[官方CLI说明](https://docs.semgrep.dev/cli-reference/)也明确普通本地模式的退出码并不把报告项自动判失败。当前文档不能替代固定版本实际输出契约。

## 5. 防空跑工程负例与追加预算（均未批准/未执行）

独立工程套件32项：8个正常闭合路径，24个拒绝场景。重点负例包括：重放D47真实空跑原件；带ANSI错误诊断但JSON空；零命中且无覆盖；漏/重/越界路径；漏规则或元校验；YAML类型/字段/列表变化；摘要错配；`.test.yaml`过滤；对照错误ID/路径/类型；依赖/超时代替预期拒绝；元校验坏例不命中/好例误命中/额外命中；错误/跳过/版本不符；截断/原stderr缺失；清理未知；超预算；旧run成功值冒充当前结果。

工程数据允许明确标记的合成原件用于判定器测试，但**不得进入真实A1的原件/成绩**。工程必须32执行、失败/错误/跳过0，且不调用引擎/DB/API/服务；不是原28工程或容量8项重跑。

| 后续阶段 | 待确认上限 | 条件 |
| --- | --- | --- |
| E32 | 新工程套件一次、32项，引擎0 | 先实现并冻结实际制品摘要，再经用户批准 |
| 新A1整体 | 一次准入、一个容器create/start、一次总流程，不自动重试 | E32全过且实际摘要/预算获批 |
| 正常原生处理 | 3次直接check_rules | 每个正常YAML一次 |
| 解析处理对照 | 13次直接check_rules | 每个原规则的坏对照一次；只有匹配预期的拒绝才继续 |
| 六元校验的材料检查 | 1次固定CE CLI调用 | 仅15个显式工具YAML路径，6对好/坏控制提供实际命中证据 |

所以拟最多**17条顶层工具命令＝16条直接核心命令+1条CLI命令**，不是“17个OS核心进程”的承诺：CLI可能启动自身core/schema子进程，仍受128PID/2CPU/1536MiB及期限限制，观察到多少就记多少，不编造精确数。没有暗加重试或版本检测native调用。

每条直接命令10秒、CLI60秒、容器内总240秒、外部attach300秒；宿主证据预算192MiB、开始前空余至少512MiB；无网络/pull、只读输入和原有隔离强度保持。任一非预期失败/覆盖未知即停止余下流程，已用额度保留，不临时修判据追求通过。

A0/A2、原28/SQL16/上游8、旧工程28+容量8重跑、专项取消重启、构建、平台启停、目标应用、容量S0–S4、迁移压缩删除均0。**本轮目前所有执行预算实际都是0。**

## 6. 摘要范围与两道确认

本轮绑定覆盖计划、映射/对照规范、工程用例规范、D47失败原件、D46旧工具和依赖、原3规则配置及上游冻结绑定。它不声称新代码/YAML已经存在。

下一轮实现后的实际绑定必须额外包含：新owner/inside/mapping/verdict及transitive helpers、新profile/输入锁/准入账本消费者、精确序列化依赖、3+13+12份YAML实字节及源投影关系、32工程代码/fixture、固定版本诊断字段/CLI参数/输出契约/预期行段、原件导出与独立最终判定和预算。原D47=false不能被旧owner=true打开门；不修改旧账本结果。

**现在只需确认D48计划用于实现。** 实现后先给实际代码/材料摘要，再由用户明确确认是否执行E32及其通过后的新A1流程。计划确认不是执行确认，不能直接以本计划SHA运行17条命令。A1真实验收通过后，还需独立确认A2接线/原24模型一次；当前A2门关闭。

## 7. 本轮保护与交接

旧371项引用先核；{len(old)}个唯一历史文件大小/SHA保持，D45失败、D46旧工具/账本、D47原始true和最终false、规则与模型均保留。只更新DEVELOPMENT 1.1和路线追加，新[引用基线](D48_rc2_A1修订计划引用基线_20261031.json)另存。

没有调用Docker、引擎、DB/API、平台或目标，没有生成验收JUnit、运行式投影、评分或新通过结论；归档材料只引用旧文档，不进行盘点/复制/压缩/迁移/删除。只有同一助手的文件/JSON/摘要/链接核对，无独立人工复核；人工人日未知，机器文件核对时间另记。

用户无需新测试项目、账号、依赖下载或重新上传。下一步是**确认计划→只实现新版本及材料→冻结实际摘要→再确认执行预算**。
'''
    text(ROOT/REPORT,record)
    text(ROOT/HANDOFF,f'''# D48：计划确认与下一步

本轮修订计划已冻结，未实现新工具、未生成运行版YAML，未运行任何新检查或执行容量/平台/目标操作。

## 需要确认

计划绑定SHA256：
`{actual}`

请确认是否按此计划**仅实施**新方法`offline-a1/0.2.0-rc1`、YAML映射和32项工程用例，实施后先提交实际制品摘要，仍不执行。

核心修订：原JSON不动，另生成3正常YAML；13个单叶解析坏对照证明原规则被处理；6对好/坏控制和15个实际扫描路径证明元校验被应用。最终判定不能只信exit0/空JSON/内部passed。

拟后续预算为新工程32项一次、通过后新A1一次（一个容器，最多3正常+13解析对照+1元校验材料CLI调用，共17条顶层命令）。CLI内部子进程不是这个计数。**这些预算现在未批准，更未执行；实现后还要确认实际摘要和预算。**

你可以回复：**“确认D48计划 `{actual}`，仅实现新方法、映射材料和32工程用例并冻结实际摘要；不执行任何检查，不进入A2或容量操作，不启停平台或目标。”**

无需准备新项目、账号或重新上传。旧工具、规则、模型、结果和失败原件继续保留。完整细节见[冻结记录](../{REPORT})、[修订计划](../{PLAN})。
''')
    dev=ROOT/'DEVELOPMENT.md';lines=dev.read_text(encoding='utf-8').splitlines();hits=[i for i,x in enumerate(lines) if x.startswith('1.1 规则：')];require(len(hits)==1 and len(lines)<=60,'DEV_LIMIT')
    lines[hits[0]]='1.1 规则：先读[产品目标](开发指南/01_产品目标与能力主线.md)、[路线](规划/路线.md)和本轮选择；按用户已批[D23安全重构](框架设计/安全检测重构_阶段1.md)，[D48修订计划](实施记录/D48_离线A1工具修订计划冻结记录_20261031.md)仅冻结offline-a1/0.2.0-rc1方案，不实现/运行。原JSON与旧工具不动，计划另产3正常YAML+13解析拒绝对照+12元校验控制，源投影类型树/实际路径/原生ID与诊断/六元校验坏好对照均须闭合，不能由exit0空JSON或内部passed补成功。新工程32项和单次A1最多17顶层命令预算未批；先确认计划只实现，拿实际代码/YAML/依赖/输出契约摘要再确认执行。D47原true/最终false、旧账本及失败只增不改，A2门关闭；0.25.0rc2/规则/模型不改。当前Docker/DB/API/新检查/构建/平台启停/目标/容量均0，归档不联动，质量暂缓长期范围不删。'
    dev.write_text('\n'.join(lines)+'\n',encoding='utf-8',newline='\n')
    route=f'''\n## D48 · 离线A1工具修订计划冻结（2026-10-31，仅计划）

G-PLAN/G-EXEC/G-EVIDENCE：[任务卡](../实施记录/D48_离线A1工具修订计划任务卡.md)、[冻结记录](../{REPORT})、[确认事项](../{HANDOFF})。用户要求先冻计划，不实施/运行或进入A2/容量/平台目标。新方法拟offline-a1/0.2.0-rc1，旧0.1.0-rc1及D47原true/最终false、旧账本不改；原生输入扩展过滤仍是待证推断，不由改名消除空跑责任。[计划绑定](冻结计划/D48_offline_A1_revision_plan_binding_v1.json) `{actual}`，不是尚未实现的新代码/生成YAML实际摘要。

原3配置13规则字节/ID/类型树摘要绑定；拟独立3正常block-YAML，两种解析类型树一致；13原规则各单叶无效pattern对照须有原生正确ID/路径/类别拒绝；6好坏对共12元校验材料与3正常YAML构成15个显式CLI目标，实际scanned路径精确，六个预期坏组合必须命中、好/正常不命中。28拟工具YAML不是原28用户回归。原生正常3调用+拒绝对照13调用+元校验CLI1，最多17顶层命令，不把CLI内部子进程编成17；受同镜像隔离/PID/240秒内总期限。新32工程用例规范8正/24负另冻，含D47原件重放、空覆盖、类型/摘要/路径/诊断错配、控制不激活、截断/缺stderr/未知清理/超预算与旧run冒认，均未实现未跑。

预算仅提案：工程套件一次32项且无引擎；其通过后独立A1一次/1容器/17命令上限、无重试，直接10秒/CLI60秒/attach300秒。实际代码、序列化依赖、3+13+12材料字节、固定原生诊断字段及接口仍需实现后另冻，缺覆盖信号不退为相信脚本计数。当前所有执行预算0，下一步先用户确认计划仅实施，再交实际摘要与预算确认；A0/A2/B/C/D/旧工程重跑/构建/平台启停/目标/容量皆排除。

本轮旧371引用先核，{len(old)}历史文件大小/SHA保持，只修动态两文档并留旧副本，新[D48引用基线](../{BASE})另存；无Docker/DB/API/引擎/单元验收、新投影、JUnit或评分，平台源码0.25.0rc2不变，无独立人工、人日未知。无需用户新项目/账号/重传，归档方案继续独立待确认。
'''
    with (ROOT/'规划/路线.md').open('a',encoding='utf-8',newline='\n') as f:f.write(route)
    changed=[]
    for row in old_source:
        if sha(ROOT/row['path'])!=row['sha256']:
            require(row['path'] in {'DEVELOPMENT.md','规划/路线.md'},'UNAPPROVED_SOURCE_EDIT');changed.append(row['path'])
    save(OUT/'preservation.json',{'schema':'d48-preservation/v1','unique_historical_files_verified':len(old),'historical_files_changed':0,'old_source_references':len(old_source),
        'allowed_dynamic_document_changes':changed,'old_tools_rules_models_results_ledgers_unchanged':True,'old_raw_and_final_verdicts_kept':True})
    paths={x['path'] for x in old_source}|{PLAN,MAP,CASES,BIND,REPORT,HANDOFF,'实施记录/D48_离线A1工具修订计划任务卡.md','tools/freeze_d48_revision_plan.py'}
    files=[ref(ROOT/p) for p in sorted(paths)]
    save(ROOT/BASE,{'schema':'d48-A1-revision-plan-reference-baseline/v1','source_version':'0.25.0rc2','prior_baseline':ref(prior),'actual_plan_binding':ref(ROOT/BIND),
        'implementation_completed':False,'checks_executed':False,'old_history_files_verified':len(old),'allowed_old_reference_changes':changed,
        'files':files,'summary_sha256':hashlib.sha256(enc(files)).hexdigest()})
    save(OUT/'summary.json',{'schema':'d48-plan-freeze-result/v1','status':'plan_only_pending_confirmation','actual_plan_binding':ref(ROOT/BIND),'new_reference_baseline':ref(ROOT/BASE),
        'historical_files_verified':len(old),'source_reference_count':len(files),'new_tool_code_implemented':False,'YAML_materials_generated':False,
        'engineering_cases_defined':32,'engineering_cases_run':0,'engine_calls':0,'Docker_DB_API_calls':0,'builds_platform_target_actions':0,'A2_runs':0,'capacity_actions':0,
        'files_migrated_or_deleted':0,'raw_rule_or_model_bytes_changed':0,'human_person_days':None,'independent_review':False,'machine_file_closeout_seconds':time.monotonic()-start})
    items=[ref(p) for p in sorted(OUT.rglob('*')) if p.is_file()]
    save(OUT/'evidence-index.json',{'schema':'d48-plan-evidence-index/v1','files':items,'baseline':ref(ROOT/BASE),'reports':[ref(ROOT/REPORT),ref(ROOT/HANDOFF)],
        'index_excluded_from_own_hash':True,'internal_not_customer_export':True})
    for p in (ROOT/REPORT,ROOT/HANDOFF):
        for link in re.findall(r'\]\(([^)]+)\)',p.read_text(encoding='utf-8')):
            if '://' not in link:require((p.parent/link).resolve().exists(),'LOCAL_LINK:'+link)
    print(json.dumps({'plan_binding':ref(ROOT/BIND),'plan':ref(ROOT/PLAN),'mapping':ref(ROOT/MAP),'engineering_cases':ref(ROOT/CASES),'baseline':ref(ROOT/BASE),
        'protected_files_verified':len(old),'new_reference_files':len(files),'new_tool_or_check_run':False,'needs':'implementation-only plan confirmation, then separate actual-artifact/execution confirmation'},ensure_ascii=False))

if __name__=='__main__':main()
