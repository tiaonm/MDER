"""File-only D49 artifact freeze; never imports/runs engineering or owners."""
from pathlib import Path
from datetime import datetime,timezone
import ast,hashlib,importlib.metadata,json,re,sys,time

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'runtime/d49/implementation-20261031-v1'
INPUTS=ROOT/'verification/offline_a1_v2_inputs/0.2.0-rc1'
CODE=ROOT/'tools/offline_a1_v2'
DEP=ROOT/'tools/security-engines/offline-a1/0.2.0-rc1'
BIND='规划/冻结计划/D49_offline_A1_actual_artifacts_binding_v1.json'
BASE='实施记录/D49_rc2_离线A1新版实际制品基线_20261031.json'
REPORT='实施记录/D49_离线A1新版实现与实际摘要_20261031.md'
HANDOFF='交付文档/D49_实际摘要确认与下一步.md'
PLAN_SHA='9a5f58aadebc354c33f19ae7c522d3365abc5a1920f1e132b4339e393a481fa4'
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
    with p.open('xb') as f:f.write(v if type(v) is bytes else json.dumps(v,ensure_ascii=False,sort_keys=True,indent=2,allow_nan=False).encode()+b'\n')
def text(p,s):save(p,s.encode('utf-8'))

def main():
    started=time.monotonic();prior=ROOT/'实施记录/D48_rc2_A1修订计划引用基线_20261031.json'
    require(sha(prior)=='ab1109f9a3c2d8d5a010d68a0d21203f5bda0d02563559b7fe98cc9fe9140cb3','D48_BASE')
    require(sha(ROOT/'规划/冻结计划/D48_offline_A1_revision_plan_binding_v1.json')==PLAN_SHA,'APPROVED_PLAN')
    before=read(OUT/'before/source-references.json')
    old={x['path']:x for x in read(ROOT/'runtime/d48/freeze-20261031-v1/before/protected-history-files.json')}
    for row in read(ROOT/'runtime/d48/freeze-20261031-v1/evidence-index.json')['files']:old[row['path']]=row
    for p in (prior,ROOT/'runtime/d48/freeze-20261031-v1/evidence-index.json'):
        row=ref(p);old[row['path']]=row
    for row in list(old.values())+before:
        p=ROOT/row['path'];require(p.is_file() and p.stat().st_size==row['bytes'] and sha(p)==row['sha256'],'OLD_CHANGED:'+row['path'])
    save(OUT/'before/protected-history-files.json',list(old.values()))
    module_rows=[];methods=[]
    for p in sorted(CODE.glob('*.py')):
        tree=ast.parse(p.read_text(encoding='utf-8'),filename=str(p));module_rows.append(ref(p))
        if p.name=='test_engineering.py':
            methods=[f.name for c in tree.body if isinstance(c,ast.ClassDef) and c.name=='Engineering32' for f in c.body if isinstance(f,ast.FunctionDef) and f.name.startswith('test_')]
    expected=['P'+str(i).zfill(2) for i in range(1,9)]+['N'+str(i).zfill(2) for i in range(1,25)]
    require(sorted(methods)==sorted('test_'+x for x in expected),'EXACT_32_SOURCE_METHODS')
    lock=read(INPUTS/'input-lock.json');require(lock['counts']['total_YAML']==29 and len(lock['materials'])==29,'ACTUAL_MATERIALS')
    for row in lock['staged_code']+lock['materials']+lock['source_configs']:
        p=ROOT/row['path'];require(p.stat().st_size==row['bytes'] and sha(p)==row['sha256'],'ACTUAL_MATERIAL_HASH')
    require(not (ROOT/'runtime/offline-a1/0.2.0-rc1/engineering-intent.json').exists() and not (ROOT/'runtime/offline-a1/0.2.0-rc1/admission-intent.json').exists(),'NO_UNAPPROVED_EXECUTION')
    # Package metadata/file identities only, no imports or executable probes.
    packages=[];host_files={}
    for name in ('psutil','psycopg','psycopg-binary','typing_extensions'):
        try:dist=importlib.metadata.distribution(name)
        except importlib.metadata.PackageNotFoundError:
            packages.append({'distribution':name,'available':False});continue
        rows=[]
        for item in dist.files or []:
            p=Path(dist.locate_file(item)).resolve()
            if not p.is_file() or '__pycache__' in p.parts:continue
            if p.suffix.lower() in {'.py','.pyd','.dll','.so'} or p.name in {'METADATA','WHEEL','LICENSE'} or 'licenses' in p.parts:
                require(p.is_relative_to(ROOT),'HOST_DEPENDENCY_OUTSIDE_WORKSPACE');row=ref(p);host_files[row['path']]=row;rows.append(row)
        packages.append({'distribution':name,'version':dist.version,'files':rows,'imported_by_this_freeze':False})
    save(INPUTS/'host-dependencies.json',{'schema':'offline-a1-host-dependency-identities/v2','packages':packages,
        'python':{'version':sys.version,'executable':str(Path(sys.executable)),'source_inspection_only':True},
        'runtime_importability_not_tested':True})
    serializer=read(INPUTS/'serializer.json')
    source_manifest={'schema':'offline-a1-actual-module-manifest/v2','method_version':'0.2.0-rc1','modules':module_rows,
        'source_tree_sha256':hashlib.sha256(enc(module_rows)).hexdigest(),'engineering_methods':expected,'engineering_methods_run':0,
        'D48_plan_binding_sha256':PLAN_SHA,'source_structure_AST_read_only':True,'owners_or_tests_imported_or_invoked':False,
        'mapping_helper_used_only_to_materialize_requested_data':True}
    save(CODE/'artifact-manifest.json',source_manifest)
    execution={}
    def add(p):
        row=ref(p);execution[row['path']]=row
    for p in (CODE,INPUTS,DEP):
        for f in sorted(p.rglob('*')):
            if f.is_file() and '__pycache__' not in f.parts:add(f)
    for row in serializer['files']+list(host_files.values()):
        p=ROOT/row['path'];require(p.stat().st_size==row['bytes'] and sha(p)==row['sha256'],'HOST_DEPENDENCY_IDENTITY');add(p)
    parent=read(ROOT/'规划/冻结计划/D48_offline_A1_revision_plan_binding_v1.json')
    parent_paths=[x['path'] for x in parent['parent_and_unchanged_input_references']]
    parent_paths += ['规划/冻结计划/D48_offline_A1_revision_plan_binding_v1.json','规划/冻结计划/D48_offline_A1_revision_plan_v1.json',
        '规划/冻结计划/D48_offline_A1_input_mapping_v1.json','规划/冻结计划/D48_offline_A1_engineering_cases_v1.json',
        'tools/run_d46_offline_a1.py','tools/security-engines/semgrep-offline-a1/0.1.0-rc1/upstream/LICENSE',
        'runtime/d46/acceptance-intent.json']
    for name in parent_paths:add(ROOT/name)
    for row in before:
        if row['path'].startswith('product_console/') and row['path'].endswith('.py'):add(ROOT/row['path'])
    original_binding=read(ROOT/'规划/冻结计划/D44_capacity_process_crypto_artifact_binding_v1.json')
    for k in ('adapter_files','capacity_files','datasets','model_files'):
        for row in original_binding[k]:add(ROOT/row['path'])
    refs=[execution[k] for k in sorted(execution)]
    actual={'schema':'d49-offline-a1-actual-artifact-binding/v1','created_at':datetime.now(timezone.utc).isoformat(),
        'status':'implemented_frozen_unexecuted_pending_confirmation','method_version':'offline-a1/0.2.0-rc1','platform_source_version':'0.25.0rc2',
        'approved_implementation_plan_sha256':PLAN_SHA,'input_lock':ref(INPUTS/'input-lock.json'),'profile':ref(INPUTS/'profile.json'),
        'source_manifest':ref(CODE/'artifact-manifest.json'),'producer_contract':ref(INPUTS/'producer-contract.json'),'serializer':ref(INPUTS/'serializer.json'),
        'execution_references':refs,'execution_references_tree_sha256':hashlib.sha256(enc(refs)).hexdigest(),
        'implementation_authorized':True,'execution_authorized':False,'engineering32_executed':False,'native_A1_executed':False,'A2_gate_open':False,
        'counts':lock['counts'],'proposed_execution_budget':lock['budget'],'old_results_and_tools_not_rewritten':True,
        'internal_use_only_not_customer_export':True,'actual_engine_compatibility_not_tested':True}
    save(ROOT/BIND,actual);bind_sha=sha(ROOT/BIND)
    record=f'''# D49：offline-a1/0.2.0-rc1实现与实际摘要

日期：2026-10-31。**实现和材料已冻结，未运行32项工程用例或原生A1；不声称新版已验收通过。**

## 1. 范围与版本

G-EXEC/G-EVIDENCE/G-PLAN。用户确认[D48计划绑定](../规划/冻结计划/D48_offline_A1_revision_plan_binding_v1.json) `{PLAN_SHA}`，只实现新版工具、YAML映射材料及32工程用例，冻结实际字节后交确认。

平台源码保持0.25.0rc2，原规则包/模型/适配不改；新工具独立为 `offline-a1/0.2.0-rc1`，profile为 `security-offline-rule-validation/v2`。旧D46工具、D47原始passed=true与最终未通过判定和已耗账本均保留，A2门不打开。

## 2. 实际制品摘要

| 制品 | 实际SHA256 | 内容 |
| --- | --- | --- |
| **D49实际绑定** | **`{bind_sha}`** | [冻结绑定](../{BIND})；这次是实际代码/材料摘要，不是D48计划占位 |
| 源码清单 | `{sha(CODE/'artifact-manifest.json')}` | 11份Python模块、32个明确工程方法，源树摘要 `{source_manifest['source_tree_sha256']}` |
| 输入锁 | `{sha(INPUTS/'input-lock.json')}` | 29份YAML、3份原JSON、逐文件SHA/类型树/路径与角色、阶段预算及代码身份 |
| 原生接口契约 | `{sha(INPUTS/'producer-contract.json')}` | 固定CE1.179.0的CoreError/PatternParseError/位置及CLI命中/目标字段 |
| 宿主序列化依赖 | `{sha(INPUTS/'serializer.json')}` | 已有PyYAML6.0.3的21项源/二进制/元信息身份及固定参数；未安装/升级包 |
| Profile | `{sha(INPUTS/'profile.json')}` | 无网络、只读、非root及相同资源强度，另版入口 |

实际绑定共{len(refs)}份执行引用，另挂接旧冻结输入、固定版本接口来源、宿主依赖和原误判回放材料。两份动态文档不作为运行依据；其旧字节已留副本。未把运行时间、缺失原生字段或未来结果填成通过值。

## 3. 已写好的代码与接线

目录：[tools/offline_a1_v2](../tools/offline_a1_v2/)。

| 模块 | 职责 |
| --- | --- |
| common / mapping | 重复键拒绝、类型敏感TJSON、源/投影摘要、两种安全YAML读取、单叶编辑和输入角色闭合 |
| inside | 固定镜像schema身份核对后，顺序执行3正常+13预期解析拒绝+1元校验材料CLI；每条输出原字节base64/SHA，失败即停 |
| verdict | 从原始字节独立重建最终结论，拒绝空跑/错误stderr/缺ID路径/漏元校验/错run或参数/未知清理；不采信内部passed |
| isolation / owner | 新profile严格绑定；复用未改的D46 Python入口真实inspect守卫及受限Docker helper，不改写原生观察；一次准入账本、实际原容器退出移除与完整ID不存在 |
| test_engineering / run_engineering | 8正+24负共32个真实unittest方法；引擎/网络启动在工程运行期间被禁止；独立JUnit和原输出，不当用户项目结果 |
| artifacts | 仅接受相同实际绑定、32具名用例、已存工程准入run、JUnit/原日志摘要闭合的工程回执；不以旧32/原28成绩放行 |
| materialize | 本轮仅用它创建用户要求的材料及宿主类型树回读；不是工程/原生验收入口 |

新入口默认不执行；未来必须显式 `--execute` 与实际绑定摘要。真实A1还需同绑定工程32通过回执；工程和A1的两个新版一次账本分别只增，旧D46账本不删除/复用。A2及容量没有接入这些执行入口。

所有正常、预期拒绝、元校验命中/目标覆盖与资源释放分别保存，JSONL原件和逐命令原stdout/stderr都留存。原生调用失败、截断/缺原件、操作与期望冲突或清理未知均不接受，预算无自动重试。

## 4. 物化材料：原JSON不动

目录：[verification/offline_a1_v2_inputs/0.2.0-rc1](../verification/offline_a1_v2_inputs/0.2.0-rc1/)。

- 3份正常block-YAML对应原规则3+2+8，13个ID/顺序和全部JSON语义字段不改；宿主源JSON→YAML安全解析后的TJSON完全相同。
- 13份解析对照：每个原规则只改D48固定pointer的一条pattern字符串；Python/JavaScript使用不完整语法作为拒绝控制，不执行字符串或模型源码。原JSON和正常YAML不随对照更改。
- 12份元校验好/坏控制，来自D48固定树。它们作为普通YAML源码材料，不当用户项目或可运行规则包。
- 1份独立六规则元校验依赖block-YAML，六个原规则对象/notice/版本原样保留；只去掉注册表传输字段missed，原值0另记，原快照保留。
- 因而是 **28份工具材料+1份元校验依赖=29 YAML**，不是原28单元回归；CLI仍只接收3正常+12控制=15个显式路径，不递归目录、无任意目标。
- 每份实际字节大小/SHA/TJSON/行段和源关系已入输入锁；不是在执行时临时生成未确认材料。固定镜像的ruamel回读及schema/实际原生处理仍待具名验收。

## 5. 实际覆盖证明与接口来源

判据实现完整保留D48：3正常原生处理须无异常；13对照须逐个返回原生正确rule_id、YAML位置和预期PatternParseError；CLI实际scanned路径必须恰好15，六个坏控制组合各有命中，好控制和正常配置无命中；所有捕获和清理闭合。

已取得[官方1.179.0生成接口源码](https://raw.githubusercontent.com/semgrep/semgrep/v1.179.0/cli/src/semgrep/semgrep_interfaces/semgrep_output_v1.py)，原件SHA `a82a43a19017cf8708f7d2646437bb04e34cc994a73743d0957c93e7876c3cc0`，下载后只读作字段依据，未导入/执行。CoreError字段采用原生error_type、severity、rule_id和location；PatternParseError携带YAML路径数组，要求归属对应rules索引；不用本地标签或随意解析英文错误补rule_id/文件路径。

官方类型中的rule_id/location本身可选，**本方法验收仍要求存在**；实际输出若缺失就无法证明覆盖并停止，不能据类型“可选”改成接受。这些字段在固定镜像中的实际输出、CLI内部子进程和全流程兼容**尚未执行验证**。

元校验许可沿D46的内部使用范围；接口参考源码保留上游来源及LGPL许可引用，序列化包许可随身份清单保存。本批次含宿主路径/依赖身份，仅内部材料，不是客户导出包。

## 6. 32项工程用例及预算状态

已按D48的P01–P08、N01–N24写成32个方法，不是只写用例名称。覆盖原D47实际空跑原件重放、ANSI错误、无覆盖、漏/重/越界路径、规则与元校验错配、类型/字段变化、摘要错误、过滤后缀、错误ID/路径/类别、元校验未激活/好例误报、部分错误/截断/缺stderr、清理未知、超预算和旧run冒认。

合成字节只在工程测试帮助函数中创建、明确标记为synthetic；真实A1入口不加载测试模块或工程fixture，自己启动受限容器并重判本次原生原件。工程通过也不能代替A1通过。

**本轮没有运行这32个方法，没有JUnit/工程成绩，也没有原生或镜像试跑。** 源码只做AST结构阅读、方法名数量/引用及文件摘要核对；物化时的宿主类型回读不计工程或A1成绩。

后续预算仍需确认：新工程一次32项、引擎0；全部通过后，新A1一次准入/一个容器，最多3正常直接命令+13拒绝对照直接命令+1元校验CLI＝17条顶层命令。CLI内部core/schema子进程不虚算为17，仍受128PID/2CPU/1536MiB和期限约束。直接命令10秒、CLI60秒、内总240秒、外attach300秒，制品预算192MiB、开始前空余512MiB；异常即停，无自动重试。

不运行A0/A2/B/C/D、原28/SQL16/上游8/旧工程28+容量8、专项取消重启、构建、平台启停、目标、容量S0–S4或迁移压缩删除。

## 7. 保护、未完成与下一步

本轮先核D48的379引用，随后{len(old)}个唯一历史文件逐个大小/SHA保持；旧工具、规则、模型、D45失败、D46已耗账本、D47原true/最终false与D48计划均不改。只修动态两文档，新[实际制品引用基线](D49_rc2_离线A1新版实际制品基线_20261031.json)另存。

本轮未访问Docker/DB/API、未构建或启停平台、未启动目标、未执行容量操作。没有独立人工或GUI复核；人工人日未知，机器物化/文件核对另记，不声称运行通过。

下一步由用户确认 **D49实际绑定摘要及新预算**：先执行32项工程验收；全过后才执行一次最多17命令的新A1，并保存原生输出、独立判定及清理回执。也可仅批准工程阶段，未批准的原生阶段继续不运行。A1结果交回后，A2仍需另确认，不联动容量。

无需新项目、账号或重传材料。当前缺的是**运行验收及其确认**，不是源码/YAML材料；实际兼容或覆盖信号若不满足，保留原件停止，不临时降低判据。
'''
    text(ROOT/REPORT,record)
    text(ROOT/HANDOFF,f'''# D49：实际制品摘要确认

已完成offline-a1/0.2.0-rc1代码、YAML映射材料和32项工程用例，尚未运行工程或原生检查。

实际绑定SHA256：
`{bind_sha}`

- 11份新工具模块；独立最终判定，不信退出0/空JSON/内部passed。
- 3正常+13解析对照+12元校验控制，另有1份六规则依赖，共29 YAML；原JSON不改，逐文件大小/SHA/TJSON/行段固定。
- 原生接口按官方固定1.179.0源码绑定；原生缺ID/位置仍拒绝，不补值。
- 32项工程代码已写（8正24负），只有静态结构核对，**未执行、无通过成绩**；固定镜像兼容也未验。
- 旧工具、规则、模型、结果、失败和已耗账本保持。无A2/容量、平台启停、目标或构建。

## 下一步需要确认

确认这个实际摘要，以及是否授权“先工程32一次，全过后新A1一次（一个容器、最多17条顶层工具命令，无重试）”。未获确认前两者都不执行。

可回复：**“确认按D49实际绑定 `{bind_sha}`，先执行32项工程验收，全部通过后执行一次新A1流程，上限17条顶层命令；保留全部原件，不进入A2或容量操作，不启停平台、不启动目标应用。”**

无需准备项目、账号或重新上传。完整摘要范围、材料位置、判据和未验证项见[实现记录](../{REPORT})及[实际绑定](../{BIND})。
''')
    dev=ROOT/'DEVELOPMENT.md';lines=dev.read_text(encoding='utf-8').splitlines();idx=[i for i,s in enumerate(lines) if s.startswith('1.1 规则：')];require(len(idx)==1 and len(lines)<=60,'DEV_RULE')
    lines[idx[0]]='1.1 规则：先读[产品目标](开发指南/01_产品目标与能力主线.md)、[路线](规划/路线.md)和本轮选择；按用户已批[D23安全重构](框架设计/安全检测重构_阶段1.md)，[D49实际制品](实施记录/D49_离线A1新版实现与实际摘要_20261031.md)按D48确认计划实现offline-a1/0.2.0-rc1、3正常+13解析对照+12元控制及六规则依赖29 YAML、32工程方法；实际代码/输入/序列化/接口/辅助依赖另冻，尚未工程或原生验收。原JSON/旧工具/模型/失败/账本不改，D47原true与最终false保持，A2门关闭。需确认D49实际摘要及预算：先新32工程全过，才一次新A1最多17顶层命令，异常停/无重试；原生ID/位置虽上游可选，本方法缺失仍拒绝，不填值或采信内部passed。0.25.0rc2未改，当前检查/Docker/DB/API/构建/平台启停/目标/容量均0；归档不联动，质量暂缓长期范围不删。'
    dev.write_text('\n'.join(lines)+'\n',encoding='utf-8',newline='\n')
    route=f'''\n## D49 · offline-a1/0.2.0-rc1实现与实际制品冻结（2026-10-31，未验收）

G-EXEC/G-EVIDENCE/G-PLAN：[任务卡](../实施记录/D49_离线A1新版实现任务卡.md)、[实现记录](../{REPORT})、[实际摘要确认](../{HANDOFF})。用户仅确认D48计划{PLAN_SHA}用于实现；本轮独立11模块、新profile、源投影类型树/原生原件消费者/资源owner、32个工程方法已写。3正常+13解析对照+12元控制=28工具YAML，另加1份原六规则依赖共29；宿主PyYAML6.0.3物化/类型回读，未做镜像ruamel/schema/原生验收。原JSON、规则、模型、旧工具/失败/账本以及D47原true与最终false全部保持，平台源码0.25.0rc2未改。

[D49实际绑定](冻结计划/D49_offline_A1_actual_artifacts_binding_v1.json) `{bind_sha}`，{len(refs)}执行引用含代码、29材料实字节/行段/输入锁、精确序列化与宿主依赖、原生接口固定来源及辅助原件。官方1.179.0生成接口仅取原文/SHA作字段依据，不执行/导入；PatternParseError原生rule_id/位置缺失仍无法接受，不由本地标签补值。旧D46 Python入口守卫原样复用到新profile，原生inspect不改写；新一次账本与工程回执/独立最终判定另存，A2不自动开。

32项工程P01–P08/N01–N24已写，AST方法/引用核对不算执行，当前无JUnit或通过成绩；原生兼容待验。后续新预算仍未批：工程32一次且引擎0，全过后新A1一次/一容器，3正常+13预期拒绝直接命令+1元校验CLI最多17顶层命令，无重试；不虚算CLI内部进程，内240秒/attach300秒及既有隔离不减。实际目标15路径/六控制组合/原生ID位置和清理必须闭合，单看exit0空JSON或内部passed不能过。

旧379引用先核，{len(old)}历史文件摘要保持，两份动态文档先留副本只改1.1/追加，新[D49引用基线](../{BASE})另存。当前工程/引擎/Docker/DB/API/构建/平台启停/目标/A2/容量/迁移压缩删除均0，无独立人工、人日未知。下一步用户确认实际摘要及运行预算；无需新项目/账号/重传，未确认不运行，A2与容量继续独立待确认。
'''
    with (ROOT/'规划/路线.md').open('a',encoding='utf-8',newline='\n') as f:f.write(route)
    changes=[]
    for row in before:
        if sha(ROOT/row['path'])!=row['sha256']:
            require(row['path'] in {'DEVELOPMENT.md','规划/路线.md'},'UNAPPROVED_OLD_CHANGE');changes.append(row['path'])
    save(OUT/'preservation.json',{'schema':'d49-preservation/v1','old_unique_files_verified':len(old),'old_unique_files_changed':0,'old_source_references':len(before),
        'allowed_document_changes':changes,'old_tools_rules_models_results_failures_ledgers_retained':True,'material_generation_not_engine_acceptance':True})
    paths={x['path'] for x in before}|{BIND,REPORT,HANDOFF,'实施记录/D49_离线A1新版实现任务卡.md','tools/finalize_d49_implementation.py'}
    for p in (CODE,INPUTS,DEP):paths|={x.relative_to(ROOT).as_posix() for x in p.rglob('*') if x.is_file() and '__pycache__' not in x.parts}
    files=[ref(ROOT/p) for p in sorted(paths)]
    save(ROOT/BASE,{'schema':'d49-actual-tool-artifact-reference-baseline/v1','source_version':'0.25.0rc2','method_version':'offline-a1/0.2.0-rc1','prior_baseline':ref(prior),
        'actual_binding':ref(ROOT/BIND),'engine_or_engineering_executed':False,'old_unique_files_verified':len(old),'allowed_old_changes':changes,'files':files,
        'summary_sha256':hashlib.sha256(enc(files)).hexdigest()})
    save(OUT/'summary.json',{'schema':'d49-implementation-result/v1','status':'implemented_frozen_unexecuted','actual_binding':ref(ROOT/BIND),'new_baseline':ref(ROOT/BASE),
        'tool_modules':11,'engineering_methods_defined':32,'engineering_methods_executed':0,'YAML_files_created':29,'YAML_breakdown':lock['counts'],
        'host_materialization_typed_roundtrip':True,'engine_ruamel_schema_native_compatibility_checked':False,'owner_or_test_entry_invocations':0,
        'Docker_DB_API_calls':0,'platform_start_stop':0,'builds':0,'target_starts':0,'A2_runs':0,'capacity_actions':0,'migrations_or_legacy_deletions':0,
        'old_unique_files_verified':len(old),'execution_references':len(refs),'source_reference_files':len(files),'human_person_days':None,'independent_review':False,
        'machine_closeout_file_seconds':time.monotonic()-started,'internal_not_customer_export':True})
    save(OUT/'evidence-index.json',{'schema':'d49-implementation-evidence-index/v1','files':[ref(p) for p in sorted(OUT.rglob('*')) if p.is_file()],
        'reports':[ref(ROOT/REPORT),ref(ROOT/HANDOFF)],'baseline':ref(ROOT/BASE),'internal_not_customer_export':True,'index_excludes_itself':True})
    for p in (ROOT/REPORT,ROOT/HANDOFF):
        for link in re.findall(r'\]\(([^)]+)\)',p.read_text(encoding='utf-8')):
            if '://' not in link:require((p.parent/link).resolve().exists(),'LOCAL_REPORT_LINK:'+link)
    print(json.dumps({'actual_binding':ref(ROOT/BIND),'new_baseline':ref(ROOT/BASE),'old_unique_files_verified':len(old),'execution_references':len(refs),
        'source_reference_files':len(files),'engineering32_or_native_run':False,'modules':len(module_rows),'YAML_materials':len(lock['materials'])},ensure_ascii=False))

if __name__=='__main__':main()
