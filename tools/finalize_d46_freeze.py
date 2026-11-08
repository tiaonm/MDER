"""File-only D46 closeout. No Docker, DB/API, engine, service, or legacy mutation."""
from pathlib import Path
from datetime import datetime,timezone
import json,hashlib,re,ast,time,math
from tools.freeze_d46_plans import ROOT,OUT,DEP,D45,read,ref,save,sha,require

BIND='规划/冻结计划/D46_offline_a1_and_archive_binding_v1.json'
BASE='实施记录/D46_rc2_离线A1与归档方案引用基线_20261031.json'
REPORT='实施记录/D46_离线A1与归档方案冻结记录_20261031.md'
HANDOFF='交付文档/D46_确认事项与下一步.md'
def write_new(p,text):
    p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('x',encoding='utf-8',newline='\n') as f:f.write(text)
def gib(n):return f'{n/1024**3:.2f}'

def main():
    start=time.monotonic();prior=ROOT/'实施记录/D45_rc2_验收与引用基线_20261031.json';prior_obj=read(prior)
    require(sha(prior)=='fef51a7f419676c08b388cf04af5e46c33a74d76fd8ef9903b831449b03552bb','D45_BASE_UNCHANGED')
    # Preserve both historical original inventory and every D45 evidence entry.
    protected={row['path']:row for row in read(D45/'before/originals.json')}
    for row in read(D45/'evidence-index.json')['files']:
        path=(D45/row['path']).relative_to(ROOT).as_posix();protected[path]={**row,'path':path}
    for p in (D45/'evidence-index.json',prior):protected[p.relative_to(ROOT).as_posix()]=ref(p)
    for row in protected.values():
        p=ROOT/row['path'];require(p.is_file() and p.stat().st_size==row['bytes'] and sha(p)==row['sha256'],'HISTORY_CHANGED:'+row['path'])
    for row in prior_obj['files']:
        require((ROOT/row['path']).stat().st_size==row['bytes'] and sha(ROOT/row['path'])==row['sha256'],'PRIOR_REFERENCE:'+row['path'])
    save(OUT/'before/protected-history-files.json',list(protected.values()))
    method_path=ROOT/'规划/冻结计划/D46_offline_a1_method_v1.json';archive_path=ROOT/'规划/冻结计划/D46_history_archive_space_plan_v1.json'
    method=read(method_path);archive=read(archive_path);inventory=read(OUT/'archive-candidates.json');vol=read(OUT/'volume-facts.json')
    old_bound=ROOT/'规划/冻结计划/D44_capacity_process_crypto_artifact_binding_v1.json'
    require(sha(old_bound)==method['D44_binding_sha256'],'D44_UNCHANGED')
    execution={}
    def add(p):
        row=ref(p);execution[row['path']]=row
    for p in (method_path,old_bound,prior,ROOT/'tools/d46_offline_a1_inner.py',ROOT/'tools/run_d46_offline_a1.py'):add(p)
    for p in DEP.rglob('*'):
        if p.is_file():add(p)
    old=read(old_bound)
    for key in ('adapter_files','capacity_files','datasets','model_files'):
        for row in old[key]:
            p=ROOT/row['path'];require(p.stat().st_size==row['bytes'] and sha(p)==row['sha256'],'FROZEN_D44_INPUT');add(p)
    for p in (ROOT/'rules/python-process-crypto/0.1.0-rc1').glob('*.json'):add(p)
    for row in prior_obj['files']:
        if row['path'].startswith('product_console/') and not row['path'].startswith('product_console/static/'):add(ROOT/row['path'])
    refs=[execution[k] for k in sorted(execution)]
    binding={'schema':'d46-offline-a1-and-archive-binding/v1','status':'frozen_pending_user_confirmation','created_at':datetime.now(timezone.utc).isoformat(),
        'execution_authorized':False,'source_version':'0.25.0rc2','D44_binding_sha256':method['D44_binding_sha256'],
        'prior_D45_source_baseline':ref(prior),'method':ref(method_path),'dependency_manifest':ref(DEP/'dependency-manifest.json'),
        'archive_plan':ref(archive_path),'execution_references':refs,
        'execution_references_sha256':hashlib.sha256(json.dumps(refs,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()).hexdigest(),
        'A1_budget_requires_confirmation':method['proposed_budget'],'archive_budget_requires_separate_confirmation':archive['proposed_budget'],
        'A2_automatic_start':False,'plan_is_not_runtime_validation':True,'external_distribution_of_downloaded_metachecks':False,
        'old_results_or_failed_originals_rewritten':False}
    save(ROOT/BIND,binding);actual=ref(ROOT/BIND);bind_sha=actual['sha256']
    c=next(x for x in vol['volumes'] if x['root'].startswith('C:'));d=next(x for x in vol['volumes'] if x['root'].startswith('D:'))
    archive_gate=math.ceil(inventory['logical_bytes']*1.2)+2*1024**3
    report=f'''# D46：离线A1校验与保留历史容量方案冻结

日期：2026-10-31；本轮为方案与实际材料冻结，**没有执行新检查、构建、平台启停、目标应用、迁移、历史压缩或删除**。

## 1. 目标与输入

G-PLAN/G-EXEC/G-EVIDENCE；解除A1缺少离线元校验材料的前置，给用户一个可确认的独立方法与预算，而非宣布新包通过。任务卡见[D46任务卡](D46_离线A1与保留历史容量方案任务卡.md)。

平台保持0.25.0rc2，[D44原绑定](../规划/冻结计划/D44_capacity_process_crypto_artifact_binding_v1.json) `{method['D44_binding_sha256']}` 不变；规则、模型、适配、旧结果及失败不改。D45的原28工程+容量8项成绩不向新方法继承；A1两次失败与A2未执行状态保持。

本轮先验证D45的341项源码/引用，再核历史保护集合 **{len(protected)}** 个唯一文件（D45原11209清单、D45完整970制品清单及索引/基线），全部大小/SHA256保持；两份动态文档旧版本先留副本。本轮没有访问DB/API或查询/启停Docker/平台，旧22任务188制品仍只能引用D45实测，不冒充本轮在线回读。

## 2. 已取得的离线依赖与实际摘要

| 制品 | 版本/来源 | SHA256 |
| --- | --- | --- |
| 官方元校验原响应 | `https://semgrep.dev/c/p/semgrep-rule-lints` 本次原始JSON快照，5643字节、missed=0 | `33aee39d04b328d68fbdb30decd2975d59fcb511af2546103ce222f5af841747` |
| 本地元校验配置 | 由响应的规则配置规范化JSON缩进保存；6条规则完整保留，8265字节 | `{sha(DEP/'metachecks.yaml')}` |
| 依赖清单 | `semgrep-rule-lints-snapshot/2026-10-31-v1` | `{sha(DEP/'dependency-manifest.json')}` |
| 方法规范 | `d46-offline-a1/0.1.0-rc1` | `{sha(method_path)}` |
| 输入锁 | 3个原配置及内部驱动/元校验身份 | `{sha(DEP/'input-lock.json')}` |
| 容量方案 | `d46-history-archive-and-in-place-compression/v1` | `{sha(archive_path)}` |
| **本轮确认绑定** | [D46实际绑定](../{BIND}) | **`{bind_sha}`** |

注册表没有被假定为不可变版本；本轮冻结**实际响应及派生配置字节**，每条规则的r_id/rv_id/version_id完整记录在依赖清单。未来不再取latest/注册表在线内容。六条元校验是重复ID、重复pattern、空message、缺message、缺languages及不可满足模式；它们不是新增的用户项目安全规则。

Semgrep仍固定CE1.179.0、Linux amd64、镜像 `semgrep/semgrep@sha256:cab19964e6c93019934252a9cd591d9b27df1e5b5d1734b26f4069ae51c295f8`。固定版本官方源码原件及SHA也保存，供方法对照，不会替换镜像模块。GitHub标签元数据API一次返回403限流，未重试该API；改为直接取得官方v1.179.0源码并按实际内容SHA固定，**未声称解析出了不可变commit**。

许可：镜像参考CLI源码为LGPL-2.1；注册表六条材料明确标为[Semgrep Rules License v1.0](https://semgrep.dev/legal/rules-license/)，限制内用及外部分发/服务提供。本轮完整保留许可文本和规则notice，仅内部校验自有规则配置，不把这些材料纳入平台客户分发或在线校验服务。后续外部集成必须另审许可；本轮不据“公开可下载”声称可任意再分发。

## 3. 冻结的离线方法及与旧方法的差别

依据固定版本[官方CoreRunner源码](https://raw.githubusercontent.com/semgrep/semgrep/v1.179.0/cli/src/semgrep/core_runner.py)，保留其“完整schema + 原生规则解析/元校验”两部分；仅把取元校验材料改成已固定的本地输入。**不是旧CLI逐字节重跑，也不宣称与D45未取得的远端快照相同。**

实际实现已写但未导入/执行：[外部资源owner](../tools/run_d46_offline_a1.py)、[容器内校验驱动](../tools/d46_offline_a1_inner.py)。只进行这两份源码AST结构解析，不运行模块、引擎或测试。

1. 外部owner须拿到本轮绑定摘要的明确执行确认；核全部{len(refs)}项执行引用、输入锁及磁盘空间，记录只增的一次准入intent。上次原三个容器须已不存在，workspace源码/校验资源须静止；未知责任不继续。
2. 固定镜像只读、无网络、非root、2CPU/1536MiB/128进程、tmpfs256MiB/noexec，不挂Docker socket/端口。独立新profile `security-offline-rule-validation/v1`，入口是固定Python驱动；原产品semgrep入口及其inspect规则**不改、不放宽**。真实inspect按新profile直接核，不改写原生观察来套旧profile。
3. 仅3个原配置：新包 `rules.json` **3条**、`sql.json` **2条**、`baseline.json` **8条**，合计13个不同原规则。逐一以及合并用固定镜像的 `Config.from_config_list(..., force_jsonschema=True)`；数量/ID不符、missed/过滤/错误均失败。输入内无24模型或项目源码。
4. 对本地六条元校验同样完整schema验证，要求六条身份和missed=0，按官方原始规则物化方式写入临时文件，再调用固定镜像原生 `semgrep-core -json -check_rules` 一次；不跳过元校验、不修改包或镜像、不注入模拟成功响应。
5. 原生退出0、完整JSON且errors/results均空，schema/原配置和元校验数量身份全部闭合，原容器退出/移除/完整ID不存在、helper释放，才允许本次A1通过。比原CLI更严格的非空results拒绝已明确冻结，不临时放宽。
6. stdout/stderr原字节以base64无损带出并解包存原件；临时物化元校验也保存。超时、缺字段、截断、捕获/清理未知分别保失败原件，不由成功文字或已有标签补通过。

没有在本轮验证这些API在固定镜像内实际可用；镜像内兼容、原生输出及资源状态仍待下一次具名执行。即使通过，也仅是这13配置的此方法校验，不是模型准确性或三漏项修复的证据。

## 4. 待确认追加预算

- **只新增一次A1准入、最多一个容器、最多一次原生-check_rules**；没有自动重试，失败或未知即停。原生240秒/容器attach300秒；宿主制品预算192MiB，开始前C盘至少512MiB空余。
- A0、A2、原28/新增8工程重跑、B/C/D、构建、平台启停、目标启动、联网/pull、规则/模型变更全部0。
- D45两次A1是已消耗历史预算，保持失败。本轮提出的是独立新增一次，不覆盖旧尝试。
- 原A2一次额度保留但挂起；**不因确认本次A1而自动启动A2**。A1结果交回后，再确认原24模型一次任务。
- 本次绑定及命令参数只是绑定输入的执行门，当前文件`execution_authorized=false`表示尚未取得本次运行确认；用户明确确认后才可调用，命令存在不等于已授权或已执行。

## 5. 保留历史的归档腾空间方案

本次缩小到**既有11个 `runtime/d31/preparation/<batch>`**，只读目录元数据统计{inventory['files']}文件、{inventory['logical_bytes']}字节（约{gib(inventory['logical_bytes'])}GiB）；不把D45完整D31约6.39GiB照抄成当前可回收量。候选清单含每批顶层原件摘要、路径/数量/逻辑大小及受限引用搜索命中，但**未完整hash payload、未核当前活动占用、未证明没有外部引用**；现在没有一项被判可删除或压缩。

推荐目的地（尚未创建）：`D:/SecurityArchives/dc2e2fdaaacb7ce1/D31/D46-v1`。只读卷信息显示C/D都是NTFS；本次C可用约{gib(c['available_bytes'])}GiB，D约{gib(d['available_bytes'])}GiB。与D45空余不同只是新的现场观察，**不是本轮腾出了空间**。外盘完整保全副本的空间门为逻辑大小×1.2+2GiB，当前约需{gib(archive_gate)}GiB；执行前重新核。

推荐“**外盘保全副本 → 独立确认后同路径普通NTFS压缩**”，而非把历史移走再删C盘：

| 阶段 | 具体动作与出口 | 当前状态 |
| --- | --- | --- |
| S0 | 重新核11个批次身份；完整SHA256/大小/相对路径/属性/file-ID/链接清单；核入站引用、挂载和活动使用。遇未知、reparse、越界硬链接等先排除/停止，不猜可用 | 未执行 |
| S1 | 在批准的D目录直接写新保全副本及manifest；保留C盘原路径/字节；逐文件验证D副本和关键原件导航，不把复制结束当归档验收 | 未执行；D目录写入需另确认 |
| S2 | **另行明确允许压缩后**，只对合格冷文件做一次≤256MiB逻辑量试点；保留原路径及内容，逐文件核SHA和读取，测量去重file-ID后的真实分配大小 | 未执行；确认S0/S1不含压缩 |
| S3 | 试点经确认后才逐块继续，最多原11批次；只用普通NTFS压缩，不动CompactOS，不换junction/symlink、不迁移删除 | 未执行 |
| S4 | 全部源摘要/原路径和归档manifest及历史文件导航回读；只核文件，不启动任何应用或引擎；报告实测节省，不承诺逻辑大小等于收益 | 未执行 |

[微软compact说明](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/compact)支持NTFS压缩/解压缩机制；**不证明本机这些候选现在可以压缩，也不承诺压缩率**。未来每次操作前必须解析并核绝对路径仍在已批准11根目录内，使用精确文件清单，不从卷根递归操作。

预算：仅一次外盘保全副本；完整预审最多50万文件/10GiB读取；每阶段30分钟，错误即停；压缩试点一次、块≤256MiB，最多11批。迁移/删除/应用/平台启停/引擎一律0。C盘5GiB空余仅为目标，不是验收必成承诺。

回退：保持同一原路径，对记录过的文件做普通NTFS解压；保留D盘完整验证副本。每块前须有完整块解压空间+512MiB；继续前须保留累计实测节省量+1GiB用于全量回退，不把回退空间拿去运行新任务。空间不足就停止，不删原件凑空间。原上传、快照、当前DB、规则/模型、失败.part和D45原件不在压缩候选内。

## 6. 本轮实际交付和没有做的事

本轮只有新文件下载/方案源码与JSON写入、旧文件读取及摘要/AST/链接结构核对；没有引擎/单元验收、DB/API、容器、平台启停、目标、复制D档案、历史压缩、迁移或删除，也未生成新验收JUnit、A1通过结果或A2评分。

宿主首次网络读取被沙箱拒绝，按工具正规升级权限后下载公开材料；GitHub API限流及记录器同名失败日志冲突保留回执，再采用固定标签原文件来源。不从失败结果补假摘要，不重试限流API，不把下载宿主权限用于引擎联网。

依赖原件/许可/新工具只用于本地内部，整个批次不是客户导出包。旧D45保护范围及新增引用详见本批次收尾摘要和[新引用基线](D46_rc2_离线A1与归档方案引用基线_20261031.json)。只有同一助手的文件核对，未作独立人工复核；人工人日未知，机器目录盘点/摘要耗时分列，不折算人日。

## 7. 确认事项与下一步

1. 确认上述**实际绑定摘要**、内部离线依赖许可范围、新方法差异及**仅追加一次A1**的预算。确认后助手执行这一次、保留全部原件并核清理；不自动A2。
2. 容量方案独立确认：是否接受D目的地和“保全副本后同路径压缩”方向。优先只允许S0/S1；压缩S2及后续须在副本验收后另确认。本轮完全未执行，不因A1确认而自动归档或压缩。
3. 无需新测试项目、账号、目标应用或重传资料；依赖已准备。需要你确认的是**方法/一次预算**和**档案目的地/阶段**，而非替平台判断校验结果。
'''
    handoff=f'''# D46：需要确认什么

已冻结，未运行任何新检查，也没有迁移、压缩或删除历史。

## 1. A1确认

本轮实际绑定：
`{bind_sha}`

- 固定Semgrep CE1.179.0镜像，6条本地元校验及原3配置13规则；规则、模型、适配不改。
- 新方法保留完整schema和原生规则/元校验，只将远端获取换成实际摘要固定的本地材料；不是跳过验证，也不冒充原CLI相同快照。
- 只追加A1一次（最多一个容器/一次原生调用），不联网，不构建/启停平台，不启动应用，不重跑A0/B/C/D或28工程/8容量项。
- 依赖仅内部校验，不随产品再分发或对外提供校验服务。
- A2仍不运行；A1结果提交后再确认原24模型一次。

你可直接回复：**“确认按D46绑定 `{bind_sha}`，仅执行追加A1一次，保留全部失败与旧结果；不执行A2或容量操作。”**

## 2. 腾空间独立确认

只列既有11批D31准备材料，约{gib(inventory['logical_bytes'])}GiB逻辑大小；尚不能认定可回收这么多。
推荐目的地：`D:/SecurityArchives/dc2e2fdaaacb7ce1/D31/D46-v1`，尚未创建。

推荐先完整引用/活动占用/内容摘要核对，再在D做逐文件校验的保全副本；C盘所有原路径保持。副本通过后，再另确认冷文件的同路径NTFS压缩试点，不迁移、不删历史、不换目录链接。D写入、压缩都没有因本次方案冻结而获得执行授权。

如只想先处理A1，不必同时批准容量方案。后续需要容量操作时，先确认目的地及仅S0/S1，S2压缩另确认。

## 3. 下一步

无需你下载依赖、准备新项目、账号或重新上传；收到A1摘要与一次预算确认后，助手执行并保存原生输出和清理回执。新工具目前只核了源码结构和文件摘要，尚无运行通过结论。

完整版本、摘要、预算、容量门及回退见[冻结记录](../{REPORT})、[方法规范](../规划/冻结计划/D46_offline_a1_method_v1.json)、[容量方案](../规划/冻结计划/D46_history_archive_space_plan_v1.json)。
'''
    write_new(ROOT/REPORT,report);write_new(ROOT/HANDOFF,handoff)
    dev=ROOT/'DEVELOPMENT.md';text=dev.read_text(encoding='utf-8');lines=text.splitlines()
    replacement='1.1 规则：先读[产品目标](开发指南/01_产品目标与能力主线.md)、[路线](规划/路线.md)和本轮选择；按用户已批[D23安全重构](框架设计/安全检测重构_阶段1.md)，[D46离线A1及容量方案](实施记录/D46_离线A1与归档方案冻结记录_20261031.md)仅冻材料/方法/摘要及待确认预算；0.25.0rc2与D44规则/模型/适配不改。6本地元校验+原3配置13规则的独立方法未执行，仍需确认新增A1一次；不联网或跳过元校验，新profile不放宽旧inspect。D45工程28/容量8通过、A0诊断、A1两次失败及A2未执行均只作对应旧事实；不自动A2/B/C/D/构建/启停/目标。依赖限内部校验，不随平台外发。容量只列11批D31 preparation约4.67GiB逻辑候选，尚未全量hash/活动核查；推荐D保全副本后另批同路径压缩，所有阶段未执行，不迁移/删除/改原路径或链接。新盘面观察C约3.30GiB/D约12.18GiB不归功于本轮。旧结果、绑定、失败与引用保留；质量暂缓、长期范围不删。'
    hits=[i for i,x in enumerate(lines) if x.startswith('1.1 规则：')];require(len(hits)==1,'ONE_DEV_LINE');lines[hits[0]]=replacement
    require(len(lines)<=60,'DEV_60_LINES');dev.write_text('\n'.join(lines)+'\n',encoding='utf-8',newline='\n')
    route=ROOT/'规划/路线.md'
    append=f'''\n## D46 · 离线A1依赖/方法及保留历史容量方案冻结（2026-10-31，未执行）

G-PLAN/G-EXEC/G-EVIDENCE：[任务卡](../实施记录/D46_离线A1与保留历史容量方案任务卡.md)、[冻结记录](../{REPORT})、[确认事项](../{HANDOFF})。用户要求只冻方案，不执行新检查/目标/迁移/删除；本轮另取官方6条元校验原响应及许可，原始SHA33aee39d04b328d68fbdb30decd2975d59fcb511af2546103ce222f5af841747，派生本地配置SHA509de485c4289371be7217060390387062a6ce38fc7a3edc7177f6115e658f8c，元校验身份/registry版本逐条保留。固定1.179.0官方源码按实际字节固定，API限流未重试，不声称已解析commit；材料仅内部校验，不能随平台再分发。

[D46实际绑定](冻结计划/D46_offline_a1_and_archive_binding_v1.json) `{bind_sha}`，挂接不变D44摘要与0.25.0rc2、[新方法](冻结计划/D46_offline_a1_method_v1.json)、[容量计划](冻结计划/D46_history_archive_space_plan_v1.json)。独立未执行驱动对3+2+8条原配置做完整schema及6条本地元校验，再同镜像原生check_rules，保留原生字节及真实清理；新Python入口profile另列，不修改产品/镜像/旧inspect、不省略校验、不冒充原CLI逐字节相同。追加预算待批：A1准入/容器/原生各最多1，无重试；A0/A2/B/C/D/工程28+容量8重跑/构建/平台启停/目标/pull/联网均0，A1交回后再确认A2一次。当前只源码AST、JSON/摘要/链接文件核对，未调用引擎或产生新JUnit/评分；D45结果不继承为新方法已过。

只读盘点11批preparation候选{inventory['files']}文件、{inventory['logical_bytes']}字节（约{gib(inventory['logical_bytes'])}GiB逻辑），不等于D31全目录或可回收物理量；完整payload hash、活动占用和引用闭合尚待S0。拟D:/SecurityArchives/dc2e2fdaaacb7ce1/D31/D46-v1，当前D约{gib(d['available_bytes'])}GiB可用，C约{gib(c['available_bytes'])}GiB，仅现场观察非本轮释放。S0全量清单/引用/活动门→S1外盘副本逐文件验收且C原路径保持→另批S2同路径普通NTFS压缩≤256MiB试点→再确认S3继续/S4回读；不迁移/删除/换链接，空间不足/未知停，回退空间保留。所有容量阶段未执行，目的地未创建，A1确认不授权容量操作。

旧341引用先核，唯一历史保护{len(protected)}文件大小/SHA保持，D45失败、结果及旧规则/模型不变；只改DEVELOPMENT 1.1与本路线追加，新[D46引用基线](../{BASE})另存。没有DB/API/Docker或平台现状复验；无独立人工，人工人日未知。下一步用户确认实际绑定及仅A1一次，或另行确认容量目的地/S0-S1；无需新项目/账号/重传，不自动执行。
'''
    with route.open('a',encoding='utf-8',newline='\n') as f:f.write(append)
    # After document updates, every other previous source reference must match.
    changed=[]
    for row in prior_obj['files']:
        p=ROOT/row['path']
        if sha(p)!=row['sha256']:
            require(row['path'] in {'DEVELOPMENT.md','规划/路线.md'},'UNAPPROVED_OLD_SOURCE_CHANGE');changed.append(row['path'])
    preservation={'schema':'d46-preservation/v1','old_source_references':341,'allowed_document_changes':changed,'unique_history_files_verified':len(protected),
        'old_history_files_changed':0,'D44_unchanged':True,'D45_failures_unchanged':True,'new_engine_validation':False,'source_version':'0.25.0rc2'}
    save(OUT/'preservation.json',preservation)
    paths={x['path'] for x in prior_obj['files']}|{BIND,REPORT,HANDOFF,'实施记录/D46_离线A1与保留历史容量方案任务卡.md',
        '规划/冻结计划/D46_offline_a1_method_v1.json','规划/冻结计划/D46_history_archive_space_plan_v1.json',
        'tools/d46_offline_a1_inner.py','tools/run_d46_offline_a1.py','tools/prepare_d46_references.py','tools/freeze_d46_plans.py','tools/finalize_d46_freeze.py'}
    paths|={p.relative_to(ROOT).as_posix() for p in DEP.rglob('*') if p.is_file()}
    refs_new=[ref(ROOT/p) for p in sorted(paths)]
    save(ROOT/BASE,{'schema':'d46-offline-method-plan-reference-baseline/v1','source_version':'0.25.0rc2','built_or_deployed_this_round':False,
        'method_executed':False,'prior_baseline':ref(prior),'actual_binding':actual,'history_files_verified':len(protected),
        'allowed_old_changes':changed,'files':refs_new,'summary_sha256':hashlib.sha256(json.dumps(refs_new,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()).hexdigest()})
    save(OUT/'summary.json',{'schema':'d46-freeze-result/v1','status':'frozen_pending_confirmation','actual_binding':actual,'new_baseline':ref(ROOT/BASE),
        'preservation':ref(OUT/'preservation.json'),'reference_files':len(refs_new),'execution_references':len(refs),
        'engine_runs':0,'unit_tests':0,'builds':0,'platform_start_stop':0,'target_starts':0,'DB_API_access':0,'Docker_commands':0,
        'archive_destination_created':False,'archive_copies':0,'compressions':0,'migrations':0,'deletions':0,
        'acquired_public_dependency_files':len(list((OUT/'acquisition').glob('*.receipt.json'))),
        'actual_method_runtime_ready':False,'user_execution_confirmation_received':False,'human_person_days':None,
        'machine_closeout_seconds':time.monotonic()-start,'private_local_not_customer_export':True})
    items=[ref(p) for p in sorted(OUT.rglob('*')) if p.is_file()]
    save(OUT/'evidence-index.json',{'schema':'d46-freeze-evidence-index/v1','files':items,'index_excluded_from_own_hashes':True,'private_local_not_customer_export':True,
        'reports':[ref(ROOT/REPORT),ref(ROOT/HANDOFF)],'baseline':ref(ROOT/BASE)})
    # File-only integrity checks: not a runtime/engineering acceptance.
    for row in refs_new:
        require(sha(ROOT/row['path'])==row['sha256'],'NEW_REFERENCE_INTEGRITY')
    for path in (ROOT/REPORT,ROOT/HANDOFF):
        for target in re.findall(r'\]\(([^)]+)\)',path.read_text(encoding='utf-8')):
            if '://' not in target:require((path.parent/target).resolve().exists(),'LOCAL_LINK:'+target)
    print(json.dumps({'binding':actual,'baseline':ref(ROOT/BASE),'history_files_verified':len(protected),'new_reference_files':len(refs_new),
        'A1_executed':False,'archive_executed':False,'C_available_GiB':gib(c['available_bytes']),'D_available_GiB':gib(d['available_bytes'])},ensure_ascii=False))

if __name__=='__main__':main()
