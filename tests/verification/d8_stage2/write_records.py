# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Write source-backed Stage2 records; do not edit historical evidence."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
from pathlib import Path
import ast
import hashlib
import json

ROOT=Path(__file__).resolve().parents[3]
DIAG=ROOT/'runtime/d8/continuation-checks/20261025T132356Z-c2d678d3'
REL='runtime/d8/local-windows-stage2/batch-20261025T141828Z-36fff4a5'
BATCH=ROOT/REL
out=json.loads((BATCH/'outcome.json').read_bytes());audit=json.loads((DIAG/'final-readback.json').read_bytes())

def names(file):return sorted(n.name for n in ast.walk(ast.parse(file.read_text(encoding='utf-8'))) if isinstance(n,ast.FunctionDef) and n.name.startswith('test_'))
def table(items):return '\n'.join('| `'+name+'` | 通过 |' for name in items)
method=names(working_path(ROOT, 'verification/d8_stage2/test_components.py'));delivery=names(working_path(ROOT, 'verification/d8_stage2/test_delivery.py'))
assert len(method)==26 and len(delivery)==14 and len(audit['checks'])==20
rows=[]
for case in out['cases']:
    result=json.loads((Path(case['run_root'])/'delivery/contents/result.json').read_bytes());ref=Path(case['run_root']).relative_to(ROOT).as_posix()
    rounds=result['replay_observations'];state='未交付（不补造）' if case['sample_id']=='I' else rounds[0]['server_state_after_logout']
    rows.append('| '+case['sample_id']+' | '+result['verdict']+' / '+result['raw_verdict']+' | '+' / '.join(str(x['replay_status']) for x in rounds)+' | '+state+' | [报告](../'+ref+'/delivery/contents/report.md) |')

acceptance=f'''# D8 本地 Stage2 验收记录

日期：2026-10-25，北京时间。**已确认的 `d8-local-windows-v2` 四例与统一安全旁页限定出口已完成。** 这是本机合成靶场自测，不是原 Kali 容器隔离验收、真实客户黑盒认证测试、独立复核、原生安全 Run 或完整 Q3。

已读 DEVELOPMENT.md，按用户确认的[本地 Stage2 选择](D8_本地Stage2_实施选择.md)实施；原 Stage1、RC7、模板 v4、旧发布与旧证据保留。没有 SSH/Kali/iwebsec/公网访问。

## 1 统一交付与真实结果

[统一安全报告](../runtime/security-delivery/delivery-v2/report.md) · [客户自包含 ZIP](../runtime/security-delivery/delivery-v2.zip) · [离线导出审计](../runtime/security-delivery/delivery-v2/export_audit.json) · [20项最终回读](../runtime/d8/continuation-checks/20261025T132356Z-c2d678d3/final-readback.json)

ZIP SHA256：`9285f1f717d2d05e281c6f0a95691e19ac6e6af3a1bb51591af55c3cf9521d76`。1684 成员，1190 相对链接、0 断链；1679 个源成员字节不变。对外发 ZIP；目录是展开读本，另有不在 ZIP 中的后生离线审计。不发送整个 runtime 或运行私有目录。

| 样例 | 统一值 / 原判定 | 三轮旧会话 HTTP | 退出后服务端状态 | 原报告 |
| --- | --- | --- | --- | --- |
{chr(10).join(rows)}

最终批次：`{BATCH.name}`；同一冻结版本按 V→N→F→I 完成。80 正式＋4 就绪请求，机器窗口约 **{out['elapsed_seconds']:.3f} 秒**；能力分母为 1 方法、1 会话链路、1 合成账户、4 类样例，不是 80 项漏洞。F 绑定本批 V `d8-v-8d6badeb8836`，嵌入 V 原件不增加真实分母；只修 logout 撤销/提交，新连接读回 revoked，正常重新登录有效。

每轮实际重放距登录的秒数、TTL1800、匿名/一个固定错误口令对照及同会话关联均在原报告/原件。N 是正常参考，F 是独立实例的真实修复复测，不能同一次结果重复计数。

I 的 scope 在启动前冻结 withheld；目标真实产生私有审计，外部管理端控制公开文件集合并核实际缺席。管理端保存闭合字段/源码/成员绑定证明；公开判定器没有读私有会话状态，HTTP 候选没有被样例标签、已存结论或声明升级。I 服务端状态明确未交付，不填 active/revoked/0。

## 2 冻结版本与事实保留

| 来源 | 完整文件数 | 原基线 SHA256 |
| --- | --- | --- |
| d8-local-0.2.0rc1 | 24 | `73d8dbed1834ef1f95e2831fa1ad0c911aff3f34d7a14a1476875fbd78cc4df3` |
| 最终 d8-local-0.2.0rc2 | 26 | `63144c61402f1c1cee57822eef53ba1d20ab5f20287f8c7e52489937fd7b9f66` |
| security-delivery-0.3.0rc1 | 5 | `d52397fbfadecd2bab01c2932929444aeb54cfeee65ad47e9c4c1c432bb99a85` |

解释器仍为已有 Python3.12.14 / SQLite3.53.1，exe SHA256 `ceabb31054d429f57cb3825775677eeaf0db35fdabbc5ff6aef661c037154b00`。没有安装依赖、改系统配置/权限或修旧 env/d2。

本窗口先以旧 RC4 新跑一次 V，20＋1请求且已交付；那次只是当前限制复验，不移算 Stage2。Stage2 RC1 的 V 已执行20＋1并完成物理收尾，却因报告闭合 view 漏字段而导出失败。原失败/原 null 计数不改，N/F/I没有在该版执行，也没有给原批次补 ZIP。

用户确认统一核清规格第10.2节后，仅追加 [physical_clean_export_failed](../runtime/d8/local-windows-stage2/batch-20261025T134602Z-5b0ba31e/resolution.json)，原字节归档锁，零新业务/HTTP/信号；不是处理执行状态 unknown 的通用恢复。新 RC2 补真实生产者→闭合报告字段回归后冻结，从 V 重新运行全四例。

因此本窗口实际共120正式＋6就绪 HTTP，其中最终有效四例80＋4；组件 SQLite 直接调用、准备、核清、合并和回读均不增加 HTTP。旧 RC4 V 与失败 RC1 V 不加入最终四例分母，不把重复运行算新能力。

## 3 三层保密门和真实收尾

| 样例 | 封存原件实际逐值扫描 | 后生/派生闭合字段与来源 | 原 ZIP 形态成员 |
| --- | --- | --- | --- |
| V | 57 | 8 | 65 |
| N | 57 | 8 | 65 |
| F | 119 | 8 | 127 |
| I | 56 | 8 | 64 |

逐值扫描由本例实际秘密持有者完成，未知/缺失字段递归拒绝导出；形态命中逐项解释，未解释为0，不能误写形态匹配本身为0。最终统一 ZIP 的全部1684成员及容器字节/元数据另做形态扫描；**没有做全包秘密逐值比对**。F 含 V 的安全原件副本，以上各行是覆盖集合，不相加为唯一原件总数。

原口令/Cookie仅内存与匿名stdin，HTTP是首次落盘前保密处理的观察，不是完整raw报文。账户验证库、可写会话库、私有审计和秘密不进入公开包；公开指纹不可作为凭据。

外部 Win32 实际回读原13进程（控制器＋四例各probe/target/collector）、12个命名Job、18768监听均已退出/消失；每例数据库真实关闭、无待事务/SQLite临时残留，私有目录实际销毁，batch责任锁已释放。Job只追踪成员，不配置强杀或CPU/内存/PID限额；容器域/网络/移除为not_applicable。

离线导出负例曾因默认沙箱临时目录写权限失败：12通过、2权限错误，不冒称14通过。经正常权限审批，同源14项通过；两具名空临时目录随后实际核空删除，有[收尾记录](../runtime/d8/continuation-checks/20261025T132356Z-c2d678d3/sandbox-temp-cleanup.json)，没有改ACL或清理其他目录。

## 4 具名组件与交付负例

26项方法/接入组件＋14项交付组件通过，源码集合与最终冻结版绑定；20项只读回读另列。它们不是60个真实样例，也不是独立复核。日志：[方法组件](../runtime/d8/continuation-checks/20261025T132356Z-c2d678d3/stage2-rc2-components.log)、[源码绑定](../runtime/d8/continuation-checks/20261025T132356Z-c2d678d3/stage2-rc2-components.json)、[交付组件](../runtime/d8/continuation-checks/20261025T132356Z-c2d678d3/merger-components-approved.log)、[合并器绑定](../runtime/d8/continuation-checks/20261025T132356Z-c2d678d3/merger-frozen-components.json)。

| 方法/接入组件名称 | 结果 |
| --- | --- |
{table(method)}

| 交付组件名称 | 结果 |
| --- | --- |
{table(delivery)}

## 5 具名最终回读

| 回读名称 | 结果 |
| --- | --- |
{table([x['name'] for x in audit['checks']])}

第1项核对本轮前899个受保护文件，含31套发布完整集合、基线及91历史ZIP；三套新发布另核完整基线。旧D6/D7统一包未变，新增汇编只复制原字节，不重新检测或改旧事实。

## 6 当前限制与下一轮边界

本窗口没有收到先前那种平台内容拦截；默认工具沙箱仍拒读Windows端口表/临时解包文件，经正常权限审批才能执行。只证明本次指定本地流程可用，不能声称账号所有限制或Daybreak权限已解除；历史反馈编号仍无官方恢复通知。

本地限定出口达成，不外推为原Kali容器隔离通过。Windows分页/崩溃转储、运行中信号/取消/崩溃与异常退出全矩阵、真实第三方认证迁移、黑盒确认、其他认证会话方法、独立复核、原生Run/B-014与质量安全同包仍未交付。旧SP03/fencing缺实现与暂停状态不变，不启动下一方法。

AI起止另见[工作时间账](工作时间账.md)；人的主动人时仍未知，不补0、不由AI/机器窗口倒推。8–14人日仍为预留，不用13秒机器时间修正人日估算。
'''
(ROOT/'实施记录/D8_本地Stage2_验收记录.md').write_text(acceptance,encoding='utf-8')

revision='''# D8 本地 Stage2 修订记录

日期：2026-10-25。范围仅已确认的本地四类会话实验及统一安全交付，未改平台RC7、质量模板v4或历史原件。

## 行为与来源

新本地profile v2沿原固定单账户/端点/三轮与预算，外部管理端在启动前scope固定证据交付；三份目标快照、最小撤销diff、字段闭合与来源映射均在实际执行前冻结。I不模拟Docker inspect，由外部实际控制并核对公开集合，私有审计不补公开判定。

RC1真实V请求和清理已完成，但新增报告逻辑读取闭合view没有列出的normalized_code/reasons，导出失败。原失败保留；修正版将这两项明确纳入报告schema与来源映射，增加真实生产者字段投影及无法判定报告回归，不以删门/捕获错误后默认成功处理。

统一核清规格第10.2经用户确认，仅对具名已完整停止的发布失败归档原锁，保留原V失败和null字段；无信号/HTTP/原批次重导。最终RC2另冻26文件，全四例从V重跑，F绑定此次V。

新合并器0.3.0rc1冻结5文件，固定依赖最终RC2及旧D6/D7包摘要，保留原8映射边/追加D8原有4边。新增安全报告只是既有旁页格式的真实D8分组，不改质量模板；旧历史汇编全部原字节包进legacy命名空间，没有改写其中“不含D8”的历史描述。

## 验证与交付

26项方法/接入组件、14项交付负例、20项只读回读具名列表见[验收记录](D8_本地Stage2_验收记录.md)。同版80正式＋4就绪，V发现/N和F未发现/I无法判定＋候选；F最小源码修复和原V原件绑定成立。全包1684成员、1190相对链接0断链，1679源成员字节不变。

三层保密覆盖分别计量；整个统一ZIP做形态扫描，不谎称全包逐值扫描。13原进程、12命名Job、监听、私有状态和锁均实际核清。31套原发布完整集合、899受保护文件/91历史ZIP及RC7/v4保持。新版本及摘要、失败/正常权限审批差异、具名清理限制均在验收中分列。

开发手册只修1.3的依据：保留D1/D4测试引用，补D8真实生产者经过闭合报告view的回归引用。工时仍按AI窗口和用户主动区间分开；人的未知不补0。没有启动下一方法或原生安全接入。
'''
(ROOT/'实施记录/D8_本地Stage2_修订记录.md').write_text(revision,encoding='utf-8')

stage1=ROOT/'实施记录/D8_验收记录.md';text=stage1.read_text(encoding='utf-8');marker='> 后续状态：'
assert marker not in text
text=text.replace('# D8 验收记录：本地 Stage1 V\n','# D8 验收记录：本地 Stage1 V\n\n> 后续状态：本页保留Stage1当时事实；已完成的本地四例与三源统一交付见[D8本地Stage2验收](D8_本地Stage2_验收记录.md)，不回写本页历史未执行项。\n',1);stage1.write_text(text,encoding='utf-8')

runbook=ROOT/'实施记录/D8_运行说明.md'
with runbook.open('a',encoding='utf-8') as h:h.write('''
## 本地 Stage2 当前入口（2026-10-25）

已完成的[统一安全报告](../runtime/security-delivery/delivery-v2/report.md)及[规范ZIP](../runtime/security-delivery/delivery-v2.zip)，SHA256 `9285f1f717d2d05e281c6f0a95691e19ac6e6af3a1bb51591af55c3cf9521d76`。限定范围与具名验收见[Stage2验收](D8_本地Stage2_验收记录.md)。上述Stage1命令/报告是历史单V入口，不是当前四例结果。

```powershell
# 只核准备；在项目根目录执行。Codex内若OS元数据权限被沙箱拒绝，走正常审批，不删门禁。
& 'C:/Users/hegua/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe' -X utf8 -B ./releases/d8-local-0.2.0rc2/local_runner.py --workspace (Get-Location).Path --baseline ./runtime/d8/baselines/d8-local-0.2.0rc2.json
# 新四例有副作用：同一条命令加 --execute-four 会新建四例并发送80正式请求，不是查已有结果。
```

现有四例已执行，不需要为阅读报告再运行。重新运行仍须先核原基线/占用，未知不重试；resolve_closed_export只对第10.2节已归档的历史案例，不能再次调用或作为通用清理。正式合并器说明见[冻结版README](../releases/security-delivery-0.3.0rc1/README.md)，另选新目录输出，不覆盖delivery-v2。
''')

spec=ROOT/'实施记录/D8_实施选择.md'
with spec.open('a',encoding='utf-8') as h:h.write('''
## 后续已确认的本地限定出口（2026-10-25）

原指定Kali方案和隔离判据保留，未移算成绩。用户另行确认本地profile及Stage2外部证据交付契约后，[本地Stage2限定自测](D8_本地Stage2_验收记录.md)已完成同版V/N/F/I、绑定修复和正式三源统一ZIP；仅该本地出口完成，不宣称原Kali隔离或完整Q3通过。原两阶段顺序、原预算及秘密/证据判据保持。
''')

backlog=ROOT/'规划/backlog.md';text=backlog.read_text(encoding='utf-8')
needle='### B-015 D7 SSH非root化与Docker管理权限收敛'
assert text.count(needle)==1
text=text.replace(needle,'2026-10-25本地D8补记：[三源统一安全旁页](../实施记录/D8_本地Stage2_验收记录.md)已纳入同版真实会话V/N/F/I及绑定修复；1684成员一个ZIP、旧D6/D7字节保留。仍只完成离线交付投影，原生安全Run/四值入库准入、共享占用和质量同包未实现，B-014整体不关闭。\n\n'+needle,1);backlog.write_text(text,encoding='utf-8')

route=ROOT/'规划/路线.md';lines=route.read_text(encoding='utf-8').splitlines()
for i,line in enumerate(lines):
    if line.startswith('| 当前检查点 |'):
        lines[i]='| 当前检查点 | D8[本地Stage2限定出口已完成](../实施记录/D8_本地Stage2_验收记录.md)：同冻结d8-local-0.2.0rc2/26文件，真实V/N/F/I为发现/未发现/未发现/无法判定，80正式＋4就绪；F绑定本批V。统一安全ZIP由新合并器0.3.0rc1生成，1684成员/1190相对链接，旧D6/D7原字节保留。下一开发检查点尚未选择，不自动开始新方法或原生接入。 |'
    elif line.startswith('| 判定条件 |'):
        lines[i]='| 判定条件 | 本地profile v2的四例、三层秘密门、真实停止/私有材料销毁和统一报告已实证；非原Kali容器隔离、真实客户黑盒或独立复核/完整Q3验收。B-014原生Run/安全四值准入/共享占用、质量同包仍未实现。SP03-a已批未实跑且暂停，b仍缺接管及写事务原子世代屏障；原SP03→SP13→SP22→SP25→SP24风险顺序及父AV03的100/10/3、90秒、AV01前置未删除或缩减。 |'
text='\n'.join(lines)+'\n';row='| W1（2026-10-25，D8本地Stage2） | 未知；用户主动区间未提供，AI窗口另记，不由机器时间折算；8–14人日仍为预留 | 同版四例及真实绑定修复完成，80正式＋4就绪约13.328秒；26方法组件/14交付组件/20只读回读，三源统一ZIP1684成员/1190链接 | RC1发布失败原件及已批10.2有限锁归档保留；只完成本地限定出口，Kali隔离/独立复核/原生Run和完整Q3不覆盖。 |\n'
assert '| W2 |' in text;text=text.replace('| W2 |',row+'| W2 |',1);route.write_text(text,encoding='utf-8')

handbook=ROOT/'DEVELOPMENT.md';text=handbook.read_text(encoding='utf-8')
old='为什么：D1中文解码已有[具名测试](verification/test_d1_verifier.py)；D4新增[缺父目录负例](verification/d4_gpg_operations/test_ready_repair.py)及[真实产消互认](verification/d4_gpg_operations/test_first_metadata_finalization.py)，合成fixture不能替代真实接线。'
new='为什么：D1[中文解码](verification/test_d1_verifier.py)、D4[缺父目录](verification/d4_gpg_operations/test_ready_repair.py)/[真实产消互认](verification/d4_gpg_operations/test_first_metadata_finalization.py)已由测试守住；D8新增[真实生产者→闭合报告字段回归](verification/d8_stage2/test_components.py)，防止判定完成却在渲染KeyError；fixture不替代真实接线。'
assert text.count(old)==1;text=text.replace(old,new);assert len(text.splitlines())<=60;handbook.write_text(text,encoding='utf-8')
print(json.dumps({'acceptance':'实施记录/D8_本地Stage2_验收记录.md','named_components':len(method)+len(delivery),'named_readback':len(audit['checks']),'handbook_lines':len(text.splitlines()),'historical_evidence_modified':False},ensure_ascii=False))
