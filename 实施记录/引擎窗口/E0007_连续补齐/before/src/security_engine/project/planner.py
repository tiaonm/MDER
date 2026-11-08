# 九族规划基于实际绑定API和本次显式所选规则，不按项目名或已有告警数量推断覆盖。
"""Applicability is calculated from bound APIs, not project names or findings."""
FAMILIES=(
 ('dependency','依赖公告',(), 'osv'),('sql','SQL查询',('native.sql',),'native-sast'),
 ('nosql','NoSQL查询',('native.nosql',),'native-sast'),
 ('process','命令与代码解释',('native.command','native.code'),'native-sast'),
 ('files','路径、文件与对象解析',('native.path','native.deserialize'),'native-sast'),
 ('output','输出与模板上下文',('native.html','native.template','native.templateescape'),'native-sast'),
 ('outbound','外部请求',('native.ssrf',),'native-sast'),
 ('credentials','凭据与敏感配置',(),'semgrep'),('crypto','密码学用途',('native.crypto',),'native-sast'))

# 已见相关API但规则未选时记requires_input；not_observed不能解释为不存在该类问题。
# 依赖公告与凭据方法沿独立入口另确认，本原生任务不会因规划到它们就自动联网或运行。
def plan(calls,requested,files):
    requested=set(requested);out=[]
    for family,title,rule_ids,method in FAMILIES:
        rules=sorted(requested.intersection(rule_ids));observed=[c for c in calls if c.get('rule')in rule_ids];relevant=[c for c in observed if c.get('rule')in rules]
        if method=='native-sast':
            status='applicable' if relevant else 'not_observed';execution='scheduled_native' if relevant else 'not_scheduled'
            why='发现已绑定的相关接口；在声明模型条件下进行静态分析。'if relevant else '未观察到本包能绑定的相关接口；不等于此类问题不存在。'
            if observed and not relevant:
                status='requires_input';why='已观察到相关接口，但对应规则未被本次显式选择；未安排不等于未发现接口或安全。'
            elif len(observed)>len(relevant):why+=' 部分已观察接口的规则未选中，未选部分不在本次执行范围。'
            conditions=['仅所选源码与已建模API，静态路径不证明运行到达性。','动态/未绑定接口留为缺口；不因无候选宣告安全。']
        elif method=='osv':
            manifests=[p for p in files if p.rsplit('/',1)[-1]in ('requirements.txt','package-lock.json','npm-shrinkwrap.json')]
            status='requires_input' if manifests else 'not_observed';execution='separate_confirmation'if manifests else 'not_scheduled'
            why='发现可提交既有OSV入口的清单；本原生任务不进行公告网络查询。'if manifests else '没有本次已登记格式的精确依赖清单，不能由源码导入推断部署漏洞。'
            conditions=['使用既有OSV就绪与显式运行入口，在线状态/知识版本另留原件。']
        else:
            status='requires_input';execution='separate_confirmation';why='复用既有Semgrep规则选择入口；本原生包没有完整凭据/配置规则，不伪称覆盖。'
            conditions=['凭据材料默认脱敏，实际配置生效与用途需核；规则包与执行需单独确认。']
        out.append({'family':family,'title':title,'rule_ids':sorted({c['rule']for c in relevant}),'api_calls':[c['id']for c in observed],
            'status':status,'reason':why,'conditions':conditions,'expected_basis':'当前规则/模型的接口语义、精确源码引用及正常例外，不使用AI自评。',
            'method':method,'execution':execution,'coverage_unit':'纳入文件 × 本族已建模接口；不代表所有同类安全问题。'})
    return out
