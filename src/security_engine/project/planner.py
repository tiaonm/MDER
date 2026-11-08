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
def plan(calls,requested,files,*,observed_rules=(),possible_rules=(),possible_refs=None):
    # 完整绑定事实与公开引用分开：地图截断不能撤销真实已绑定接口的本次适用性。
    # observed_rules只由私有绑定索引汇总，不接受项目材料自报；api_calls仍只引用保存的行。
    requested=set(requested);out=[];possible_refs=possible_refs or {};possible_rules=set(possible_rules)
    observed_rules=set(observed_rules)|{c['rule']for c in calls if c.get('rule')}
    for family,title,rule_ids,method in FAMILIES:
        rules=sorted(requested.intersection(rule_ids));observed=[c for c in calls if c.get('rule')in rule_ids or possible_refs.get(c['id'])in rule_ids];relevant=[c for c in observed if c.get('rule')in rules or possible_refs.get(c['id'])in rules]
        bound_rules=observed_rules.intersection(rule_ids)
        hypothesis_rules=possible_rules.intersection(rule_ids)
        scheduled=sorted((bound_rules|hypothesis_rules).intersection(rules))
        if method=='native-sast':
            status='applicable' if scheduled else 'not_observed';execution='scheduled_native' if scheduled else 'not_scheduled'
            why='发现已绑定的相关接口；在声明模型条件下进行静态分析。'if scheduled else '未观察到本包能绑定的相关接口；不等于此类问题不存在。'
            if bound_rules and not scheduled:
                status='requires_input';why='已观察到相关接口，但对应规则未被本次显式选择；未安排不等于未发现接口或安全。'
            elif bound_rules-set(scheduled):why+=' 部分已观察接口的规则未选中，未选部分不在本次执行范围。'
            conditions=['仅所选源码与已建模API，静态路径不证明运行到达性。','动态/未绑定接口留为缺口；不因无候选宣告安全。']
            if hypothesis_rules:
                why=('存在有原件支持的具体可能接收者假设；API身份未证明，仅安排显式条件风险分析。'
                     if not bound_rules else why+' 另有具体可能接收者假设，不能与已绑定API混写。')
                if not scheduled:
                    status='requires_input'
                    why+=' 对应规则未被本次选择，未调度。'
                conditions.append('possible_receiver_identity：公开calls仍unknown/null；仅实际正常求值且具名来源支撑闭合时可发醒目标识的假设候选。')
            if bound_rules-{c['rule']for c in observed}:
                why+=' 部分已绑定接口的公开调用引用因地图函数/调用上限未保存，不能据此取消本次已选规则。'
                conditions.append('适用规则来自完整的私有绑定事实；公开api_calls只含实际保存的调用，缺失引用不补造。')
        elif method=='osv':
            manifests=[p for p in files if p.rsplit('/',1)[-1]in ('requirements.txt','package-lock.json','npm-shrinkwrap.json')]
            status='requires_input' if manifests else 'not_observed';execution='separate_confirmation'if manifests else 'not_scheduled'
            why='发现可提交既有OSV入口的清单；本原生任务不进行公告网络查询。'if manifests else '没有本次已登记格式的精确依赖清单，不能由源码导入推断部署漏洞。'
            conditions=['使用既有OSV就绪与显式运行入口，在线状态/知识版本另留原件。']
        else:
            status='requires_input';execution='separate_confirmation';why='复用既有Semgrep规则选择入口；本原生包没有完整凭据/配置规则，不伪称覆盖。'
            conditions=['凭据材料默认脱敏，实际配置生效与用途需核；规则包与执行需单独确认。']
        out.append({'family':family,'title':title,'rule_ids':scheduled,'api_calls':[c['id']for c in observed],
            'status':status,'reason':why,'conditions':conditions,'expected_basis':'当前规则/模型的接口语义、精确源码引用及正常例外，不使用AI自评。',
            'method':method,'execution':execution,'coverage_unit':('纳入文件 × 本族模型/具体接收者假设；假设API身份未证明，动态缺口保留。'
                if method=='native-sast' and hypothesis_rules else '纳入文件 × 本族已建模接口；不代表所有同类安全问题。')})
    return out
