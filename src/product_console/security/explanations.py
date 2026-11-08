# 有版本的确定性解释投影；建议与可能影响不是运行确认，也不取得复核写权限。
"""Versioned, evidence-backed candidate explanations; no review write authority."""
from copy import deepcopy

VERSION = "security-explanation/1.0.0"
GUIDANCE = {
    "PY.SQL.REQUEST-TO-EXEC-002": ("请求来源可能进入SQLite SQL文本", "请求数据参与语句文本构造，可能改变预定查询语义；尚未证明部署与调用可达。",
        ["SQLite接收者可能被重新绑定", "需核对语句模板与绑定参数是否真正分离", "固定CE规则及字符串传播仍待具名验收"],
        ["将语句模板固定，使用驱动的参数绑定", "核对原JSON实际流路径、接收者、覆盖缺口，不依据告警名称确认"],
        "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"),
    "PY.SQL.MODELED-FLOW-003": ("具名包装器或同键模型中的SQL候选", "只针对固定包装器与ConfigParser/字典单写同键模型；不是通用跨函数分析。",
        ["多写、分支、别名及动态键可能超出模型", "需核对包装器是否与固定参考同义", "无引擎实际流路径时不能以模型声明补足证据"],
        ["将查询值改为绑定参数", "逐项核对输入、键/section、覆盖写入和SQL接收者，并保留原候选"],
        "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"),
    "PY.SQL.DYNAMIC-001": ("请求输入进入SQL调用参数", "动态语句可能改变原本的数据查询边界。",
        ["接收者可能不是数据库对象", "需核对是否已有参数绑定或受信常量限制", "调用可达性尚未证明"],
        ["优先使用数据库驱动的参数绑定，分开语句模板与参数", "核对接收者类型、输入约束和调用链"],
        "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"),
    "PY.PROCESS.SHELL-001": ("请求输入进入命令解释相关调用", "若不受限输入参与解释，可能越过预定执行边界。",
        ["输入可能先被严格固定集合约束", "调用可能仅存在于不可达示例", "工具未证明部署和实际执行"],
        ["优先取消解释器模式，以固定程序和参数数组表达操作", "核对允许值、最小权限与错误处理"],
        "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html"),
    "PY.CRYPTO.WEAK-001": ("观察到旧摘要或加密算法", "在密码、签名等安全用途下可能无法提供所需保护。",
        ["可能只是非安全缓存键或误差校验", "单次API调用不能证明密码学用途或部署"],
        ["先确认用途；密码存储使用专用密码哈希方案", "按用途选择受维护的算法和库，不盲目替换校验协议"],
        "https://docs.python.org/3/library/hashlib.html"),
    "PY.DJANGO.DEBUG-001": ("配置中有DEBUG启用声明", "生产中生效时可能暴露调试信息。",
        ["可能仅用于开发环境", "配置可能被部署环境覆盖", "未证明生产生效"],
        ["生产环境关闭调试并检查实际生效配置", "开发与生产配置分离，避免把本地声明当作部署事实"],
        "https://docs.djangoproject.com/en/4.2/ref/settings/#debug"),
    "JS.NOSQL.INPUT-001": ("请求对象进入查询条件", "未约束的条件结构可能改变预期查询语义。",
        ["接收者类型可能不是目标数据库API", "可能已有输入模式和允许字段校验", "业务权限未被此规则验证"],
        ["按接口契约校验类型和允许字段，构造明确的查询对象", "独立核对对象归属与调用上下文"],
        "https://cheatsheetseries.owasp.org/cheatsheets/NoSQL_Security_Cheat_Sheet.html"),
    "JS.PROCESS.SHELL-001": ("请求输入进入命令解释相关API", "解释型调用可能使不受限参数影响执行边界。",
        ["可能有可信允许值映射", "模块和封装类型仍需核对", "未证明生产调用可达"],
        ["优先固定程序和非解释型参数接口", "检查输入模式、最小权限与模块来源"],
        "https://nodejs.org/api/child_process.html"),
    "JS.CRYPTO.WEAK-001": ("观察到旧摘要算法常量", "安全用途可能不满足当前保护要求。",
        ["非安全用途可能合理", "这里只识别具名算法调用，不证明数据敏感性"],
        ["确认摘要用途，再按协议选择安全方案", "密码存储不要使用通用快速摘要"],
        "https://nodejs.org/api/crypto.html"),
    "JS.TLS.VERIFY-001": ("对象或配置声明关闭证书核验", "真实网络配置生效时可能失去服务身份校验。",
        ["对象可能不是网络配置", "可能是隔离的测试设置", "实际作用域、连接和部署未验证"],
        ["生产连接启用证书及主机名核验", "先核对对象使用位置，不将任意同名属性认定为网络缺陷"],
        "https://nodejs.org/api/tls.html"),
}


# 按原引擎及规则选解释模板，未登记规则明确缺语义，不依据规则名补影响。
# 事实、来源摘要、可能误报条件和改进建议分栏；原源码不可核时另加缺口，不从缓存解释升级结论。
def explain(occurrence):
    row = occurrence
    facts = ["原观察分类为" + str(row["original_classification"]),
             "来源文件" + row["source"]["path"] + "，SHA256 " + row["source"]["sha256"],
             "任务" + row["task_id"] + "；分析状态" + row["analysis_state"]]
    if row["engine"] == "osv-scanner":
        component = row["component"]
        facts.append("工具返回组件" + component["ecosystem"] + "/" + component["name"] + "@" + component["version"])
        facts.append("工具返回公告" + row["code"] + "；不是已部署或可利用性证明")
        title, impact = "组件精确版本匹配到已保存公告", "若部署组件落在公告适用范围且相关路径可达，可能存在公告所述风险。"
        false_positive = ["声明版本不等于实际部署版本", "需核对公告生态、组件身份、版本分支及撤回状态", "未分析运行时调用可达性"]
        remedy = ["先核对实际组件与公告适用分支，再选择受维护的修复版本", "升级后保留新锁文件、构建和复测证据；单个公告消失不等于项目安全"]
        references = ["https://osv.dev/", "https://ossf.github.io/osv-schema/"]
        original = row.get("original_details", {})
        facts.append("原公告撤回字段：" + str(original.get("withdrawn")))
    elif row['engine']=='native-sast':
        title=row['summary']
        impact=row.get('reason','原规则候选；实际用途、接收接口及调用条件仍须复核。')
        false_positive=list(row.get('conditions',[]))+list(row.get('native_evidence',{}).get('gaps',[]))
        remedy=[row.get('repair','按本次原规则与证据复核后选择修复。')]
        references=[]
        facts+=['函数模型摘要：'+str(row['basis'].get('model_pack_sha256')),
                '原生静态路径状态：'+str(row.get('native_evidence',{}).get('state')),
                '没有执行项目或确认实际运行影响。']
    else:
        guidance = GUIDANCE.get(row["code"])
        if guidance:
            title, impact, false_positive, remedy, reference = guidance
            references = [reference]
        else:
            title, impact = "具名规则候选", "当前解释模型未覆盖此规则，不能从规则名称推断影响。"
            false_positive, remedy, references = ["需补充该历史规则的语义与适用条件"], ["查看原规则和原始观察后再作判断"], []
        original = row.get("original_details", {})
        facts += ["原规则模型：" + str(original.get("model", "未记录")),
                  "原规则限制：" + str(original.get("limitation", "未记录"))]
    source_available = row.get("source_evidence", {}).get("available")
    return {"schema": "security-candidate-explanation/v1", "version": "security-sql-explanation/1.0.0-rc1" if row['code'] in {'PY.SQL.REQUEST-TO-EXEC-002','PY.SQL.MODELED-FLOW-003'} else VERSION, "origin": "platform_deterministic",
            "occurrence_id": row["id"], "title": title, "facts": facts, "possible_impact": impact,
            "possible_false_positive_conditions": false_positive, "recommended_improvements": remedy,
            "needs_confirmation": ["适用环境、实际用途和调用条件", "独立的业务/安全预期或人工复核证据"]
                + ([] if source_available else ["原来源字节当前无法核实，不能据缓存文本确认"]),
            "references": references, "basis": deepcopy(row["basis"]),
            "evidence": {"source": deepcopy(row["source"]), "source_current": source_available,
                         "result": deepcopy(row["result_ref"]), "raw": deepcopy(row["raw_ref"])},
            "gaps": deepcopy(row["gaps"]), "classification": "candidate_only", "review_write_authority": False,
            "notice": "解释是新投影，不改旧观察；可能影响与改进建议不等于已证实的运行事实。"}
