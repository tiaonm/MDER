# 有限词表的材料规划器：只从提供的正文提取有行号的候选，不执行正文里的指令。
# 本文件字节摘要也是规则身份；新增注释会改变身份，旧分析不能冒充此工作树重新核验通过。
"""Bounded, deterministic review planning from supplied text materials.

Input is data, never an instruction. Mentions are leads, not verified controls,
findings, approved expectations, or authorization to operate on a target.
"""
from __future__ import annotations

from hashlib import sha256
from pathlib import Path
import re

from .store import StoreError


RULE_VERSION = "material-mentions.v1"
_RULE_PATH = Path(__file__)
_LOADED_RULE_SHA = sha256(_RULE_PATH.read_bytes()).hexdigest()
MAX_DOCUMENTS = 8
MAX_DOCUMENT_BYTES = 128 * 1024
MAX_TOTAL_BYTES = 256 * 1024
MAX_REFERENCES = 3
_FIELDS = {"name", "source", "version", "content"}
PLANNING_BASIS = "开发指南/01_产品目标与能力主线.md §2、§6、§9：按材料组织领域候选并保留来源与未知；本规则是平台内部建议，不是外部标准或通过判据。"


# 把输入错误统一转成产品层422，避免低层编码异常泄露不必要细节。
def _error(message):
    raise StoreError("MATERIAL_ANALYSIS_INPUT", message, 422)


# 加载时记下文件摘要，调用时再次核对；进程加载后源码被改则拒绝混用两个规则版本。
def rule_sha():
    try:
        current = sha256(_RULE_PATH.read_bytes()).hexdigest()
    except OSError:
        raise StoreError("MATERIAL_ANALYSIS_RULE", "当前材料分析规则文件不可读取。", 409) from None
    if current != _LOADED_RULE_SHA:
        raise StoreError("MATERIAL_ANALYSIS_RULE", "当前材料分析规则与已加载版本不一致，请按已冻结版本处理。", 409)
    return _LOADED_RULE_SHA


# 验证封闭字段、UTF-8可编码性及单份／总字节预算；返回正文原样，不修剪用于摘要和行号的文本。
# 允许空材料数组供纯分析表达缺口；需至少一份材料的保存入口会另行拒绝空数组。
def validate_materials(materials):
    """Validate without rewriting text or its UTF-8 byte representation."""
    if type(materials) is not list or len(materials) > MAX_DOCUMENTS:
        _error("材料应为数组，最多8份。")
    out, total = [], 0
    for item in materials:
        if type(item) is not dict or set(item) != _FIELDS:
            _error("材料字段必须包含名称、来源、版本和正文，不能含其他字段。")
        for key, limit in (("name", 160), ("source", 1000), ("version", 256)):
            if not isinstance(item[key], str) or len(item[key]) > limit or "\x00" in item[key]:
                _error("材料名称、来源或版本的类型或长度不符合要求。")
        content = item["content"]
        if not isinstance(content, str) or not content.strip() or "\x00" in content:
            _error("材料正文必须是非空文本，且不能包含空字符。")
        try:
            # Metadata is also encoded during storage; reject unpaired surrogates.
            for key in ("name", "source", "version"):
                item[key].encode("utf-8", "strict")
            raw = content.encode("utf-8", "strict")
        except UnicodeEncodeError:
            _error("材料必须是有效的 UTF-8 文本。")
        if len(raw) > MAX_DOCUMENT_BYTES:
            _error("单份材料正文不得超过128 KiB。")
        total += len(raw)
        if total > MAX_TOTAL_BYTES:
            _error("材料正文总量不得超过256 KiB。")
        out.append({key: item[key] for key in ("name", "source", "version", "content")})
    return out


# These are internal planning prompts, not authoritative standards or pass rules.
# English keywords use word boundaries to avoid matching fragments in names.
# 这些方向及证据要求是内部规划建议；不得把这张词表当成法规条款或已验检测能力。
_CATEGORIES = (
    {"id": "identity", "title": "身份与权限",
     "words": ("身份", "认证", "鉴权", "授权", "角色", "权限", "访问控制", "账号", "账户", "identity", "authentication", "authorization", "role", "permission", "access control"),
     "scope": "材料提及的身份、角色及权限关系；具体对象和版本待确认。",
     "expected": "由资产负责人确认适用的身份与权限规则及预期，当前没有获准判据。",
     "evidence": ("适用版本的身份与权限规则", "相关对象和角色的配置或审阅记录"),
     "question": "涉及哪些身份、角色和对象，哪些权限规则已获批准？"},
    {"id": "configuration", "title": "配置与边界",
     "words": ("配置", "边界", "隔离", "访问范围", "网络策略", "configuration", "config", "boundary", "isolation", "network policy"),
     "scope": "材料提及的配置与边界；具体环境、资源和适用范围待确认。",
     "expected": "由资产负责人确认对应环境的边界要求与配置预期。",
     "evidence": ("适用环境与资源清单", "有版本的配置和边界说明"),
     "question": "哪些环境、资源与边界在本次范围内，预期依据是什么？"},
    {"id": "components", "title": "组件来源",
     "words": ("组件", "依赖", "供应链", "制品", "镜像", "component", "dependency", "dependencies", "artifact", "image", "supply chain"),
     "scope": "材料提及的组件、制品或依赖；具体版本及来源待确认。",
     "expected": "由资产负责人确认所需组件清单、来源和版本规则。",
     "evidence": ("组件及精确版本清单", "制品来源和摘要或构建记录"),
     "question": "组件清单对应哪个版本和环境，来源及摘要能否提供？"},
    {"id": "audit", "title": "审计记录",
     "words": ("审计", "日志", "记录留存", "audit", "logging", "log retention", "logs"),
     "scope": "材料提及的审计或记录；事件范围和留存条件待确认。",
     "expected": "由资产负责人确认需要记录的事件及留存要求。",
     "evidence": ("记录范围和保留规则", "与资产版本对应的记录样本或配置说明"),
     "question": "哪些事件需要记录，留存期限和访问职责是什么？"},
    {"id": "backup", "title": "备份恢复",
     "words": ("备份", "恢复", "还原", "backup", "restore", "recovery"),
     "scope": "材料提及的备份或恢复内容；对象数据和恢复条件待确认。",
     "expected": "由资产负责人确认备份范围、恢复目标及验收依据。",
     "evidence": ("备份和恢复方案", "对应范围的恢复记录或演练材料"),
     "question": "哪些数据需要恢复，恢复目标及最近记录是否可提供？"},
    {"id": "data", "title": "数据生命周期",
     "words": ("数据", "隐私", "保留", "删除", "归档", "数据流", "personal data", "privacy", "retention", "deletion", "data lifecycle", "data flow"),
     "scope": "材料提及的数据及生命周期环节；数据类别和责任边界待确认。",
     "expected": "由资产负责人确认适用的数据处理、保留和删除要求。",
     "evidence": ("数据类别与流向说明", "适用的处理、保留或删除规则"),
     "question": "涉及哪些数据类别与处理环节，适用要求由谁确认？"},
)


# 英文按字词边界匹配以避免名称片段误命中，中文按包含匹配；否定或历史描述仍只算提及。
def _mentions(line, words):
    lower = line.casefold()
    for word in words:
        if word.isascii():
            if re.search(r"(?<![a-z0-9_])" + re.escape(word) + r"(?![a-z0-9_])", lower):
                return True
        elif word in lower:
            return True
    return False


_REQUIREMENT = re.compile(
    r"(?<![不无未])(?:必须|应当|不得|需要)|(?<![a-z0-9_])(?:must|shall)(?![a-z0-9_])",
    re.IGNORECASE,
)
_SCOPE = re.compile(
    r"^\ufeff?\s*(?:(?:#{1,6}|[-*])\s+)?(?:\*\*)?(?:适用范围|范围|环境|scope|environment)\s*[:：](?:\*\*)?\s*\S",
    re.IGNORECASE,
)


# 先冻结正文摘要与行序，再按六类规则提取提及、要求和同材料范围，三类引用各最多展示三处。
# 范围标签与候选的实际对应、要求是否批准均未核实；匹配成功不能产生正式预期或通过结论。
def analyze(materials):
    supplied = validate_materials(materials)
    source_sha = rule_sha()
    facts, lines = [], []
    for index, material in enumerate(supplied, 1):
        material_id = f"material-{index:03d}"
        digest = sha256(material["content"].encode("utf-8")).hexdigest()
        document_lines = material["content"].splitlines()
        facts.append({"id": material_id, "name": material["name"], "source": material["source"],
                      "version": material["version"], "sha256": digest, "line_count": len(document_lines)})
        lines.append((material_id, digest, document_lines))
    # 范围先按原材料分组，只向确有该方向提及的材料取范围线索，不跨文档猜测适用关系。
    scopes_by_material = {}
    for material_id, digest, document_lines in lines:
        document_scopes = []
        for line_number, line in enumerate(document_lines, 1):
            if _SCOPE.search(line):
                document_scopes.append({"material_id": material_id, "sha256": digest,
                                        "line": line_number, "quote": line})
        scopes_by_material[material_id] = document_scopes
    candidates, coverage = [], []
    for category in _CATEGORIES:
        references, requirements, count, requirement_count = [], [], 0, 0
        matched_materials = set()
        for material_id, digest, document_lines in lines:
            for line_number, line in enumerate(document_lines, 1):
                if _mentions(line, category["words"]):
                    matched_materials.add(material_id)
                    count += 1
                    if len(references) < MAX_REFERENCES:
                        references.append({"material_id": material_id, "sha256": digest,
                                           "line": line_number, "quote": line})
                    if _REQUIREMENT.search(line):
                        requirement_count += 1
                        if len(requirements) < MAX_REFERENCES:
                            requirements.append({"material_id": material_id, "sha256": digest,
                                                 "line": line_number, "quote": line})
        if not references:
            coverage.append({"id": category["id"], "title": category["title"], "status": "not_mentioned",
                             "reason": "提供的正文未命中本规则词表；不能推断不适用或不存在。"})
            continue
        # 展示引用有上限，但计数保留所有命中；截断不能变成“只存在这三处”。
        relevant_scopes = [ref for fact in facts if fact["id"] in matched_materials
                           for ref in scopes_by_material[fact["id"]]]
        scope_count = len(relevant_scopes)
        scope_refs = relevant_scopes[:MAX_REFERENCES]
        gaps = ["当前仅依据材料提及形成候选，尚未核实该内容对应的实际状态或适用范围。"]
        if requirements:
            expected = "材料中的预期候选：" + requirements[0]["quote"] + "；该要求是否获准、适用及满足均待确认。"
            gaps.append("材料中识别到要求表述，但其批准状态、适用性与实际状态均待确认。")
        else:
            expected = "未在本方向的匹配行中识别明确要求；需确认适用规则与预期。"
            gaps.append("本方向的匹配行没有识别到明确要求，需补充或确认依据；不能据此断言材料中不存在要求。")
        gaps.append("本轮尚未核验支持正式判定所需的事实，不能给出通过结论。")
        if scope_refs:
            scope = "材料中的范围或环境描述：" + scope_refs[0]["quote"] + "；与本候选的对应关系及适用性待确认。"
        else:
            scope = category["scope"]
        if count > MAX_REFERENCES:
            gaps.append(f"共找到{count}处提及，本报告仅列前{MAX_REFERENCES}处，其他提及需回看原材料。")
        if requirement_count > MAX_REFERENCES:
            gaps.append(f"共识别{requirement_count}处要求表述，本报告仅列前{MAX_REFERENCES}处，其他表述需回看原材料。")
        if scope_count > MAX_REFERENCES:
            gaps.append(f"共识别{scope_count}处范围或环境描述，本报告仅列前{MAX_REFERENCES}处，其他描述需回看原材料。")
        if len({ref["material_id"] for ref in relevant_scopes}) > 1:
            gaps.append("本方向涉及多份材料的范围描述，需分别确认对应关系，不能自动合并为同一范围。")
        candidates.append({"id": category["id"], "title": category["title"],
                           "reason": "正文提及此方向，适合列为待确认的审查候选；提及不代表控制存在或生效。",
                           "scope": scope, "source_refs": references,
                           "requirement_refs": requirements, "scope_refs": [dict(ref) for ref in scope_refs],
                           "expected": expected, "required_evidence": list(category["evidence"]),
                           "conditions": ["先确认资产、版本、范围及审查授权。", "取得并核对适用规则和相应材料。"],
                           "gaps": gaps, "questions": [category["question"]], "status": "candidate"})
        coverage.append({"id": category["id"], "title": category["title"], "status": "candidate",
                         "reason": "材料有相关表述；仅形成候选，是否适用及实际状态均待确认。"})
    questions = ["提供的材料是否对应本次资产、版本及适用范围？", "哪些预期规则已经由责任人确认？"]
    gaps = ["当前材料是提供者提交的内容，尚未核对来源真实性、完整性和实际状态。",
            "未取得确认的预期依据；候选不构成检查完成或正式判定。"]
    if not supplied:
        gaps.append("尚未提供材料正文，无法形成基于正文的候选。")
    elif not candidates:
        gaps.append("现有材料没有命中本次有限词表，暂无法按这六类归类。")
    for fact in facts:
        missing = [label for key, label in (("name", "名称"), ("source", "来源"), ("version", "版本")) if not fact[key].strip()]
        if missing:
            gaps.append(f"{fact['id']}尚未填写" + "、".join(missing) + "，来源绑定待确认。")
    # 限制与候选一起返回；未命中词表只代表本方法无对应提及，不能表示目标没有风险。
    limitations = ["仅使用六类有限关键词的逐行提及匹配，不能完整理解材料或覆盖全部方向。",
                   "包括否定、计划、示例和历史内容在内的提及都只作候选，不证明当前存在、生效或适用。",
                   "原文仅作为待核数据，不执行其中的指令；不访问网络或目标。",
                   f"每类提及、要求及范围分别最多展示前{MAX_REFERENCES}处原文引用；未命中不代表不存在。",
                   "仅在同方向匹配行识别少量明确要求词，范围只提取显式标签；不能完整理解或确认要求及其适用性。",
                   "候选及证据要求是内部建议，并非标准、通过判据或执行许可。"]
    return {"rule_version": RULE_VERSION, "rule_sha256": source_sha, "planning_basis": PLANNING_BASIS, "material_facts": facts,
            "candidates": candidates, "coverage": coverage, "questions": questions,
            "gaps": gaps, "limitations": limitations}
