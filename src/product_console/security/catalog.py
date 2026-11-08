# 能力登记与适用性候选是纯描述；注册成功不等于适配器已验收或本次已就绪。
"""Explicit engine registration and pure project applicability matching."""
from copy import deepcopy
import re
from .contracts import EngineDescriptor, fail


# 显式登记descriptor、匹配器及可选适配器；不按工具名自动发现或调用外部程序。
class EngineRegistry:
    # 每个注册表独立持有条目，避免跨实例污染能力目录。
    def __init__(self):
        self._entries = {}

    # 元数据必填且ID唯一；已有适配器必须使用同descriptor并实现inspect／prepare／parse接口。
    def register(self, descriptor, matcher, adapter=None):
        if (not isinstance(descriptor, EngineDescriptor) or type(descriptor.id) is not str or not callable(matcher)
                or descriptor.id in self._entries):
            raise ValueError("ENGINE_REGISTRATION_INVALID")
        if (not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", descriptor.id)
                or any(type(getattr(descriptor, name)) is not str or not getattr(descriptor, name)
                       for name in ("method", "name", "version", "adapter_version", "output_schema"))):
            raise ValueError("ENGINE_METADATA_INVALID")
        if adapter is not None and (adapter.descriptor != descriptor
                                   or not all(callable(getattr(adapter, name, None)) for name in ("inspect", "prepare", "parse"))):
            raise ValueError("ENGINE_DESCRIPTOR_MISMATCH")
        self._entries[descriptor.id] = (descriptor, matcher, adapter)

    # 未知引擎直接拒绝，不为求结果静默换工具。
    def get(self, identifier):
        if identifier not in self._entries:
            fail("ENGINE_UNKNOWN", "未登记此引擎，没有改用其他工具。")
        return self._entries[identifier]

    # 目录状态只表示登记与适配器存在，默认仍未验收／未核本次可用性。
    def describe(self):
        return [{**descriptor.public(), "registered": True,
                 "adapter_implemented": adapter is not None, "acceptance": "未验收",
                 "availability": "未核对", "execution_enabled": False}
                for descriptor, _, adapter in self._entries.values()]

    # 匹配器接深拷贝画像，返回值必须满足封闭字段和数量上限；适用不自动授予ready。
    def candidates(self, inventory):
        result = []
        for descriptor, matcher, adapter in self._entries.values():
            match = matcher(deepcopy(inventory))
            if type(match) is not dict or set(match) != {"applicable", "reason", "sources", "conditions", "gaps"} or type(match["applicable"]) is not bool:
                raise ValueError("ENGINE_MATCHER_CONTRACT")
            if (type(match["reason"]) is not str or len(match["reason"]) > 2000
                    or type(match["sources"]) is not list or len(match["sources"]) > 100
                    or any(type(match[name]) is not list or len(match[name]) > 20
                           or any(type(value) is not str or len(value) > 2000 for value in match[name])
                           for name in ("conditions", "gaps"))):
                raise ValueError("ENGINE_MATCHER_FIELDS")
            result.append({**descriptor.public(), **match, "registered": True,
                           "adapter_implemented": adapter is not None, "acceptance": "未验收",
                           "availability": "未就绪", "ready": False,
                           "blocked_reasons": (["该引擎适配器尚未接入。"] if adapter is None else
                                               ["运行服务、制品身份和本次条件尚未验收。"]),
                           "expected": "仅按实际方法范围报告观察、来源和缺口；不证明项目整体安全。"})
        return result


# 文件名候选只能提出依赖公告方法；范围版本不能作为实际部署精确版本。
def _sca(inventory):
    sources = inventory["dependency_files"]
    return {"applicable": bool(sources),
            "reason": "发现首批支持的依赖文件候选。" if sources else "没有发现requirements.txt或package-lock.json。",
            "sources": sources,
            "conditions": ["需要可解析的精确组件版本及公告来源；范围版本不能推作实际安装版本。"],
            "gaps": ["尚未由OSV解析、匹配公告或核对实际部署组件。"]}


# Python／JS文件使有限静态方法可被提议，不证明框架适用或跨函数分析完整。
def _sast(inventory):
    sources = [row for row in inventory["languages"] if row["id"] in {"python", "javascript"}]
    return {"applicable": bool(sources),
            "reason": "文件清单含首批语言源码，可提出静态检查候选。" if sources else "没有识别到首批Python/JavaScript源码。",
            "sources": [ref for row in sources for ref in row["sources"]][:20],
            "conditions": ["需要具名规则包、工具制品及语言/框架适用性确认。"],
            "gaps": ["首包8项规则代码已编写、实际引擎验收待用户执行；CE不代表跨函数/跨文件完整分析。"]}


# 构造三个具名能力适配器，仅做注册；具体版本、运行与证据准入仍由各入口负责。
def default_registry():
    from .adapters.osv import DESCRIPTOR, OSVAdapter
    registry = EngineRegistry()
    registry.register(DESCRIPTOR, _sca, OSVAdapter())
    from .adapters.semgrep import DESCRIPTOR as SAST_DESCRIPTOR, SemgrepAdapter
    registry.register(SAST_DESCRIPTOR, _sast, SemgrepAdapter())
    from .native_adapter import DESCRIPTOR as NATIVE_DESCRIPTOR, NativeAdapter
    # 原生方法复用语言线索，但保留可达性、反射和未解析上下文缺口。
    def native_match(inventory):
        match = _sast(inventory)
        return {**match, 'reason': '依据源码语言选择固定原生规则与函数模型；具体条件见独立原生计划。' if match['applicable'] else match['reason'],
                'gaps': ['仅固定API/数据关系模型；运行到达性、反射、未解析文件和不完整摘要保留缺口。']}
    registry.register(NATIVE_DESCRIPTOR, native_match, NativeAdapter())
    return registry
