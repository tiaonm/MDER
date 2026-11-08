# 语义模型只有中性数据／效果，不能携带可执行回调；使用必须命中当前M许可的准确revision。
"""Closed private neutral model/effect values. No executable models or publishing."""

from dataclasses import dataclass
from .ir import SemanticError
from .domain import Value


# 保证声明需指定用途及要求的参数／类型，不能因函数名字像清洗器就默认所有用途安全。
@dataclass(frozen=True)
class Guarantee:
    purpose: str
    required_argument: int
    required_type: str


# 显式参数字段写入及值来源，must_overwrite与可能写入分开，供抽象状态更新使用。
@dataclass(frozen=True)
class WriteEffect:
    argument: int
    field: str | None
    value_from: tuple[int, ...]
    must_overwrite: bool = False


# 不可变API模型带语言、适用条件与许可来源，异常和正常返回语义分别表达。
@dataclass(frozen=True)
class Model:
    target: str
    revision: str
    language: str
    applicability: str
    license_ref: str
    returns_from: tuple[int, ...] = ()
    writes: tuple[WriteEffect, ...] = ()
    guarantees: tuple[Guarantee, ...] = ()
    may_throw: bool = False
    unknown_effect: bool = False
    returns_normally: bool = True

    # 核完整身份、支持语言、参数索引及效果数量；未知字段效果不动态解释成代码。
    def __post_init__(self):
        if not all(type(x) is str and x for x in
                   (self.target, self.revision, self.language, self.applicability, self.license_ref)):
            raise SemanticError("model_identity_incomplete")
        if self.language not in ("python", "javascript"):
            raise SemanticError("model_language")
        if len(self.returns_from) > 128 or len(self.writes) > 32 or len(self.guarantees) > 32:
            raise SemanticError("model_population")
        if any(type(i) is not int or not 0 <= i < 128 for i in self.returns_from):
            raise SemanticError("model_argument")
        if any(type(x) is not WriteEffect or type(x.argument) is not int or not 0 <= x.argument < 128 or
               any(type(i) is not int or not 0 <= i < 128 for i in x.value_from) or
               (x.field is not None and (type(x.field) is not str or len(x.field) > 512))
               for x in self.writes):
            raise SemanticError("model_effect")
        if any(type(x) is not Guarantee or not x.purpose or not x.required_type or
               type(x.required_argument) is not int or not 0 <= x.required_argument < 128
               for x in self.guarantees):
            raise SemanticError("model_guarantee")


# 批准与撤回revision分开；曾批准不覆盖当前已撤回状态。
@dataclass(frozen=True)
class ModelPermit:
    approved_revisions: frozenset[str]
    withdrawn_revisions: frozenset[str] = frozenset()


# 模型注册与词法外部符号绑定分开，同名源码变量不能直接获得模型身份。
@dataclass(frozen=True)
class Registry:
    models: tuple[Model, ...] = ()
    permit: ModelPermit = ModelPermit(frozenset())
    # Exact M-provided lexical external-symbol binding. A source spelling does
    # not grant this identity, and a local shadow never consults this list.
    external_bindings: tuple[tuple[str, str, str], ...] = ()

    # 目标唯一、revision仍获准且未撤回，外部绑定无歧义并指向真实登记模型才接受。
    def __post_init__(self):
        if type(self.permit) is not ModelPermit or len({m.target for m in self.models}) != len(self.models):
            raise SemanticError("model_registry_invalid")
        for model in self.models:
            if type(model) is not Model or model.revision not in self.permit.approved_revisions or model.revision in self.permit.withdrawn_revisions:
                raise SemanticError("model_not_currently_permitted")
        if len({(s, n) for s, n, _ in self.external_bindings}) != len(self.external_bindings):
            raise SemanticError("model_symbol_ambiguous")
        if any(target not in {m.target for m in self.models} for _, _, target in self.external_bindings):
            raise SemanticError("model_symbol_target_missing")

    # 目标与语言必须唯一匹配，无匹配返回None，不换语言或模糊匹配名称。
    def get(self, target, language):
        matches = [m for m in self.models if m.target == target and m.language == language]
        return matches[0] if len(matches) == 1 else None

    # 只把明确(scope,name)外部绑定转成函数值，局部遮蔽不应向此表借身份。
    def external(self, scope, name):
        targets = [t for s, n, t in self.external_bindings if s == scope and n == name]
        return Value(functions=frozenset(targets), types=frozenset(("function",))) if targets else None

    # 稳定排序列出使用的准确版本，便于制品身份核对，不表示这些模型已经独立验收。
    @property
    def revisions(self):
        return tuple(sorted(m.revision for m in self.models))
