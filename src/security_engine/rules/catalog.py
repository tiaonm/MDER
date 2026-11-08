# 数据型规则与API模型目录：只解析获准的封闭字段，不从项目材料装入可执行模型。
"""Closed data-only catalogue. Project files cannot supply executable models."""
from dataclasses import dataclass
import re
from engine_protocol.rules import closed, require, digest


@dataclass(frozen=True)
class Catalogue:
    rules: tuple
    models: tuple
    rule_sha: str
    model_sha: str

    # 核规则／模型字段集合、唯一ID、角色、条件、参数和引用范围，保存完整目录摘要。
    @classmethod
    def parse(cls, rules, models):
        closed(rules, ('schema', 'id', 'version', 'license', 'rules'))
        closed(models, ('schema', 'id', 'version', 'license', 'models'))
        require(rules['schema'] == 'se.rule_pack/1' and models['schema'] == 'se.function_model_pack/1', 'RULE_PACK_SCHEMA')
        require(type(rules['rules']) is list and 1 <= len(rules['rules']) <= 100, 'RULE_PACK_COUNT')
        require(type(models['models']) is list and 1 <= len(models['models']) <= 500, 'MODEL_PACK_COUNT')
        ids = set()
        for rule in rules['rules']:
            closed(rule, ('id', 'cwe', 'title', 'severity', 'reason', 'repair', 'languages', 'references'))
            require(rule['id'] not in ids and rule['severity'] in ('high', 'medium', 'low'), 'RULE_ID')
            require(set(rule['languages']) <= {'python', 'javascript'} and rule['languages'], 'RULE_LANGUAGES')
            require(all(type(rule[k]) is str and 0 < len(rule[k]) <= 4000 for k in ('id', 'cwe', 'title', 'reason', 'repair')), 'RULE_TEXT')
            require(re.fullmatch(r'native\.[a-z]+', rule['id']) and re.fullmatch(r'CWE-[0-9]+', rule['cwe']), 'RULE_ID_FORMAT')
            require(type(rule['references']) is list and 1 <= len(rule['references']) <= 20 and all(type(x) is str and x.startswith('https://') and len(x) <= 1000 for x in rule['references']), 'RULE_REFERENCES')
            ids.add(rule['id'])
        model_ids = set()
        for model in models['models']:
            closed(model, ('id', 'language', 'targets', 'match', 'role', 'rule', 'argument', 'keywords',
                           'condition', 'returns_from', 'returns_type', 'returns_class', 'sanitizes', 'references'))
            require(model['id'] not in model_ids and model['language'] in ('python', 'javascript'), 'MODEL_ID')
            require(model['role'] in ('source', 'sink', 'flow', 'constructor', 'sanitize', 'route', 'structural', 'opaque', 'callback', 'intrinsic'), 'MODEL_ROLE')
            require(model['match'] in ('exact', 'prefix') and type(model['targets']) is list and 1 <= len(model['targets']) <= 30, 'MODEL_TARGETS')
            require(model['rule'] is None or model['rule'] in ids, 'MODEL_RULE')
            require(model['condition'] in ('always', 'shell_true', 'weak_digest', 'query_text', 'html_context', 'code_arguments', 'nosql_filter', 'autoescape_disabled', 'autoescape_configure', 'node_module_context'), 'MODEL_CONDITION')
            require(type(model['argument']) is int and 0 <= model['argument'] < 128, 'MODEL_ARGUMENT')
            require(all(type(i) is int and 0 <= i < 128 for i in model['returns_from']), 'MODEL_RETURN_ARGUMENTS')
            require(type(model['returns_from']) is list and len(model['returns_from']) <= 128, 'MODEL_RETURN_COUNT')
            require(all(type(x) is str and 0 < len(x) <= 200 for x in model['targets']), 'MODEL_TARGET_TEXT')
            require(type(model['keywords']) is list and len(model['keywords']) <= 20 and all(type(x) is str and x.isidentifier() for x in model['keywords']), 'MODEL_KEYWORDS')
            require(type(model['returns_type']) is str and (model['returns_class'] is None or type(model['returns_class']) is str and len(model['returns_class']) <= 200), 'MODEL_RETURN_TYPE')
            require(type(model['sanitizes']) is list and all(x in {r['cwe'] for r in rules['rules']} for x in model['sanitizes']), 'MODEL_SANITIZES')
            require(type(model['references']) is list and all(type(x) is str and x.startswith('https://') and len(x) <= 1000 for x in model['references']), 'MODEL_REFERENCES')
            model_ids.add(model['id'])
        return cls(tuple(rules['rules']), tuple(models['models']), digest(rules), digest(models))

    # 按语言、角色及精确／前缀目标匹配；精确优先且必须唯一，歧义不随意选首项。
    def resolve(self, language, target, *, roles=None):
        values = [m for m in self.models if m['language'] == language and
                  (roles is None or m['role'] in roles) and any(target == t or
                   m['match'] == 'prefix' and target.startswith(t + '.') for t in m['targets'])]
        exact = [m for m in values if target in m['targets']]
        values = exact or values
        return values[0] if len(values) == 1 else None
