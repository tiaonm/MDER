# 独立候选SQL包的资料绑定，不因字节一致推定执行授权或准确性。
"""Independent candidate package; byte checks are not engine validation."""
from pathlib import Path
from ..local_projects import ordinary, read_json
from . import contracts as c, rule_pack

ID = 'python-sql-flow/0.1.0-rc1'
SHA256 = '158e2e70b4f58ef74fc41f0ce7dfad81b05676786b8cd5ecc458b9a3972a3ea6'
PLAN_SHA256 = '9290d9a882e748407277e1acfe037ed721556d093a65a8df81976c3cb8fa25eb'
BINDING_PATH = '规划/冻结计划/D36_sql_artifact_binding_v1.json'
# Binding itself is pinned separately after artifact authoring, never self-hashed.
BINDING_SHA256 = '025e75fcaec50e19f85cbafc47809f68d2a64b2ca5db94bf93b06174be558cfb'
DATASETS = ('python-sql-four-v1', 'python-sql-regression-v1', 'python-sql-models-v1')


def folder(root):
    return ordinary(Path(root) / 'rules/python-sql-flow/0.1.0-rc1')


# 核新规则集合、配置及参考原件，同时保留旧基础包独立身份。
def load(root):
    base = folder(root)
    raw = ordinary(base / 'manifest.json').read_bytes()
    if len(raw) > 128 * 1024 or c.digest(raw) != SHA256:
        raise ValueError('SQL_RULE_PACK_MANIFEST_CHANGED')
    value = read_json(base / 'manifest.json')
    if (value['id'] != ID or value['schema'] != 'security-rule-pack/v2'
            or value['engine_version'] != '1.179.0' or value['default'] is not False
            or value['new_rule_ids'] != ['PY.SQL.REQUEST-TO-EXEC-002', 'PY.SQL.MODELED-FLOW-003']):
        raise ValueError('SQL_RULE_PACK_IDENTITY')
    if [x['path'] for x in value['files']] != ['baseline.json', 'rules.json']:
        raise ValueError('SQL_RULE_PACK_CONFIGS')
    for item in value['files'] + value['reference_files']:
        path = ordinary(base / c.relative_path(item['path']))
        data = path.read_bytes()
        if len(data) != item['bytes'] or c.digest(data) != item['sha256']:
            raise ValueError('SQL_RULE_PACK_FILE_CHANGED')
    rule_pack.load(root)  # Legacy identity still independently authoritative.
    return value


# 分别核外部绑定文件与父计划摘要，执行授权必须仍为False，不用自摘要循环证明。
def binding(root):
    path = ordinary(Path(root) / BINDING_PATH)
    if c.digest(path.read_bytes()) != BINDING_SHA256:
        raise ValueError('SQL_ARTIFACT_BINDING_CHANGED')
    value = read_json(path)
    plan = ordinary(Path(root) / value['parent_plan']['path'])
    if (c.digest(plan.read_bytes()) != PLAN_SHA256 or value['parent_plan']['sha256'] != PLAN_SHA256
            or value['rule_pack']['sha256'] != SHA256 or value['execution_authorized'] is not False):
        raise ValueError('SQL_PLAN_BINDING_CHANGED')
    return value


# 读取绑定及制品是否齐备，不运行语法验收，失败不回退旧规则求通过。
def inspect(root):
    try:
        value = load(root)
        binding(root)
        return {'id': ID, 'sha256': SHA256, 'ready': True, 'rules': value['rules'],
                'default': False, 'binding_sha256': BINDING_SHA256,
                'validation': '制品字节已冻结；规则语法、模型与接线未运行验收，必须另行明确确认。'}
    except (OSError, ValueError, KeyError, TypeError):
        return {'id': ID, 'sha256': SHA256, 'ready': False, 'rules': [], 'default': False,
                'validation': '候选包或计划绑定缺失/变更；没有回退至旧规则。'}
