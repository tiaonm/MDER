# 具名进程／摘要包按活动资料选择，历史基线和SQL复制品必须逐字节一致。
"""Opt-in D41 package. Reading bytes is not syntax validation or execution."""
from pathlib import Path
from ..local_projects import ordinary, read_json
from . import contracts as c, rule_pack, sql_rule_pack
from . import process_crypto_pins as pins

ID='python-process-crypto/0.1.0-rc1'
SHA256=pins.PACK_SHA256
PLAN_PATH='规划/冻结计划/D41_process_crypto_revision_v1.json'
PLAN_SHA256='2b3397f5f99fcb23da66c9f7fe333ef192b0257850c812339702b4d71c24efee'
BINDING_PATH='规划/冻结计划/D44_capacity_process_crypto_artifact_binding_v1.json'
BINDING_SHA256=pins.BINDING_SHA256
DATASETS=tuple(pins.DATASET_PINS)
CONFIGS={
    'python-process-crypto-models-v1':['rules.json'],
    'owasp-python-process-crypto-eight-v1':['rules.json','baseline.json'],
    'python-process-crypto-sql-compat-v1':['rules.json','sql.json'],
    'python-process-crypto-regression-v1':['rules.json','sql.json','baseline.json'],
}
NEW_IDS=['PY.PROCESS.SHELL-ARGV-002','PY.PROCESS.MODELED-FLOW-003','PY.CRYPTO.HASHLIB-NEW-002']

def folder(root):return ordinary(Path(root)/'rules'/ID)

# 固定manifest及13规则集合，并核全部配置／参考原件与旧包副本，不把模型编写当验收。
def load(root):
    base=folder(root);raw=ordinary(base/'manifest.json').read_bytes()
    if len(raw)>128*1024 or c.digest(raw)!=SHA256:raise ValueError('PROCESS_CRYPTO_MANIFEST_CHANGED')
    value=read_json(base/'manifest.json')
    if (value.get('schema')!='security-rule-pack/v3' or value.get('id')!=ID or value.get('default') is not False
            or value.get('engine_version')!='1.179.0' or value.get('new_rule_ids')!=NEW_IDS
            or len(value.get('rules',[]))!=13
            or [x['path'] for x in value['files']]!=['rules.json','sql.json','baseline.json']):
        raise ValueError('PROCESS_CRYPTO_PACK_IDENTITY')
    for row in value['files']+value['reference_files']:
        p=ordinary(base/c.relative_path(row['path']));data=p.read_bytes()
        if len(data)!=row['bytes'] or c.digest(data)!=row['sha256']:raise ValueError('PROCESS_CRYPTO_FILE_CHANGED')
    rule_pack.load(root);sql_rule_pack.load(root)
    if ((base/'sql.json').read_bytes()!=(sql_rule_pack.folder(root)/'rules.json').read_bytes()
            or (base/'baseline.json').read_bytes()!=(sql_rule_pack.folder(root)/'baseline.json').read_bytes()):
        raise ValueError('PROCESS_CRYPTO_LEGACY_COPY_CHANGED')
    return value

# 父计划、父绑定及适配／资料／模型／容量文件逐项核原摘要，检查不是运行授权。
def binding(root):
    root=Path(root);p=ordinary(root/BINDING_PATH);raw=p.read_bytes()
    if c.digest(raw)!=BINDING_SHA256:raise ValueError('PROCESS_CRYPTO_BINDING_CHANGED')
    value=read_json(p)
    if (value.get('schema')!='d44-capacity-process-crypto-artifact-binding/v1'
            or value['parent_plan']!={'path':PLAN_PATH,'sha256':PLAN_SHA256}
            or c.digest(ordinary(root/PLAN_PATH).read_bytes())!=PLAN_SHA256
            or value['rule_pack']['sha256']!=SHA256 or value['execution_authorized'] is not False):
        raise ValueError('PROCESS_CRYPTO_PLAN_BINDING')
    parent={'path':'规划/冻结计划/D42_process_crypto_artifact_binding_v1.json',
            'sha256':'8fc3e372ffa0afff8ce987f51b240a0afe7d02e8e9dfd287eaa638b802857663'}
    if (value.get('parent_artifact_binding')!=parent
            or c.digest(ordinary(root/parent['path']).read_bytes())!=parent['sha256']):
        raise ValueError('PROCESS_CRYPTO_PARENT_BINDING')
    for row in value['adapter_files']+value['datasets']+value['model_files']+value['capacity_files']:
        p=ordinary(root/c.relative_path(row['path']));data=p.read_bytes()
        if len(data)!=row['bytes'] or c.digest(data)!=row['sha256']:raise ValueError('PROCESS_CRYPTO_BOUND_FILE_CHANGED')
    return value

# 只报告制品绑定就绪，acceptance与execution_enabled不因ready变成已验或已执行。
def inspect(root):
    try:
        value=load(root);binding(root)
        return {'id':ID,'sha256':SHA256,'default':False,'ready':True,'binding_sha256':BINDING_SHA256,
                'rules':value['rules'],'acceptance':'not_executed','execution_enabled':False,
                'validation':'实际字节已冻结；新语法、24模型及接线未执行验收。选择不运行，提交需另行明确确认。'}
    except (OSError,ValueError,KeyError,TypeError):
        return {'id':ID,'sha256':SHA256,'default':False,'ready':False,'binding_sha256':BINDING_SHA256,
                'rules':[],'acceptance':'not_executed','execution_enabled':False,
                'validation':'新包/模型/适配绑定无法核实；不回退旧包或改用其他引擎。'}
