# 读取原生组合安装与准入资料，不自动安装、拉取镜像或启动Docker。
"""Local, immutable native rule-stage installation. Never installs or starts Docker."""
from pathlib import Path
import json
from . import contracts as c
from ..local_projects import ordinary

IMAGE = 'sha256:33ea05663a0b1918b4dbcd22bb62c353217928a5a8e8535f9bc6b72189926c30'
PACK = 'native-source/0.2.0-rc1'
PROFILE = 'security-native-static-linux/v1'
ADAPTER = 'native-source-adapter/0.2.0-rc1'
VERSIONS = {
    # 新包身份与既有分析阶段分开登记，不借旧包名称伪装新模型。
    'e-development-mechanisms/0.1.0-rc1': ('native-i2-adapter/0.1.0-rc1', '0.2.0-rc1'),
    'e-development-mechanisms/0.2.0-rc1': ('native-i3-adapter/0.1.0-rc1', '0.2.0-rc1'),
    # E0013只增加显式工程包，不迁移默认已验安装或旧任务。
    'e-development-mechanisms/0.2.1-rc1': ('native-i3-adapter/0.1.0-rc1', '0.2.0-rc1'),
    # 查询/命令修订包只复用已有wire阶段；准确候选仍须核自己的父件和E增量摘要。
    'e-development-mechanisms/0.2.2-rc1': ('native-i3-adapter/0.1.0-rc1', '0.2.0-rc1'),
    # 新求值修订仍是显式工程候选；此映射不代替准确增量摘要或生产准入。
    'e-development-mechanisms/0.2.3-rc1': ('native-i3-adapter/0.1.0-rc1', '0.2.0-rc1'),
    # 入口/跨文件另版仍必须由准确候选摘要登记；版本可识别不等于制品或效果就绪。
    'e-development-mechanisms/0.2.4-rc1': ('native-i3-adapter/0.1.0-rc1', '0.2.0-rc1'),
    'native-source/0.1.0-rc1': ('native-source-adapter/0.1.0-rc1', '0.1.0-rc1'),
    'native-source/0.1.1-rc1': ('native-source-adapter/0.1.1-rc1', '0.1.1-rc1'),
    'native-source/0.1.2-rc2': ('native-source-adapter/0.1.2-rc2', '0.1.2-rc2'),
    'native-source/0.1.3-rc1': ('native-source-adapter/0.1.3-rc1', '0.1.3-rc1'),
    'native-source/0.1.3-rc2': ('native-source-adapter/0.1.3-rc2', '0.1.3-rc2'),
    'native-source/0.1.3-rc3': ('native-source-adapter/0.1.3-rc3', '0.1.3-rc3'),
    'native-source/0.2.0-rc1': (ADAPTER, '0.2.0-rc1'),
}


def project_format(pack):
    """只有已登记的完整项目输出包才使用bundle；未知版本绝不猜兼容。"""
    return pack in ('native-source/0.2.0-rc1', 'e-development-mechanisms/0.1.0-rc1',
                    'e-development-mechanisms/0.2.0-rc1', 'e-development-mechanisms/0.2.1-rc1',
                    'e-development-mechanisms/0.2.2-rc1', 'e-development-mechanisms/0.2.3-rc1',
                    'e-development-mechanisms/0.2.4-rc1')


# 只接受显式登记的包／适配器版本映射，未知版本不猜兼容。
def pack_version(pack):
    if pack not in VERSIONS:
        raise ValueError('NATIVE_PACK_VERSION_UNSUPPORTED')
    return VERSIONS[pack]
ARTIFACTS = {'request.json', 'invocation.json', 'source-manifest.json', 'rulepack-manifest.json',
    'modelpack-manifest.json', 'composition-manifest.json', 'stdout.json', 'stderr.log', 'result.json',
    'selection.json', 'container-receipt.json', 'reconciliation.json', 'management-index.json'}


# 逐项核组合manifest成员、规则与模型身份，规范摘要编码沿规则协议而非平台带换行编码。
# evaluated安装还须核验收回执及其原件；有安装记录不等于本次Docker环境可运行。
def installation(root):
    home = ordinary(Path(root) / 'runtime/security/native-engine/v1')
    value = json.loads(ordinary(home / 'installation.json').read_bytes())
    if value.get('schema') != 'security-native-installation/v1' or value.get('image_id') != IMAGE: raise ValueError('NATIVE_INSTALLATION_IDENTITY')
    directory = ordinary(Path(root) / c.relative_path(value['composition_path']))
    if home.resolve() not in directory.resolve().parents: raise ValueError('NATIVE_COMPOSITION_LOCATION')
    raw = ordinary(directory / 'composition-manifest.json').read_bytes()
    if c.digest(raw) != value['composition_sha256']: raise ValueError('NATIVE_COMPOSITION_CHANGED')
    manifest = json.loads(raw)
    for row in manifest['files']:
        path = ordinary(directory / c.relative_path(row['path']))
        if path.stat().st_size != row['bytes'] or c.digest(path.read_bytes()) != row['sha256']: raise ValueError('NATIVE_MEMBER_CHANGED')
    pack = value.get('rule_pack', 'native-source/0.1.0-rc1')  # Original v1 pointer, not a generic fallback.
    pack_version(pack)
    rules = json.loads((directory / 'rules' / pack / 'rules.json').read_bytes())
    models = json.loads((directory / 'rules' / pack / 'models.json').read_bytes())
    if rules['id'] != pack.split('/')[0] or rules['version'] != pack.split('/')[1] or models['version'] != rules['version']:
        raise ValueError('NATIVE_PACK_VERSION_IDENTITY')
    for name, doc in (('rule_pack_sha256', rules), ('model_pack_sha256', models)):
        # Packs are canonical bytes. Use the rule protocol's canonical encoding,
        # not platform encoding (which intentionally has a trailing newline).
        encoded = json.dumps(doc, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf8')
        if c.digest(encoded) != value[name]: raise ValueError('NATIVE_PACK_CHANGED')
    if value.get('admission')=='evaluated':
        ref=value.get('acceptance_receipt',{})
        evidence=ordinary(Path(root)/c.relative_path(ref['path']));body=evidence.read_bytes()
        if len(body)!=ref['bytes']or c.digest(body)!=ref['sha256']:raise ValueError('NATIVE_ACCEPTANCE_CHANGED')
        accepted=json.loads(body)
        if accepted.get('schema')!='security-native-acceptance/v1' or accepted.get('status')!='passed' or accepted.get('source_execution')is not False:raise ValueError('NATIVE_ACCEPTANCE_NOT_PASSED')
        if any(accepted.get(k)!=value[k]for k in ('composition_sha256','rule_pack_sha256','model_pack_sha256','image_id')):raise ValueError('NATIVE_ACCEPTANCE_IDENTITY')
        for result_ref in accepted['evidence']:
            original=ordinary(Path(root)/c.relative_path(result_ref['path'])).read_bytes()
            if len(original)!=result_ref['bytes']or c.digest(original)!=result_ref['sha256']:raise ValueError('NATIVE_ACCEPTANCE_ORIGINAL_CHANGED')
    return value, directory, rules, models


# 已评价组合可准入；engineering_only仅在登记工程工作区，不自动推广。
def admitted(value, workspace):
    return value.get('admission') == 'evaluated' or value.get('admission') == 'engineering_only' and workspace in value.get('engineering_workspaces', [])


# GET仅查本地制品，未就绪明确返回缺口，不安装／降级版本或执行探测。
def inspect(root, revision=None):
    try:
        if revision is None:
            value, _, rules, models = installation(root)
        else:
            from .native_candidate import load
            value, _, rules, models = load(root, revision)
        return {'ready': True, **value, 'rules': rules['rules'], 'model_count': len(models['models']), 'model_version': models['version'],
                'notice': '本地制品可读；不代表Docker运行或任意项目完整覆盖，GET不启动执行。'}
    except (OSError, ValueError, KeyError, TypeError):
        return {'ready': False, 'notice': '固定原生规则制品未就绪或摘要变化；不自动安装、回退或启动。'}
