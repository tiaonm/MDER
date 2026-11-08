# 版本化Python SQL规则选择与输出归一；选择固定资料不代表目标执行或效果已验。
"""Versioned opt-in SQL adapter; no target execution during selection."""
from copy import deepcopy
from .semgrep import SemgrepAdapter, DESCRIPTOR as LEGACY
from .. import contracts as c, sql_rule_pack as pack
from .. import calibration_datasets as datasets

DESCRIPTOR = c.EngineDescriptor(LEGACY.id, LEGACY.method, 'Python SQL候选规则', LEGACY.version,
    'semgrep-sql-adapter/v2', pack.ID, LEGACY.output_schema)


class PythonSQLAdapter(SemgrepAdapter):
    descriptor = DESCRIPTOR
    pack_id, pack_sha256 = pack.ID, pack.SHA256

    def __init__(self, *, regression=False):
        self.regression = regression

    # 回归资料与新规则资料分开选择活动配置及语言范围，未启用的旧规则不计新增能力。
    def prepare(self, request, context):
        spec = super().prepare(request, context)
        spec.update(schema='semgrep-specification/v2', rule_pack=pack.ID,
            binding_sha256=pack.BINDING_SHA256, parent_plan_sha256=pack.PLAN_SHA256,
            active_configs=['rules.json', 'baseline.json'] if self.regression else ['rules.json'],
            gaps=['只对冻结校准源码使用新SQL规则；不是实际项目可用性或完整准确率证明。',
                  '同函数、显式字符串与单写同键模型；跨函数、别名、动态键、多写及其他包装器仍为缺口。',
                  '新规则未由固定引擎验证；失败/跳过/缺流路径不补为已覆盖。',
                  '原8规则只在28单元累计回归启用；JavaScript无新增能力。'])
        if not self.regression:
            spec['inputs'] = [x for x in spec['inputs'] if x['language'] == 'python']
            spec['unsupported_file_count'] = len(context['snapshot']['files']) - len(spec['inputs'])
        spec['regression'] = self.regression
        return spec

    def arguments(self):
        args = super().arguments()
        args.insert(-1, '--dataflow-traces')
        if self.regression:
            args.insert(-1, '--config=/rules/baseline.json')
        return args

    # 先绑定规格版本、包摘要、回归模式与活动配置，随后才进入基础输出解析。
    def parse(self, artifacts):
        spec = artifacts['spec']
        if (spec.get('schema') != 'semgrep-specification/v2' or spec.get('rule_pack') != pack.ID
                or spec.get('rule_pack_sha256') != pack.SHA256 or spec.get('adapter_version') != DESCRIPTOR.adapter_version
                or spec.get('binding_sha256') != pack.BINDING_SHA256 or spec.get('regression') is not self.regression
                or spec.get('active_configs') != (['rules.json', 'baseline.json'] if self.regression else ['rules.json'])):
            raise ValueError('SQL_SPECIFICATION_BINDING')
        return self._normalize(artifacts)

    # 沿真实原JSON定位已有流路径；字段缺失保留not_provided，不能用模型声明补路径证据。
    def _normalize(self, artifacts, *, json_traces=True):
        spec = artifacts['spec']
        active = deepcopy(artifacts['pack'])
        if not self.regression:
            active['rules'] = [r for r in active['rules'] if r['id'] in active['new_rule_ids']]
        result = super().parse({**artifacts, 'pack': active})
        result['coverage'] = '实际scanned文件；新SQL两规则' + ('及原8规则累计回归。' if self.regression else '，原8规则未启用。')
        result['active_configs'] = spec['active_configs']
        result['binding_sha256'] = spec['binding_sha256']
        from .osv import strict_json
        original = strict_json(artifacts['stdout'])
        result['skipped_rules'] = deepcopy(original.get('skipped_rules', []))
        missing = 0
        for row in result['observations']:
            if not json_traces:
                continue
            number = int(row['raw_ref']['pointer'].split('/')[-1])
            trace = original['results'][number]['extra'].get('dataflow_trace')
            present = type(trace) is dict and bool(trace)
            missing += not present
            row['dataflow_evidence'] = {
                'state': 'engine_provided' if present else 'not_provided',
                'raw_ref': {**row['raw_ref'], 'pointer': row['raw_ref']['pointer']+'/extra/dataflow_trace'} if present else None,
                'notice': '只定位引擎实际流路径原件；没有补造或按模型生成路径。'}
        if missing:
            result['gaps'].append(f'{missing}个候选未附实际流路径，须复核；不能由规则声明补成路径证据。')
        return result


# 同时核资料身份、原文件集合、排除项和包绑定；输出仅为显式选择，不自动执行或放大到任意项目。
def selection(root, detail, *, adapter_class=PythonSQLAdapter):
    """Only the three separately versioned, fixed datasets; never loose file-name matches."""
    bound = pack.binding(root)
    source = detail['snapshot']
    calibration = source.get('calibration', {})
    if calibration.get('dataset_id') not in pack.DATASETS:
        c.fail('SQL_SCOPE', '新包仅开放冻结四单元、原28单元独立回归和模型对照；请登记对应新版本资料。', 409)
    dataset = datasets.load(root, calibration['dataset_id'])
    if (calibration.get('dataset_sha256') != dataset['sha256'] or source['files'] != dataset['source_files']
            or source['excluded'] or dataset['expected_rule_pack_sha256'] != pack.SHA256
            or not any(row['id'] == dataset['id'] and row['sha256'] == dataset['sha256'] for row in bound['datasets'])):
        c.fail('SQL_SCOPE_BINDING', '来源或预期与冻结制品绑定不符，未继续。', 409)
    adapter = adapter_class(regression=dataset['id'] == 'python-sql-regression-v1')
    spec = adapter.prepare({}, detail)
    value = {'schema': 'security-semgrep-selection/v1', 'snapshot_id': source['id'],
             'source_sha256': source['source_sha256'], 'selection_sha256': source['selection_sha256'],
             'original_plan_sha256': detail['plan']['sha256'], 'dataset_id': dataset['id'],
             'dataset_sha256': dataset['sha256'], 'specification': spec,
             'rule_pack_sha256': pack.SHA256, 'binding_sha256': pack.BINDING_SHA256,
             'engine_validation': 'not_executed', 'execution_enabled': False}
    return adapter, value, c.digest(c.encoded(value))
