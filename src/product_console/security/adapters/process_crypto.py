# 具名进程／摘要资料适配：固定数据集、活动配置和同次文本原件，弱API候选不等于已验证漏洞。
"""Independent D41 adapter: exact datasets/configs and genuine text evidence."""
from copy import deepcopy
from .semgrep import SemgrepAdapter, DESCRIPTOR as OLD
from .. import contracts as c, process_crypto_rule_pack as pack, calibration_datasets as datasets
from .. import sql_text_evidence as text
from ..adapters.osv import strict_json
from ..process_crypto_evidence import evidence
from ..semgrep_tool import IMAGE_ID, MANIFEST_DIGEST, CONFIG_DIGEST, IDENTITY_POLICY

SCHEMA='semgrep-process-crypto-specification/v1'
DESCRIPTOR=c.EngineDescriptor(OLD.id,OLD.method,'进程与摘要源码候选',OLD.version,
    'semgrep-process-crypto-adapter/v1',pack.ID,OLD.output_schema)

# 只保留显式活动配置的规则；停用配置不能混进本轮候选分母。
def active_rules(manifest,configs):return [r for r in manifest['rules'] if r['config'] in configs]

class ProcessCryptoAdapter(SemgrepAdapter):
    descriptor=DESCRIPTOR
    pack_id,pack_sha256=pack.ID,pack.SHA256
    def __init__(self,dataset_id):
        if dataset_id not in pack.CONFIGS:raise ValueError('PROCESS_CRYPTO_DATASET')
        self.dataset_id=dataset_id
        self.configs=list(pack.CONFIGS[dataset_id])
    # 继承基础源码范围后绑定资料摘要及文本输出通道；不启用基线配置时收窄到Python。
    def prepare(self,request,context):
        spec=super().prepare(request,context)
        spec.update(schema=SCHEMA,rule_pack=pack.ID,binding_sha256=pack.BINDING_SHA256,
            parent_plan_sha256=pack.PLAN_SHA256,dataset_id=self.dataset_id,
            dataset_sha256=pack.pins.DATASET_PINS[self.dataset_id][1],active_configs=self.configs,
            dataflow_output={'format':'semgrep-text/v1.179.0','path':'/dev/stderr','artifact':'dataflow.txt',
                             'max_bytes':text.MAX_BYTES,'same_invocation':True},
            gaps=['D41有界同函数模型；别名/动态键/多写/循环/跨函数和未列解释器仍有缺口。',
                  '新包/适配尚未执行语法或效果验收；字节身份不等于通过。',
                  '实际文本路径与建模来源分列；弱摘要API不要求污染路径或等于已验证漏洞。',
                  'JavaScript仅复用旧规则；各数据集单独评价，不合成总准确率。'])
        if 'baseline.json' not in self.configs:
            spec['inputs']=[r for r in spec['inputs'] if r['language']=='python']
            spec['unsupported_file_count']=len(context['snapshot']['files'])-len(spec['inputs'])
        return spec
    def arguments(self):
        args=super().arguments()
        args[-1:-1]=['--dataflow-traces','--text-output=/dev/stderr']+['--config=/rules/'+n for n in self.configs[1:]]
        return args
    # 按既定版本、镜像、资料、预算及文本通道逐项相等核对，不能由请求另选宽松参数。
    def validate_spec(self,spec):
        expected={'schema':SCHEMA,'adapter_version':DESCRIPTOR.adapter_version,'rule_pack':pack.ID,
                  'rule_pack_sha256':pack.SHA256,'binding_sha256':pack.BINDING_SHA256,
                  'parent_plan_sha256':pack.PLAN_SHA256,'dataset_id':self.dataset_id,
                  'dataset_sha256':pack.pins.DATASET_PINS[self.dataset_id][1],'active_configs':self.configs,
                  'image_id':IMAGE_ID,'manifest_digest':MANIFEST_DIGEST,'config_digest':CONFIG_DIGEST,
                  'identity_policy':IDENTITY_POLICY,
                  'limits':{'timeout_seconds':300,'stdout_bytes':32*1024*1024,'stderr_bytes':4*1024*1024,
                            'memory_bytes':1536*1024*1024,'cpus':2,'pids':128},
                  'dataflow_output':{'format':'semgrep-text/v1.179.0','path':'/dev/stderr','artifact':'dataflow.txt',
                                     'max_bytes':text.MAX_BYTES,'same_invocation':True}}
        if any(spec.get(k)!=v for k,v in expected.items()):raise ValueError('PROCESS_CRYPTO_SPEC_BINDING')
    # 基础候选与实际文本证据分别核对；缺同次路径只加缺口，不由规则模型生成完整TP。
    def parse(self,artifacts):
        self.validate_spec(artifacts['spec'])
        manifest=deepcopy(artifacts['pack']);manifest['rules']=active_rules(manifest,self.configs)
        result=super().parse({**artifacts,'pack':manifest})
        raw=artifacts['dataflow_text']
        mapped=evidence(raw,result['observations'],artifacts['reader'],manifest)
        for row,extra in zip(result['observations'],mapped):row.update(extra)
        original=strict_json(artifacts['stdout'])
        result.update(active_configs=self.configs,binding_sha256=pack.BINDING_SHA256,
            dataset_id=self.dataset_id,dataset_sha256=pack.pins.DATASET_PINS[self.dataset_id][1],
            skipped_rules=deepcopy(original.get('skipped_rules',[])),raw_dataflow_sha256=c.digest(raw),
            dataflow_format='semgrep-text/v1.179.0',coverage='仅本冻结资料实际scanned文件和显式active_configs；候选/缺口分列。')
        if any(x['dataflow_evidence']['state']=='not_provided' for x in mapped):
            result['gaps'].append('数据流候选缺同次真实文本路径，保留候选但不得计完整TP。')
        return result

# 只接受资料注册、文件集合和制品绑定一致的具名快照；返回选择摘要且execution_enabled=False。
def selection(root,detail):
    bound=pack.binding(root);source=detail['snapshot'];calibration=source.get('calibration',{})
    ident=calibration.get('dataset_id')
    if ident not in pack.DATASETS:c.fail('PROCESS_CRYPTO_SCOPE','新包仅用于D41固定资料，不按文件名猜测范围。',409)
    data=datasets.load(root,ident)
    if (calibration.get('dataset_sha256')!=data['sha256'] or source['files']!=data['source_files']
            or source['excluded'] or data['expected_rule_pack_sha256']!=pack.SHA256
            or not any(x.get('id')==ident and x['sha256']==data['sha256'] for x in bound['datasets'])):
        c.fail('PROCESS_CRYPTO_SCOPE_BINDING','来源/标签/包版本不匹配，未选择或执行。',409)
    adapter=ProcessCryptoAdapter(ident);spec=adapter.prepare({},detail)
    value={'schema':'security-semgrep-process-crypto-selection/v1','snapshot_id':source['id'],
        'source_sha256':source['source_sha256'],'selection_sha256':source['selection_sha256'],
        'original_plan_sha256':detail['plan']['sha256'],'dataset_id':ident,'dataset_sha256':data['sha256'],
        'specification':spec,'rule_pack_sha256':pack.SHA256,'binding_sha256':pack.BINDING_SHA256,
        'engine_validation':'not_executed','execution_enabled':False}
    return adapter,value,c.digest(c.encoded(value))
