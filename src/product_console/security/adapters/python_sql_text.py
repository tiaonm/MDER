# SQL文本证据适配保留同次调用关系；历史tmpfs副本与stderr流版本分别保留，不改旧契约。
"""SQL adapter v3: standard text sidecar collected from the SAME invocation."""
from .python_sql import PythonSQLAdapter, selection as legacy_selection, DESCRIPTOR as OLD
from .. import contracts as c, sql_rule_pack as pack
from .. import sql_text_evidence as trace

DESCRIPTOR=c.EngineDescriptor(OLD.id,OLD.method,OLD.name,OLD.version,'semgrep-sql-adapter/v3',pack.ID,OLD.output_schema)


class PythonSQLTextAdapter(PythonSQLAdapter):
    descriptor=DESCRIPTOR
    specification_schema='semgrep-specification/v3'
    sidecar_path='/tmp/semgrep-dataflow.txt'
    sidecar_artifact=trace.ARTIFACT

    # 把规格与文本位置／预算／同次声明固定绑定，不在此补造sidecar内容。
    def prepare(self,request,context):
        spec=super().prepare(request,context)
        spec.update(schema=self.specification_schema,dataflow_output={'format':'semgrep-text/v1.179.0',
            'path':self.sidecar_path,'artifact':trace.ARTIFACT,'max_bytes':trace.MAX_BYTES,'same_invocation':True})
        return spec

    def arguments(self):
        args=super().arguments();args.insert(-1,'--text-output='+self.sidecar_path);return args

    # 核完整文本规格后再把实际文本映射到候选；无法对应的路径保留缺口并记录原文本摘要。
    def parse(self,artifacts):
        spec=artifacts['spec']
        if (spec.get('schema')!=self.specification_schema or spec.get('adapter_version')!=self.descriptor.adapter_version
                or spec.get('rule_pack_sha256')!=pack.SHA256 or spec.get('rule_pack')!=pack.ID
                or spec.get('binding_sha256')!=pack.BINDING_SHA256
                or spec.get('regression') is not self.regression
                or spec.get('active_configs')!=(['rules.json','baseline.json'] if self.regression else ['rules.json'])
                or spec.get('dataflow_output')!={'format':'semgrep-text/v1.179.0','path':self.sidecar_path,
                    'artifact':trace.ARTIFACT,'max_bytes':trace.MAX_BYTES,'same_invocation':True}):
            raise ValueError('SQL_TEXT_SPEC_BINDING')
        result=self._normalize(artifacts,json_traces=False)
        raw=artifacts['dataflow_text']
        evidence=trace.map_evidence(raw,result['observations'],artifacts['reader'])
        for row,actual in zip(result['observations'],evidence):row['dataflow_evidence']=actual
        result['raw_dataflow_sha256']=c.digest(raw)
        result['dataflow_format']='semgrep-text/v1.179.0'
        if any(x['state']!='engine_provided' for x in evidence):result['gaps'].append('部分候选没有可对应的实际文本流路径，保留缺口，不补造。')
        return result


# 流版本使用既有stderr采集通道，避免把退出后消失的tmpfs文件当已取得的证据。
class PythonSQLStreamAdapter(PythonSQLTextAdapter):
    descriptor=c.EngineDescriptor(OLD.id,OLD.method,OLD.name,OLD.version,'semgrep-sql-adapter/v4',pack.ID,OLD.output_schema)
    specification_schema='semgrep-specification/v4'
    # /tmp is tmpfs and is gone after exit. Use the existing captured stderr pipe,
    # without a writable host mount, a shell wrapper, or a second engine invocation.
    sidecar_path='/dev/stderr'


# 显式保留旧文本文件适配器的选择入口，不静默把其历史结果换成新流版本。
def selection_v3(root,detail):return legacy_selection(root,detail,adapter_class=PythonSQLTextAdapter)
# 当前选择沿已登记流适配器，仍受原资料准入与执行关闭声明约束。
def selection(root,detail):return legacy_selection(root,detail,adapter_class=PythonSQLStreamAdapter)
