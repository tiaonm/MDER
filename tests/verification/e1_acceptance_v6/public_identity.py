# 较早验收入口的固定B1公开身份核对；此模块版本不代表当前运行工具版本。
"""B1 subject identity is fixed by D56, never by the ENV tool version."""
from pathlib import Path
from . import receipts as R


# 绑定本身也必须符合具名D56身份，不允许同时篡改绑定与伪模块后互相印证。
# 核实际导入路径、精确导出列表及包／协议／基线三标识，不靠目录名推版本。
def verify_public(module, root, d56):
    R.require(type(d56) is dict
              and (d56.get('package_version'),d56.get('protocol_version'),d56.get('baseline_id'))
                  == ('0.1.0-rc1','1.0.0-rc1','B1-D56/1')
              and type(d56.get('source_literal_exports')) is list,
              'PUBLIC_IDENTITY','exact frozen D56 identity required')
    R.require(type(getattr(module,'__file__',None)) is str
              and Path(module.__file__).resolve() == Path(root).resolve()/'engine_protocol/__init__.py'
              and list(getattr(module,'__all__',())) == d56['source_literal_exports']
              and (getattr(module,'PACKAGE_VERSION',None),getattr(module,'PROTOCOL_VERSION',None),
                   getattr(module,'BASELINE_ID',None))
                  == (d56['package_version'],d56['protocol_version'],d56['baseline_id']),
              'PUBLIC_IDENTITY','actual fixed public import/exports/version differ')
    return {'package':d56['package_version'],'protocol':d56['protocol_version'],
            'baseline':d56['baseline_id'],'tool_version_not_used_as_subject_version':True}
