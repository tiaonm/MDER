# 公开API身份与运行实现身份分别核对；工具自身版本不能代替被核包版本，更不能继承D56成绩。
"""Fixed B1 API plus explicitly selected new implementation bytes, never a D56 grade."""
from pathlib import Path
from . import receipts as R
from . import source_revision as S


# 既核固定D56绑定，又核真实导入位置、导出顺序和版本；再验证明确选定的运行修订源码。
# 返回原实现字节为false，表示公开契约未换不等于仍在运行原D56实现。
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
    revision=S.load(Path(root))
    S.verify_baseline_refs(Path(root), d56['package_files'], projected=True)
    return {'package':d56['package_version'],'protocol':d56['protocol_version'],
            'baseline':d56['baseline_id'],'tool_version_not_used_as_subject_version':True,
            'runtime_implementation_artifact':revision['artifact_version'],
            'original_D56_implementation_bytes':False}
