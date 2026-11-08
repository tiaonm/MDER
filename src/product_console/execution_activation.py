# 固定依赖执行入口的工作树完整性门；只读版本/基线/源码，不启动任务。
# 补注释也会改变源文件SHA256，因此未另行发布冻结时可能返回关闭，不能回填旧基线解除。
"""Allow only the frozen, explicitly selected local dependency profile."""
from hashlib import sha256
import json
from pathlib import Path
from workspace_layout import working_path
from . import __version__
from .store import StoreError


# 以当前产品版本找到对应基线及旁置摘要，逐个核对登记文件。
# 必需的六个执行模块、文件数和路径约束都要成立；缺失/损坏统一返回关闭说明。
# execution_available只表示此固定profile的门已满足，不授权访问目标服务或开放其他方法。
def execution_status(root):
    root=Path(root).resolve()
    name=f'product-console-{__version__}.json'
    baseline_path=root/'runtime/d12/baselines'/name
    try:
        raw=baseline_path.read_bytes()
        recorded=(baseline_path.with_suffix('.json.sha256')).read_text(encoding='ascii').strip()
        if recorded != sha256(raw).hexdigest()+'  '+name:
            raise ValueError('BASELINE_DIGEST')
        baseline=json.loads(raw.decode('utf-8'))
        files=baseline['files']
        required={f'product_console/{name}.py' for name in ('execution_core','execution_adapter','execution_worker','execution_evidence','execution_activation','execution_routes')}
        if baseline['version']!=__version__ or not required.issubset(files) or not 6<=len(files)<=256:
            raise ValueError('BASELINE_VERSION_OR_FILES')
        for name,digest in files.items():
            parts=name.split('/')
            if any(p in ('','..','.') for p in parts) or '\\' in name or ':' in name:
                raise ValueError('BASELINE_PATH')
            path=working_path(root,name).resolve()
            path.relative_to(root)
            if sha256(path.read_bytes()).hexdigest()!=digest:
                raise ValueError('WORKING_SOURCE_CHANGED')
        return {'execution_available':True,'profile':'d12-local-dependencies-v1',
                'execution_baseline_sha256':sha256(raw).hexdigest(),'version':__version__,
                'validation':'用户已授权的限定依赖执行；只读公告匹配，不是正式能力凭证。',
                'blocked_reason':None,'other_methods_enabled':False,'target_service_access':False}
    except (OSError,ValueError,KeyError,TypeError):
        return {'execution_available':False,'profile':'d12-local-dependencies-v1','version':__version__,
                'execution_baseline_sha256':None,'validation':'本轮限定执行尚未激活',
                'blocked_reason':'当前执行代码尚未完成独立冻结，或工作文件与冻结基线不一致。',
                'other_methods_enabled':False,'target_service_access':False}


# 供写入路由调用：完整性门未开放时以409拒绝，而不是继续创建原生任务。
def require_execution(root):
    status=execution_status(root)
    if not status['execution_available']:
        raise StoreError('EXECUTION_BASELINE_REQUIRED',status['blocked_reason'],409)
    return status
