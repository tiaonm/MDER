# 现场采集独立工作区仓储，复用既有事件链；来源与清理事实不由目录存在代替。
"""Independent captures reuse the existing atomic HTTP event-chain primitive."""
from pathlib import Path
import re
from ..local_projects import ordinary,read_json
from . import contracts as c, http_store as hs

ID=re.compile(r'^ct-[0-9a-f]{32}$')


def base(root,workspace=None):
    p=ordinary(Path(root)/'runtime/security/http-capture/v1')
    return p if workspace is None else ordinary(p/c.digest(str(workspace).encode()))


# 先满足公共HTTP释放回执，再核本任务网络绑定、网络缺席与端口关闭，字段缺失不补True。
def released(directory,state):
    if not hs.released(directory,state):return False
    try:
        proof=read_json(ordinary(directory/state['release_receipt']))
        return (proof['network']==state.get('network') and proof['network_absence_confirmed'] is True
                and proof['port_closed_observed'] is True)
    except (OSError,ValueError,KeyError,TypeError):return False


class CaptureStore:
    def __init__(self,root,workspace):self.root,self.workspace=Path(root),str(workspace);self.base=base(root,workspace)
    def directory(self,identifier):
        if type(identifier) is not str or not ID.fullmatch(identifier):c.fail('CAPTURE_ID','采集记录身份不合法。')
        return ordinary(self.base/identifier)
    # 未知成员和数量超限拒绝，不跳过后称枚举完整。
    def ids(self):
        if not self.base.exists():return []
        out=[]
        for p in self.base.iterdir():
            ordinary(p)
            if not p.is_dir() or not ID.fullmatch(p.name):c.fail('CAPTURE_REPOSITORY','采集仓储有未解释成员，保留责任。',409)
            out.append(p.name)
        if len(out)>100:c.fail('CAPTURE_LIMIT','采集记录超过读取预算。',409)
        return sorted(out)
    # 请求、工作区、状态链与请求摘要闭合才返回原状态，不读取缓存副本猜身份。
    def task(self,identifier):
        directory=self.directory(identifier);path=ordinary(directory/'request.json')
        if not path.is_file():c.fail('CAPTURE_NOT_FOUND','当前工作区没有此采集记录。',404)
        if path.stat().st_size>128*1024:c.fail('CAPTURE_REQUEST_SIZE','采集请求超限。',409)
        request=read_json(path);state=hs.load_state(directory)
        if (request.get('id')!=identifier or request.get('workspace')!=self.workspace
            or state.get('workspace')!=self.workspace or state.get('request_sha256')!=c.digest(c.encoded(request))):
            c.fail('CAPTURE_BINDING','采集身份、工作区或事件不一致，保留责任。',409)
        return request,state


# 跨工作区逐任务核释放，任何未知目录／读取异常保守保留责任。
def has_retained_responsibility(root):
    here=base(root)
    if not here.exists():return False
    try:
        for workspace in here.iterdir():
            ordinary(workspace)
            if not workspace.is_dir():return True
            for directory in workspace.iterdir():
                ordinary(directory)
                if not directory.is_dir() or not ID.fullmatch(directory.name):return True
                if not released(directory,hs.load_state(directory)):return True
    except Exception:return True
    return False
