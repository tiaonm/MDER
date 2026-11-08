# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
# 临时界面工程入口，模块顶层即建对象并起本地服务；不能当作无副作用的状态查询导入。
"""Temporary loopback UI engineering profile; isolated from product data."""
from pathlib import Path
import getpass
import json
import sys
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from product_console.server import ConsoleServer
from product_console.store import Store

base=Store.from_root(ROOT,getpass.getuser())
# 复用数据库连接但隔离工作区，界面样例不是客户目标执行记录。
store=Store(base.connection,'d10-browser-engineering',getpass.getuser())
for kind,name in [('project','界面工程项目（非目标）'),('asset_group','界面独立资产（非目标）')]:
    store.create_subject({'kind':kind,'name':name,'revision':'engineering-v1','target':'registration-only',
                          'profile':'ui-engineering','identity_ref':'','notes':'工程界面样例，隔离工作区，执行关闭。'},'d10-ui-subject:'+kind)
# 仅回环监听，固定工程端口与正常产品实例分开。
server=ConsoleServer(('127.0.0.1',18770),ROOT,store)
print(json.dumps({'url':server.origin,'workspace':store.workspace,**server.process_identity}),flush=True)
try:
    server.serve_forever(poll_interval=.1)
finally:
    server.server_close()
    # 退出回执区分停止监听与在途请求排空；保留实际进程身份供外部核对。
    value={'requests_drained':server.drain(),'active_requests':server.active_requests,**server.process_identity}
    path=ROOT/'runtime/d10/ui-engineering-exit.json'
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf-8')
