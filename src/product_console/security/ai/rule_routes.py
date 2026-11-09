# 本层只分派显式HTTP动作；通道CAS、经验／算法绑定及发布门由生命周期服务负责。
"""规则生命周期的显式HTTP入口；GET只读，发布/试用不由页面加载触发。"""
from ..contracts import fail
from .rule_lifecycle import RuleLifecycle
from .rule_datasets import Datasets


# GET只读工作台；POST体上限8KiB，不接任意动作名或未知写入口。
def routes(handler,parts,key,broker):
    service=RuleLifecycle(broker);method=handler.command
    if method=='GET'and not parts:value=service.view()
    elif method=='GET'and len(parts)==2 and parts[0]=='datasets':value=Datasets(broker).get(parts[1])
    elif method=='POST':
        # 外部原件内联base64不超过1MiB原始字节；其他动作仍保留8KiB正文门。
        body=handler.read_body(maximum=2*1024*1024 if parts==['datasets']else 8192)
        if parts==['datasets']:value=Datasets(broker).register(body,key)
        elif len(parts)==3 and parts[0]=='datasets'and parts[2]=='review':value=Datasets(broker).review(parts[1],body,key)
        elif parts==['source-analysis']:value=service.source_analysis(body,key)
        elif parts==['drafts']:value=service.create(body,key)
        elif len(parts)==3 and parts[0]=='drafts':
            action={'evaluate':service.evaluate,'trial':service.run,'publish':service.publish}.get(parts[2])
            if action is None:fail('RULE_ROUTE','规则动作不存在。',404)
            value=action(parts[1],body,key)
        elif len(parts)==2 and parts[0]=='channels':value=service.change(parts[1],body,key)
        elif len(parts)==3 and parts[0]=='releases'and parts[2]=='run':value=service.run(parts[1],body,key,published=True)
        else:fail('RULE_ROUTE','规则写入入口不存在。',404)
    else:fail('RULE_ROUTE','规则入口不存在。',404)
    handler.send_json(200,value);return True
