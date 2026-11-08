# 固定HTTPS端点的DeepSeek适配器，接收已确认的上下文；不自动换服务、换模型或重试失败。
# 以下只是既有实现说明，注释编辑不读取密钥、不调用API，也不改变原受阻任务。
"""Official HTTPS API only, explicit key, bounded tool loop, no silent fallback."""
import http.client
import json
import ssl
import time
from ..contracts import encoded,fail
from ...local_projects import save_new
from .contracts import SYSTEM,response_schema,strict
from .context import TOOLS,evidence_tool

ENDPOINT='https://api.deepseek.com/chat/completions'

# 构造非流式JSON请求并登记三个受控取材函数；仅max_tokens是此通道的输出Token硬参数。
def completion_payload(model,messages,output_tokens):
    return {'model':model,'messages':messages,'response_format':{'type':'json_object'},'max_tokens':output_tokens,
        'stream':False,'tools':[{'type':'function','function':{'name':t['name'],'description':t['description'],'parameters':t['inputSchema']}}for t in TOOLS]}

# 由父监督器放在独立Job子进程中运行，使阻塞TLS读取也有本地取消/退出责任边界。
class DeepSeekProvider:
    name='deepseek_api'
    # 从同workspace的秘密引用解封密钥，只在HTTPS认证头使用，不写请求原件或消息列表。
    # 有限API轮次用于工具往返，非HTTP失败重试；每轮保留请求/响应，限1MiB并拒绝截断回答。
    # 工具只调用evidence_tool读取既定材料；用量按上游回执保存，不据此补造货币价格或远端取消确认。
    def run(self,context,settings,directory,cancel,on_spawn=None):
        # Broker executes this adapter in a separately owned worker process so a
        # blocked TLS read can be cancelled without leaving platform threads.
        from .secrets import get
        key=get(settings['root'],context['basis']['workspace'],settings['secret_ref'])
        messages=[{'role':'system','content':SYSTEM+' JSON schema: '+encoded(response_schema()).decode()},
            {'role':'user','content':'Review this approved context as JSON:\n'+encoded(context).decode()}]
        deadline=time.monotonic()+context['budget']['timeout_seconds'];tools=0;usage=[];reported=None
        for ordinal in range(context['budget']['api_requests']):
            if cancel.is_set():raise InterruptedError('AI_CANCELLED')
            request=completion_payload(settings['model'],messages,context['budget']['output_tokens'])
            save_new(directory/('request-%02d.json'%ordinal),encoded(request))
            conn=http.client.HTTPSConnection('api.deepseek.com',443,timeout=max(1,min(60,deadline-time.monotonic())),context=ssl.create_default_context())
            try:
                conn.request('POST','/chat/completions',body=encoded(request),headers={'Authorization':'Bearer '+key,'Content-Type':'application/json'})
                response=conn.getresponse();raw=response.read(1024*1024+1)
                save_new(directory/('response-%02d.json'%ordinal),raw)
                if len(raw)>1024*1024:raise RuntimeError('AI_DEEPSEEK_OUTPUT_LIMIT')
                if response.status!=200:raise RuntimeError('AI_DEEPSEEK_HTTP_'+str(response.status))
            finally:conn.close()
            value=strict(raw);reported=value.get('model');usage.append(value.get('usage'))
            choice=value['choices'][0];message=choice['message']
            if choice.get('finish_reason')=='length':raise RuntimeError('AI_DEEPSEEK_OUTPUT_TRUNCATED')
            calls=message.get('tool_calls')or[]
            if not calls:
                answer=message.get('content')
                if type(answer)is not str or not answer.strip():raise RuntimeError('AI_DEEPSEEK_BLANK_JSON')
                return {'text':answer,'model':settings['model'],'reported_revision':reported,'provider':'deepseek_api','usage':usage,
                    'billing':'separate_api','monetary_cost':None,'cost_state':'usage_recorded_no_unverified_price_conversion',
                    'requests':ordinal+1,'tool_calls':tools,'provider_remote_cancel_confirmed':False}
            messages.append(message)
            for call in calls:
                tools+=1
                if tools>context['budget']['tool_calls']:raise RuntimeError('AI_TOOL_BUDGET')
                result=evidence_tool(context,call['function']['name'],strict(call['function']['arguments']))
                messages.append({'role':'tool','tool_call_id':call['id'],'content':encoded(result).decode()})
            if time.monotonic()>=deadline:raise TimeoutError('AI_PROVIDER_TIMEOUT')
        raise RuntimeError('AI_MODEL_REQUEST_BUDGET')
