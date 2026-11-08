# 本机双通道设置以追加revision保存，公开视图不返回API密钥；保存配置不会自动发推理。
"""Two explicit providers, local secrets, immutable configuration revisions."""
import threading
import uuid
from pathlib import Path
from ...store import timestamp
from ...local_projects import save_new
from .. import contracts as c
from .repository import Repository
from .contracts import PROVIDERS,text
from .codex import Connection,cli_identity
from . import secrets

# Store工作区拥有配置历史，Repository负责只增；秘密值由本机DPAPI工具独立保存为引用。
class Settings:
    # 只建立根路径/Store/Repository引用，不读取秘密或探测账户。
    def __init__(self,root,store):self.root,self.store=Path(root),store;self.repo=Repository(store)
    # 在同通道配置历史中取最大revision，不覆盖先前模型和设置原件。
    def current(self,provider):
        rows=self.repo.list('setting',provider)
        return max(rows,key=lambda r:r['revision'])if rows else None
    # 显示是否配置/启用、模型和计费来源；货币成本未知，不把共享订阅说成免费或无限。
    def public(self):
        ready=self.repo.ready();items=[]
        for name in ('codex_pro','deepseek_api'):
            row=self.current(name)if ready else None
            items.append({'provider':name,'enabled':bool(row and row['enabled']),'model':row['model']if row else None,
                'revision':row['revision']if row else None,'configured':bool(row and(name=='codex_pro'or row.get('secret_ref'))),
                'billing':'共享当前ChatGPT/Codex订阅额度'if name=='codex_pro'else'独立DeepSeek API计费',
                'monetary_cost':None,'known_models':row.get('models',[])if row else []})
        return {'schema':'security-ai-settings-view/1','schema_ready':ready,'providers':items,'other_provider_adapters':'interface_reserved_only',
            'automatic_fallback':False,'automatic_dual_run':False,'secret_returned':False,
            'notice':'Codex为独立本机分析会话，不调用当前开发聊天；共享订阅不代表无限或费用为0。DeepSeek密钥仅本机DPAPI保存。'}
    # 闭合接收两通道及准确模型，事务锁内核expected_revision再追加配置；不隐式换默认模型。
    # 幂等指纹仅含密钥摘要，持久配置只含DPAPI引用；Codex通道不接受API key。
    def save(self,payload,key):
        c.fields(payload,{'provider','enabled','model','api_key','expected_revision'})
        name=payload['provider']
        if type(name)is not str or name not in PROVIDERS or type(payload['enabled'])is not bool:c.fail('AI_PROVIDER','仅启用Codex Pro和DeepSeek API。')
        model=text(payload['model'],120)
        if not all(x.isalnum()or x in '-_./'for x in model):c.fail('AI_MODEL','模型标识无效。')
        api_key=payload['api_key']
        if name=='codex_pro'and api_key is not None:c.fail('AI_CODEX_KEY','Codex Pro通道不接受API key。')
        def op(db):
            self.repo.lock(db,'setting:'+name);rows=self.repo.list('setting',name,db);prev=max(rows,key=lambda r:r['revision'])if rows else None
            if (prev['revision']if prev else None)!=payload['expected_revision']:c.fail('AI_SETTING_CONFLICT','配置已变化，请刷新；旧配置未覆盖。',409)
            secret_ref=prev.get('secret_ref')if prev else None
            if api_key is not None:secret_ref=secrets.put(self.root,self.store.workspace,api_key)
            if name=='deepseek_api'and payload['enabled']and not secret_ref:c.fail('AI_SECRET_REQUIRED','请在本机页面填写DeepSeek密钥，不要发到聊天。',409)
            identity=cli_identity()if name=='codex_pro'else None
            row={'schema':'security-ai-setting/1','id':'ais-'+uuid.uuid4().hex,'workspace':self.store.workspace,'created_at':timestamp(),
                'revision':1+(prev['revision']if prev else 0),'provider':name,'enabled':payload['enabled'],'model':model,
                'secret_ref':secret_ref,'cli':identity,'models':prev.get('models',[])if prev else []}
            if name=='codex_pro'and row['models']and model not in {x['model']for x in row['models']}:c.fail('AI_MODEL_UNAVAILABLE','模型不在上次本机账户目录，未替换成默认值。',409)
            self.repo.insert(db,'setting',name,row);return {'id':row['id'],'revision':row['revision'],'provider':name,'saved':True,'api_key_returned':False}
        return self.store.command(key,'ai.setting',{**payload,'api_key':c.digest(api_key.encode())if type(api_key)is str else None},op)
    # 显式POST才读取Codex账户/模型元数据并创建无推理线程；不是GET，也不发送审查turn。
    # 保留所选模型与旧配置，只追加新元数据版本及本地退出事实。
    def probe(self,key):
        # Explicit metadata command, not GET. It does not send an inference turn.
        def op(db):
            self.repo.lock(db,'setting:codex_pro');rows=self.repo.list('setting','codex_pro',db);prev=max(rows,key=lambda r:r['revision'])if rows else None
            folder=self.root/'runtime/d113/private/codex-probes'/uuid.uuid4().hex;folder.mkdir(parents=True,exist_ok=False)
            identity=cli_identity()
            with Connection(folder,identity,threading.Event(),60)as conn:
                data=conn.account_models();model=next((x['model']for x in data['models']if x['is_default']),None)
                if model is None:c.fail('AI_CODEX_MODELS','账户没有默认可用模型。',503)
                conn.start(model)
            row={'schema':'security-ai-setting/1','id':'ais-'+uuid.uuid4().hex,'workspace':self.store.workspace,'created_at':timestamp(),
                'revision':1+(prev['revision']if prev else 0),'provider':'codex_pro','enabled':prev['enabled']if prev else True,
                'model':prev['model']if prev else model,'secret_ref':None,'cli':identity,'models':data['models']}
            self.repo.insert(db,'setting','codex_pro',row);return {'id':row['id'],'revision':row['revision'],'auth_type':'chatgpt',
                'models':data['models'],'model_calls':0,'metadata_probe':True,'local_exit_confirmed':conn.receipt['local_exit_confirmed']}
        return self.store.command(key,'ai.codex.probe',{'metadata_only':True},op)
