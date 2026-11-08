# 固定模型通道注册表；添加配置不能导入任意类或把失败任务自动切到另一个供应商。
"""Small extension point. Only these two product routes are registered."""
from typing import Protocol
from .codex import CodexProvider

# 统一上下文、配置、原件目录、取消信号和自有进程登记回调的调用约定。
class ProviderAdapter(Protocol):
    name:str
    # Protocol只描述接口；是否退出、远端是否取消仍须具体适配器提供可核事实。
    def run(self,context,settings,directory,cancel,on_spawn=None): ...

# DeepSeek经自有子进程监督入口运行，使密钥解封与退出责任同共享桌面进程分开。
class DeepSeekOwnedProvider:
    name='deepseek_api'
    # 延迟导入监督器，传递本根/本任务目录及取消信号，不在注册时发外部请求。
    def run(self,context,settings,directory,cancel,on_spawn=None):
        from .supervisor import run
        return run(settings['root'],directory,context,settings,cancel,on_spawn)

PROVIDERS={'codex_pro':CodexProvider,'deepseek_api':DeepSeekOwnedProvider}
# 仅返回固定注册键；列出通道不等于本机已配置密钥、预算或真实验收通过。
def registered():return tuple(PROVIDERS)
