# DeepSeek专用子进程入口；父进程使用-I/-B启动，并负责外部取消、限时和回收。
"""Single DeepSeek invocation; private secret decrypted only in the owned child."""
import sys
import json
import threading
from pathlib import Path

# 只允许本根runtime/security/ai/v1下两级工作区/任务目录，从已固定文件读取上下文与配置。
# 此子进程只处理一次调用并写provider.json；不承担自动重试、跨供应商切换或正式判定。
def main():
    root=Path(sys.argv[1]).resolve();directory=Path(sys.argv[2]).resolve()
    sys.path.insert(0,str(root/'src'))
    from product_console.security.ai.deepseek import DeepSeekProvider
    from product_console.security.contracts import encoded
    if directory.parent.parent!=(root/'runtime/security/ai/v1').resolve():raise RuntimeError('AI_WORKER_SCOPE')
    context=json.loads((directory/'context.json').read_bytes());settings=json.loads((directory/'worker-settings.json').read_bytes())
    value=DeepSeekProvider().run(context,settings,directory,threading.Event())
    (directory/'provider.json').write_bytes(encoded(value))
    print('AI_WORKER_COMPLETE',flush=True)

if __name__=='__main__':main()
