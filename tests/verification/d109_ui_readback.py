# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Low-resource real DB/UI readback ONLY. No native admission or resource bypass."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
import getpass
import json
from pathlib import Path
import subprocess
import sys
import threading
import time
import traceback
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(working_path(ROOT, 'verification')))
from product_console.environment import Environment
from product_console.server import ConsoleServer
from product_console.store import Store
from d108_platform import Client, WORKSPACE, old_identity
from d109_platform import HOME, read, put, install_for_test, verify


def run():
    binding=read(HOME/'d109-candidate-r2-revision3-binding.json');verify(binding)
    out=HOME/'ui-readback-03';out.mkdir(exist_ok=False)
    environment=Environment(ROOT);before_state=environment.status();put(out/'database-before.json',before_state)
    pointer=ROOT/'runtime/security/native-engine/v1/installation.json';old=pointer.read_bytes()
    started=False;server=thread=None;checks=[];ok=False
    log=(out/'service.stderr.log').open('x',encoding='utf8',buffering=1);old_stderr=sys.stderr;sys.stderr=log
    def check(name,value):
        checks.append({'name':name,'ok':bool(value)})
        if not value:raise AssertionError(name)
    try:
        if before_state['state']!='running':put(out/'database-start.json',environment.start());started=True
        root_store=Store.from_root(ROOT,getpass.getuser());before=old_identity(root_store)
        server=ConsoleServer(('127.0.0.1',0),ROOT,store=Store(root_store.connection,WORKSPACE,getpass.getuser()))
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        install_for_test((ROOT/binding['composition_manifest']['path']).parent,out)
        client=Client(server);check('actual_database_role',server.store.healthy()['role']=='d9_console')
        initial=client.call('/tasks')['items']
        reviews=read(HOME/'source-review.json')
        for row in reviews['items']:
            data=client.call('/projects/'+row['snapshot_id']+'/findings?run='+row['task_id'])
            item=next(r for r in data['items'] if r['code']==row['rule_id'] and r['source']==row['source'] and r['start']==row['sink_location']['start'])
            detail=client.call('/projects/'+row['snapshot_id']+'/findings/'+item['id']+'/assessment')
            occurrence=next(r for r in detail['occurrences'] if r['task_id']==row['task_id'])
            check(row['id']+'_review_current',any(r['origin']=='source_review' and r['basis_current'] and r['decision']=='retain_candidate' for r in occurrence['reviews']))
        last=reviews['items'][-1]
        put(out/'browser-target.json',{'origin':server.origin,'snapshot_id':last['snapshot_id'],
            'old_task':last['task_id'],'project_name':'D108 真实来源复用 · NodeGoat v1.4 · 策略v2'})
        result=subprocess.run(['node',str(working_path(ROOT, 'verification/d109_browser.mjs')),str(out)],cwd=ROOT,
            capture_output=True,timeout=120,creationflags=subprocess.CREATE_NO_WINDOW)
        (out/'browser.stdout.log').write_bytes(result.stdout);(out/'browser.stderr.log').write_bytes(result.stderr)
        check('browser_source_review_and_version',result.returncode==0 and read(out/'browser-result.json')['ok'])
        check('no_tasks_created',initial==client.call('/tasks')['items'])
        after=old_identity(root_store);check('root_old_history_unchanged',before==after)
        put(out/'root-history-before.json',before);put(out/'root-history-after.json',after)
        verify(binding);ok=True
    except Exception:
        (out/'failure.log').write_text(traceback.format_exc(),encoding='utf8')
    finally:
        cleanup={'own_database_started':started}
        if server:
            server.shutdown();server.server_close();thread.join(10)
            cleanup['platform_thread_exited']=not thread.is_alive()
        if started:cleanup['database_stop']=environment.stop()
        pointer.write_bytes(old);cleanup['previous_installation_restored']=pointer.read_bytes()==old
        sys.stderr=old_stderr;log.close();put(out/'cleanup.json',cleanup)
        put(out/'result.json',{'ok':ok,'scope':'actual DB/UI readback only; native acceptance pending',
            'checks':checks,'native_tasks_created':0,'target_apps_started':False,'source_execution':False,'model_calls':0,'cleanup':cleanup})
        print(json.dumps({'ok':ok,'checks':len(checks),'result':str(out/'result.json')}))
    return 0 if ok else 1


if __name__=='__main__':raise SystemExit(run())
