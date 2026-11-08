# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Stop only the recorded D11 UI engineering instance, then verify real exit."""
from pathlib import Path
from datetime import datetime,timezone
import http.cookiejar,json,socket,sys,time,uuid
from urllib.request import Request,build_opener,HTTPCookieProcessor
import psutil
ROOT=Path(__file__).resolve().parents[2]
folders=sorted((ROOT/'runtime/d11/ui-server').glob('*/owner.json'),key=lambda p:p.stat().st_mtime)
if not folders:raise SystemExit('NO_UI_OWNER')
path=folders[-1];owner=json.loads(path.read_text(encoding='utf-8'))
url=owner['url']
if url!='http://127.0.0.1:18770' or owner['workspace']!='d11-browser-engineering':raise SystemExit('UI_OWNER_PROFILE_MISMATCH')
proc=psutil.Process(owner['pid'])
if abs(proc.create_time()-owner['create_time'])>.01 or not any('d11_ui_server.py' in part for part in proc.cmdline()):raise SystemExit('UI_PROCESS_OWNER_MISMATCH')
client=build_opener(HTTPCookieProcessor(http.cookiejar.CookieJar()))
client.open(url+'/').read()
session=json.load(client.open(url+'/api/session'))
if any(session[key]!=owner[key] for key in ('pid','create_time','instance_id','workspace')):raise SystemExit('UI_HTTP_OWNER_MISMATCH')
request=Request(url+'/api/local/shutdown',data=b'{}',method='POST',headers={'Origin':url,'Content-Type':'application/json','X-Console-CSRF':session['csrf_token'],'Idempotency-Key':str(uuid.uuid4())})
ack=json.load(client.open(request))
deadline=time.monotonic()+10
def original_present():
    try:return abs(psutil.Process(owner['pid']).create_time()-owner['create_time'])<=.01
    except psutil.NoSuchProcess:return False
while time.monotonic()<deadline:
    if not original_present():break
    time.sleep(.05)
gone=not original_present()
with socket.socket() as probe:
    probe.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1);probe.bind(('127.0.0.1',18770))
journal=json.loads(path.with_name('exit.json').read_text(encoding='utf-8'))
passed=gone and journal['requests_drained'] and journal['active_requests']==0
result={'schema':'d11-ui-stop/v1','recorded_at':datetime.now(timezone.utc).isoformat(),'owner':owner,'ack':ack,'original_process_absent':gone,'port_free':True,'exit':journal,'passed':passed}
out=path.with_name('stop-readback.json');out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
print(json.dumps({'passed':passed,'result':str(out)},ensure_ascii=False))
raise SystemExit(0 if passed else 1)
