"""Download bounded public reference files only. No engine, target, or service."""
from pathlib import Path
from datetime import datetime,timezone
import hashlib,json,urllib.request,urllib.error,traceback,time

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'tools/security-engines/semgrep-offline-a1/0.1.0-rc1'
LOG=ROOT/'runtime/d46/freeze-20261031-v1/acquisition'
MAX=2*1024*1024

def save(p,data):
    p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('xb') as f:f.write(data)

def encoded(v):return (json.dumps(v,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode()

def get(name,url,accept='application/octet-stream'):
    require=url.startswith(('https://raw.githubusercontent.com/semgrep/','https://api.github.com/repos/semgrep/','https://semgrep.dev/'))
    assert require and not (OUT/name).exists(),'origin/exclusive output'
    started=datetime.now(timezone.utc).isoformat()
    try:
        request=urllib.request.Request(url,headers={'Accept':accept,'User-Agent':'D46-reference-freeze/1.0'})
        with urllib.request.urlopen(request,timeout=45) as response:
            assert response.geturl().startswith(('https://raw.githubusercontent.com/semgrep/','https://api.github.com/repos/semgrep/','https://semgrep.dev/')),'redirect origin'
            data=response.read(MAX+1);assert len(data)<=MAX,'reference byte limit'
            record={'url':url,'final_url':response.geturl(),'started_at':started,'finished_at':datetime.now(timezone.utc).isoformat(),
                'status':response.status,'content_type':response.headers.get('Content-Type'),'etag':response.headers.get('ETag'),
                'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest(),'local_path':(OUT/name).relative_to(ROOT).as_posix(),
                'purpose':'public reference material, not engine execution','authentication':'none'}
        save(OUT/name,data);save(LOG/(name.replace('/','__')+'.receipt.json'),encoded(record))
        print(json.dumps({k:record[k] for k in ('local_path','status','bytes','sha256')}),flush=True)
        return data
    except Exception:
        save(LOG/(name.replace('/','__')+'.'+str(time.time_ns())+'.failure.txt'),traceback.format_exc().encode());raise

def main():
    source_ref='v1.179.0'
    save(OUT/'upstream/source-ref.json',encoded({'tag':source_ref,'commit':None,'pin_method':'exact downloaded content SHA256, not tag immutability',
        'reason':'unauthenticated GitHub tag metadata API rate limited; API not retried','retrieved_at':datetime.now(timezone.utc).isoformat()}))
    paths=['cli/src/semgrep/core_runner.py','cli/src/semgrep/config_resolver.py','cli/src/semgrep/semgrep_core.py','cli/src/semgrep/commands/scan.py','cli/src/semgrep/rule_lang.py','LICENSE']
    for path in paths:get('upstream/'+path,'https://raw.githubusercontent.com/semgrep/semgrep/'+source_ref+'/'+path)
    payload=get('registry/response.json','https://semgrep.dev/c/p/semgrep-rule-lints','application/json')
    value=json.loads(payload);config=value if 'rules' in value else value['rule_config']
    raw=config.encode('utf-8') if isinstance(config,str) else encoded(config)
    save(OUT/'metachecks.yaml',raw)
    get('licenses/registry-rules-license.html','https://semgrep.dev/legal/rules-license','text/html')
    get('licenses/community-repository-LICENSE','https://raw.githubusercontent.com/semgrep/semgrep-rules/develop/LICENSE')
    save(LOG/'complete.json',encoded({'completed':True,'engine_runs':0,'engine_tag':source_ref,'engine_commit':None,'metachecks_sha256':hashlib.sha256(raw).hexdigest(),
        'registry_ref':'p/semgrep-rule-lints','kind':'retrieval-time snapshot, frozen by exact bytes; no immutable registry version claim'}))

if __name__=='__main__':main()
