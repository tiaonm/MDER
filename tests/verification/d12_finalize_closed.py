# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Explicit evidence-only finalization; never dispatches or restarts execution."""
import argparse
from datetime import datetime,timezone
from hashlib import sha256
import json
from pathlib import Path
import sys
import uuid

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from product_console import __version__
from product_console.execution_activation import require_execution
from product_console.execution_core import D12Repository
from product_console.store import Store,StoreError


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-id',required=True)
    parser.add_argument('--execute',action='store_true')
    args=parser.parse_args()
    store=Store.from_root(ROOT,'local-evidence-service')
    repo=D12Repository(store,ROOT)
    before=repo.detail(args.run_id)
    if not args.execute:
        print(json.dumps({'execution_state':before['execution_state'],'cleanup_state':before['cleanup_state'],
                          'message':'仅回读；未核准提交。--execute仍须通过原签名、原进程世代已停、封存字节和原生事务屏障。',
                          'source_requests':0,'execution_dispatched':False},ensure_ascii=False))
        return 0
    require_execution(ROOT)
    folder=ROOT/'runtime/d12/evidence-finalization'/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:8])
    folder.mkdir(parents=True)
    value={'run_id':args.run_id,'commit_processor_version':__version__,
           'entry_source_sha256':sha256(Path(__file__).read_bytes()).hexdigest(),
           'started_at':datetime.now(timezone.utc).isoformat(),'new_source_requests':0,'execution_dispatched':False,
           'before':{k:before[k] for k in ('execution_state','cleanup_state','row_version')}}
    try:
        after=repo.finalize_closed_receipt(args.run_id)
        value.update(passed=after['execution_state'] in ('completed','error','cancelled') and after['cleanup_state']=='cleaned',
                     after={k:after[k] for k in ('execution_state','cleanup_state','row_version')},
                     observation_id=after['observation']['observation_id'])
    except StoreError as exc:
        value.update(passed=False,error_code=exc.code,error_message=exc.message,responsibility_retained=True)
    finally:
        value['finished_at']=datetime.now(timezone.utc).isoformat()
        (folder/'result.json').write_text(json.dumps(value,ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps({'passed':value.get('passed',False),'result':str(folder/'result.json'),'error_code':value.get('error_code')},ensure_ascii=False))
    return 0 if value.get('passed') else 1


if __name__=='__main__':raise SystemExit(main())
