# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Registered D12 stop/start persistence check; refuses active native responsibility."""
from datetime import datetime,timezone
from hashlib import sha256
import json
from pathlib import Path
import sys
import uuid
from psycopg import sql

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from product_console.__main__ import ConsoleLifecycle
from product_console.store import Store,canonical
from product_console.execution_core import D12Repository,ExecutionManager
from verification.d11_lifecycle_checks import snapshots,run_phase


def core_snapshot(store):
    result={}
    with store.connect() as db:
        db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
        tables=db.execute("SELECT tablename FROM pg_tables WHERE schemaname='d12_core' ORDER BY tablename").fetchall()
        for row in tables:
            table=row['tablename']
            # PostgreSQL's JSON representation normalizes native UUIDs before
            # Python canonical serialization; the empty-table check missed this.
            rows=db.execute(sql.SQL('SELECT row_to_json(t) AS body FROM d12_core.{} t').format(sql.Identifier(table))).fetchall()
            rows=sorted([row['body'] for row in rows],key=canonical)
            result[table]={'count':len(rows),'sha256':sha256(canonical(rows).encode()).hexdigest()}
    return result


def main():
    store=Store.from_root(ROOT,'D12生命周期检查')
    if ExecutionManager(D12Repository(store,ROOT)).has_active():
        raise RuntimeError('NATIVE_RESPONSIBILITY_REMAINS_REFUSE_STOP')
    directory=ROOT/'runtime/d12/lifecycle-checks'/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:8])
    directory.mkdir(parents=True)
    before={'product':snapshots(store),'core':core_snapshot(store)}
    (directory/'before.json').write_text(json.dumps(before,ensure_ascii=False,indent=2),encoding='utf-8')
    phases=[]
    run_phase(directory,'stop',1,phases)
    run_phase(directory,'start',2,phases)
    after={'product':snapshots(store),'core':core_snapshot(store)}
    (directory/'after.json').write_text(json.dumps(after,ensure_ascii=False,indent=2),encoding='utf-8')
    status=ConsoleLifecycle(ROOT).status()
    value={'passed':before==after and status.get('ok') is True,'product_and_native_objects_unchanged':before==after,'phases':phases,'final_status':status,'source_requests':0,'target_access':0}
    (directory/'result.json').write_text(json.dumps(value,ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps({'result':str(directory/'result.json'),'passed':value['passed']},ensure_ascii=False))
    if not value['passed']:raise SystemExit(1)


if __name__=='__main__':main()
