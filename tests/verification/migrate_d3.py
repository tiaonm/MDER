# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Apply append-only D3 migration to the existing owned experiment cluster."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
from datetime import datetime,timezone
import hashlib
import json
from pathlib import Path
from uuid import uuid4
import psycopg

ROOT=Path(__file__).resolve().parents[2]


def main():
    config=json.loads((ROOT/'runtime/d2/control-secrets/db.json').read_text(encoding='utf-8'))
    admin=config['admin']
    assert config['profile']=='d2-local-windows-v1'
    assert admin['host']=='127.0.0.1' and admin['port']==15432 and admin['dbname']=='quality_d2'
    files=sorted((working_path(ROOT, 'platform/migrations')).glob('*.sql'))
    hashes={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
    applied=[]
    with psycopg.connect(**admin) as c:
        assert Path(c.execute('SHOW data_directory').fetchone()[0]).samefile(ROOT/'runtime/d2/postgres')
        known=dict(c.execute('SELECT name,sha256 FROM d2.schema_migrations').fetchall())
        if set(known)-set(hashes) or any(hashes[name]!=value for name,value in known.items()):raise RuntimeError('APPLIED_MIGRATION_CHANGED')
        for path in files:
            if path.name not in known:
                if path.name!='0003_d3.sql':raise RuntimeError('UNAPPROVED_D3_MIGRATION')
                c.execute(path.read_text(encoding='utf-8'));applied.append(path.name)
                c.execute('INSERT INTO d2.schema_migrations(name,sha256) VALUES(%s,%s)',(path.name,hashes[path.name]))
    output=ROOT/'runtime/d3/migrations';output.mkdir(parents=True,exist_ok=True)
    record=output/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid4().hex[:8]+'.json')
    body={'recorded_at':datetime.now(timezone.utc).isoformat(),'applied':True,'newly_applied':applied,
          'migration_sha256':hashes,'old_d2_migration_record_preserved':True}
    with record.open('x',encoding='utf-8') as stream:json.dump(body,stream,indent=2);stream.write('\n')
    print(json.dumps({**body,'record':str(record)}))


if __name__=='__main__':main()
