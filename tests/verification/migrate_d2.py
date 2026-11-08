# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Apply only append migrations to this task's new controlled PostgreSQL cluster."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
from datetime import datetime,timezone
import hashlib
import json
from pathlib import Path
import psycopg

ROOT=Path(__file__).resolve().parents[2]


def main():
    config=json.loads((ROOT/'runtime/d2/control-secrets/db.json').read_text(encoding='utf-8'))
    assert config['profile']=='d2-local-windows-v1'
    admin=config['admin']
    assert admin['host']=='127.0.0.1' and admin['port']==15432 and admin['dbname']=='quality_d2'
    files=sorted((working_path(ROOT, 'platform/migrations')).glob('*.sql'))
    hashes={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
    applied=[]
    with psycopg.connect(**admin) as c:
        directory=c.execute('SHOW data_directory').fetchone()[0]
        assert Path(directory).samefile(ROOT/'runtime/d2/postgres')
        managed=c.execute("SELECT to_regclass('d2.schema_migrations')").fetchone()[0]
        if managed:
            known=dict(c.execute('SELECT name,sha256 FROM d2.schema_migrations').fetchall())
            if any(name not in hashes or hashes[name]!=value for name,value in known.items()):
                raise RuntimeError('APPLIED_MIGRATION_CHANGED')
        else:
            if c.execute("SELECT to_regclass('d2.entities')").fetchone()[0]:
                raise RuntimeError('UNMANAGED_D2_SCHEMA')
            known={}
        for p in files:
            if p.name not in known:
                c.execute(p.read_text(encoding='utf-8'))
                applied.append(p.name)
        for name in applied:
            c.execute('INSERT INTO d2.schema_migrations(name,sha256) VALUES(%s,%s)',(name,hashes[name]))
    body={'recorded_at':datetime.now(timezone.utc).isoformat(),'applied':True,'newly_applied':applied,'migration_sha256':hashes}
    (ROOT/'runtime/d2/migration_check.json').write_text(json.dumps(body,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(body))


if __name__=='__main__':main()
