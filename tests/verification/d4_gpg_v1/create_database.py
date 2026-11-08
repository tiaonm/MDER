"""Create only the fresh gpg-v1 DB in the existing PG cluster; no migration/run.

Default is zero task I/O. Existing database means refusal, never drop or repair.
"""
import argparse,json,sys
try:from . import gpg_binding as b
except ImportError:import gpg_binding as b


def validate_credentials(old_admin,new_admin,new_control,old_control):
    for value,user in ((old_admin,'d4_admin'),(old_control,'d2_control')):
        b.require(set(value)=={'host','port','dbname','user','password'}
            and {key:value[key] for key in ('host','port','dbname','user')}=={
                'host':'127.0.0.1','port':15442,'dbname':'quality_d4','user':user}
            and type(value['password']) is str and value['password'],'GPG_ORIGINAL_CLUSTER_CREDENTIAL_REFERENCE_REQUIRED')
    b.require(new_admin=={**old_admin,'dbname':b.DATABASE} and new_control=={**old_control,'dbname':b.DATABASE},
        'GPG_ONLY_FRESH_DATABASE_NAME_ALLOWED')


def execute():
    b.require(sys.platform=='linux' and sys.dont_write_bytecode,'GPG_DESIGNATED_LINUX_B_REQUIRED');b.approved()
    credentials=[]
    try:
        admin=b.decode(b.read(b.ROOT/'preparation-secrets/db-admin.json'))
        old_control=b.decode(b.read(b.ROOT/'control-secrets/db.json'))['control']
        new_admin=b.decode(b.read(b.ROOT/'preparation-secrets'/b.REVISION/'db-admin.json'))
        new_control=b.decode(b.read(b.ROOT/'control-secrets'/b.REVISION/'db.json'))['control']
        credentials=[admin,old_control,new_admin,new_control]
        validate_credentials(admin,new_admin,new_control,old_control)
        import psycopg
        from psycopg import sql
        with psycopg.connect(**admin,connect_timeout=3,autocommit=True) as db:
            db.execute("SET statement_timeout='5000ms'");db.execute("SET lock_timeout='1000ms'")
            b.require(db.execute('SELECT current_database(),current_user').fetchone()==('quality_d4','d4_admin'),
                'GPG_ACTUAL_ADMIN_CONNECTION_DIFFERS')
            b.require(db.execute('SELECT 1 FROM pg_database WHERE datname=%s',(b.DATABASE,)).fetchone() is None,
                'GPG_FRESH_DATABASE_ALREADY_EXISTS_NO_REPAIR')
            db.execute(sql.SQL('CREATE DATABASE {} OWNER {}').format(sql.Identifier(b.DATABASE),sql.Identifier('d4_admin')))
        print(json.dumps({'created_database':b.DATABASE,'original_databases_modified':False,'roles_modified':False,'project_executions':0}));return 0
    finally:
        for value in credentials:value.clear()


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute',action='store_true');a=p.parse_args(argv)
    if not a.execute:print(json.dumps({'prepared_only':True,'task_reads':0,'task_writes':0,'database_changes':0}));return 0
    return execute()


if __name__=='__main__':raise SystemExit(main())
