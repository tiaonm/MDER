# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D75 bounded Windows-only repair checks; never Docker/native/target startup."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
from pathlib import Path
import argparse
import hashlib
import json
import os
import sys
import time
import traceback

ROOT=Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:sys.path.insert(0,str(ROOT))
from verification.e2b_acceptance_v2.receipts import write_json,identity
from verification.e2b_acceptance_v2.resources import WindowsJob
from verification.e2b_acceptance_v2.policy import Denied,ScriptPolicy,guarded_popen


def selection(group):
    p=json.loads((ROOT/'规划/冻结计划/D73_E2B_case_plan_v1.json').read_bytes())
    inv=json.loads((working_path(ROOT, 'verification/e2b_acceptance_v2/case_inventory.json')).read_bytes())
    if group=='public':
        import ast
        source=working_path(ROOT, 'verification/semantic_revision1/test_closure.py')
        node=ast.parse(source.read_text('utf-8'))
        cls=next(n for n in node.body if isinstance(n,ast.ClassDef) and n.name=='ClosureRevisionTests')
        return ['verification.semantic_revision1.test_closure.ClosureRevisionTests.'+n.name for n in cls.body if isinstance(n,ast.FunctionDef) and n.name.startswith('test_c')]
    if group=='legacy':return inv['R2_P']
    if group=='E':return [x['method_id'] for x in p['E_methods'] if x['R1_selected']]
    if group=='M':return inv['R1_M']
    raise Denied('unknown named group')


def stage(group,out):
    os.environ['E2B_STAGE_TMP']=str(out/'tmp');(out/'tmp').mkdir()
    import subprocess
    if group=='legacy':
        import ast
        node=ast.parse((working_path(ROOT, 'verification/semantic_protocol_v1/test_no_side_effects.py')).read_text('utf-8'))
        snippets=[n.args[0].value for n in ast.walk(node) if isinstance(n,ast.Call)
                  and isinstance(n.func,ast.Attribute) and n.func.attr=='child' and n.args
                  and isinstance(n.args[0],ast.Constant) and isinstance(n.args[0].value,str)]
        scripts={'legacy.'+str(i):hashlib.sha256(('import sys\nsys.path.insert(0,'+repr(str(ROOT))+')\n'+s).encode()).hexdigest() for i,s in enumerate(snippets)}
        policy=ScriptPolicy(sys.executable,scripts,allowed=True,maximum=6,cwd=ROOT)
    elif group=='E':
        inv=json.loads((working_path(ROOT, 'verification/e2b_acceptance_v2/case_inventory.json')).read_bytes())
        from verification.e2b_acceptance_v2.receipts import identity_probe_commands
        commands=identity_probe_commands(ROOT,sys.executable,inv['E_probe_templates'],inv['E_probe_templates'])
        policy=ScriptPolicy(sys.executable,{},allowed=True,maximum=2,commands=commands,cwd=ROOT)
    else:policy=ScriptPolicy(sys.executable,{},allowed=False)
    subprocess.Popen=guarded_popen(subprocess.Popen,policy)
    from verification.e2b_acceptance_v2.run_once import named_methods,_audit
    _audit(out)
    names=selection(group)
    write_json(out/'selection.json',{'group':group,'names':names,'count':len(names)})
    # Repair diagnostics finish the exact finite method list to expose adjacent
    # ordinary defects together. Official runtime stages retain failfast=True.
    ok=named_methods(names,out,failfast=False)
    expected={'public':0,'legacy':6,'E':2,'M':0}[group]
    ok=ok and policy.reserved==expected and policy.creation_errors==0
    write_json(out/'group-result.json',{'group':group,'passed':ok,'planned':len(names),
        'probes':{'reserved':policy.reserved,'created':policy.created,'creation_errors':policy.creation_errors}})
    return 0 if ok else 1


def main():
    p=argparse.ArgumentParser();p.add_argument('group',choices=('public','legacy','E','M'));p.add_argument('run');p.add_argument('--stage',action='store_true');a=p.parse_args()
    run=Path(a.run).resolve()
    if not run.is_relative_to(ROOT/'runtime/d75'):raise Denied('owned D75 run required')
    if a.stage:
        try:return stage(a.group,run)
        except BaseException:
            write_json(run/'stage-failure-original.json',{'traceback':traceback.format_exc()});return 1
    if sys.version_info[:3]!=(3,12,3) or os.name!='nt':raise Denied('fixed Windows CPython3.12.3 required')
    run.mkdir(parents=True,exist_ok=False)
    scope=ROOT/'runtime/d75/closure-repair-20261101-v1/scope.json'
    write_json(run/'approval.json',{'scope':identity(ROOT,scope.relative_to(ROOT).as_posix()),'request':json.loads(scope.read_bytes())['request'],'group':a.group,'retry':'separate original required; at most6 per group'})
    members=[]
    for base in ('engine_protocol/semantic_revision1','verification/semantic_revision1','verification/e2b_acceptance_v2','security_engine/semantics'):
        members.extend(identity(ROOT,q.relative_to(ROOT).as_posix()) for q in sorted((ROOT/base).glob('*')) if q.is_file())
    for q in sorted((working_path(ROOT, 'verification/security_engine_v2')).glob('*semantic_bridge*')):
        if q.is_file():members.append(identity(ROOT,q.relative_to(ROOT).as_posix()))
    for q in sorted((working_path(ROOT, 'verification/security_engine_v2/fixtures')).glob('*semantic_bridge*')):
        if q.is_file():members.append(identity(ROOT,q.relative_to(ROOT).as_posix()))
    write_json(run/'input-identities.json',{'members':members})
    for item in members:
        src=ROOT/item['path'];dest=run/'source-originals'/item['path']
        dest.parent.mkdir(parents=True,exist_ok=True)
        with dest.open('xb') as f:f.write(src.read_bytes())
    argv=[sys.executable,'-I','-X','utf8','-B',str(Path(__file__).resolve()),a.group,str(run),'--stage']
    receipt=WindowsJob(run,write_json).execute('subject',argv,timeout=120,memory=536870912,active=4,native_total=20 if a.group=='legacy' else 12)
    write_json(run/'os-exit.json',receipt)
    changes=[x['path'] for x in members if identity(ROOT,x['path'])!=x]
    write_json(run/'after-inputs.json',{'changed':changes})
    result=json.loads((run/'group-result.json').read_bytes()) if (run/'group-result.json').exists() else {'passed':False}
    passed=(result['passed'] and receipt['exit_code']==0 and receipt['root_exited'] and receipt['tree_empty']
            and receipt['handles_closed'] and receipt['stop_reason'] is None and not changes)
    write_json(run/'result.json',{'passed':passed,'group':a.group,'process':receipt,'methods':result,'input_drift':changes,'Docker':0,'models':0,'targets':0})
    print(json.dumps({'passed':passed,'group':a.group,'run':str(run),'exit_code':receipt['exit_code']}))
    return 0 if passed else 1


if __name__=='__main__':raise SystemExit(main())
