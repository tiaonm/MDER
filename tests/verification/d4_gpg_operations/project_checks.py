"""Run only the approved real-project acceptance client against frozen RC7."""
import argparse
import ast
import json
import re
from uuid import UUID

from pathlib import Path
import hashlib
try:from .transport import run_python
except ImportError:from transport import run_python

def templates():
    path=Path(__file__).with_name('execution-templates.json');raw=path.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=TEMPLATE_SHA:raise ValueError('original execution templates changed')
    value=json.loads(raw)
    if value.get('schema')!='d4-gpg-v1-original-execution-templates/v1':raise ValueError('original execution template shape changed')
    return value['GUEST'],value['PREFIX']
TEMPLATE_SHA='e9f28db5f79adf237dbc92fe995a4e869253e160cf3c3a15516824bcc486e70b'

BASELINE = '8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53'
EXPECTED_FILES = 46


def build(project, baseline_run_id=None, environment_binding=None, environment_binding_sha256=None):
    if (type(BASELINE) is not str or re.fullmatch(r"[0-9a-f]{64}", BASELINE) is None
            or type(EXPECTED_FILES) is not int or not 1 <= EXPECTED_FILES <= 128):
        raise ValueError('explicit frozen RC7 baseline required before any task I/O')
    if project not in ('inventree', 'paperless'):
        raise ValueError('only the two approved real projects are allowed')
    if baseline_run_id is not None and (project != 'inventree' or str(UUID(baseline_run_id)) != baseline_run_id):
        raise ValueError('only a canonical first-project flow retest is allowed')
    if (type(environment_binding) is not str or re.fullmatch(r'/srv/quality-platform-d4-6a76cca0b89a/environment-preparations/rc7-gpg-v1/[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}/environment-binding.json',environment_binding) is None
            or type(environment_binding_sha256) is not str or re.fullmatch('[0-9a-f]{64}',environment_binding_sha256) is None):
        raise ValueError('real gpg ready environment binding required before task IO')
    GUEST,PREFIX=templates()
    common = PREFIX.replace("rc4", "rc7").split("\nfor p in (root/'owner.json'", 1)[0]
    common = common.replace("operator/runtime-rc7", "operator/normal-runtime-rc7-gpg-v1")
    common = common.replace("'recovery-rc7-'+phase+", "'project-checks-rc7-gpg-v1-'+phase+").replace('PHASE', repr(project))
    setup = r'''
import hashlib
sys.path.insert(0,str(tools));import gpg_binding
assert hashlib.sha256((tools/'gpg_binding.py').read_bytes()).hexdigest()=='630fc325c6bc60d10840f0c402e670c62e7038445956e03786bf1aaefbf7907d'
gpg_binding.validate_environment_binding(ENVIRONMENT_BINDING_PATH,ENVIRONMENT_BINDING_SHA)
assert hashlib.sha256((tools/'run_d4_checks.py').read_bytes()).hexdigest()=='ce788650a80910b88ed08af96f1f71f0b9aacfc9c82ef069d08ae76d08624da8'
project=phase
assert hashlib.sha256(baseline.read_bytes()).hexdigest()==BASELINE_DIGEST
actual={p.relative_to(release).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in release.rglob('*') if p.is_file()}
assert actual==json.loads(baseline.read_bytes())['files'] and len(actual)==FROZEN_FILE_COUNT
client_path=root/'client-secrets/rc7-gpg-v1'/project/'verifier.json'
client=json.loads(client_path.read_bytes())
assert set(client)=={'url','cert','key','ca','project_ref','scope_id'} and client['url']=='https://127.0.0.1:18553' and client['project_ref']==project
for key,filename in {'cert':'service.pem','key':'service.key.pem','ca':'ca.pem'}.items():
 assert pathlib.Path(client[key])==client_path.parent/filename
ready_binding=None
for role,path in [('control',root/'control-secrets/rc7-gpg-v1/settings.ready-v1.json'),('supervisor',root/'supervisor-secrets/rc7-gpg-v1'/project/'settings.ready-v1.json')]:
 value=json.loads(path.read_bytes())
 assert value['platform_root']==str(release) and value['baseline_path']==str(baseline)
 registry=pathlib.Path(value['registry_path'])
 assert registry.name=='registry.ready.json' and registry.parent.parent==root/'environment-preparations/rc7-gpg-v1'
 assert not any(p.is_symlink() for p in (registry,*registry.parents))
 assert hashlib.sha256(registry.read_bytes()).hexdigest()==value['registry_sha256']
 binding=(str(registry),value['registry_sha256'])
 assert ready_binding is None or binding==ready_binding
 ready_binding=binding
out=root/'acceptance/rc7-gpg-v1'/project;out.mkdir(parents=True,exist_ok=True,mode=0o700)
for p in (root/'owner.json',release,baseline,tools,client_path,root/'store/rc7-gpg-v1',*[pathlib.Path(client[k]) for k in ('cert','key','ca')]):mount(p)
mount(out,True);network='host'
command=['/usr/local/bin/python3.12','-B',str(tools/'run_d4_checks.py'),'--client-settings',str(client_path),'--platform-root',str(release),'--baseline-path',str(baseline),'--store-root',str(root/'store/rc7-gpg-v1'),'--output-root',str(out),'--execute']
if BASELINE_RUN is not None:command+=['--entry','flow','--baseline-run-id',BASELINE_RUN]
'''.replace('BASELINE_DIGEST', repr(BASELINE)).replace('BASELINE_RUN', repr(baseline_run_id)).replace('FROZEN_FILE_COUNT', repr(EXPECTED_FILES)).replace('ENVIRONMENT_BINDING_PATH',repr(environment_binding)).replace('ENVIRONMENT_BINDING_SHA',repr(environment_binding_sha256))
    suffix = 'nonce=uuid.uuid4().hex\n' + GUEST.split('nonce=uuid.uuid4().hex\n', 1)[1]
    suffix = suffix.replace("for p,rw in plan['mounts'].items():argv+=['--mount','type=bind,src='+p+',dst='+p+('' if rw else ',readonly')]",
        "for p,record in plan['mounts'].items():\n  source,rw=record;argv+=['--mount','type=bind,src='+source+',dst='+p+('' if rw else ',readonly')]")
    # Three sequential entries each retain their original per-Run deadline and
    # the approved cleanup window; the outer client must not truncate them.
    client_limit = 2100 if baseline_run_id is not None else 6000
    suffix = suffix.replace('timeout=150', 'timeout=' + str(client_limit)).replace(
        'time.monotonic()+160', 'time.monotonic()+' + str(client_limit + 15))
    script = common + setup + suffix
    ast.parse(script)
    return script


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('project', choices=('inventree', 'paperless'))
    p.add_argument('--baseline-run-id')
    p.add_argument('--environment-binding')
    p.add_argument('--environment-binding-sha256')
    p.add_argument('--execute', action='store_true')
    a = p.parse_args(argv)
    if not a.execute:
        print(json.dumps({'prepared_only': True, 'task_io': 0, 'project_executions': 0})); return 0
    script = build(a.project, a.baseline_run_id,a.environment_binding,a.environment_binding_sha256)
    r = run_python(script, label='project-checks-rc7-gpg-v1-' + a.project, timeout_seconds=30)
    print(json.dumps({'dispatch_only': True, 'exit_code': r['exit_code'], 'diagnostics': r['diagnostics'],
        'launch': json.loads(r['stdout']) if r['exit_code'] == 0 and not r['timed_out'] else None}, ensure_ascii=False))
    return 0 if r['exit_code'] == 0 and not r['timed_out'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
