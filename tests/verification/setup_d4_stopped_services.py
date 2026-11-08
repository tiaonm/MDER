"""Start the fixed stopped/removed RC5 management pair; inert by default.

Reuse the existing trusted Supervisor host PID/cgroup observation profile.
No application Run, migration, signal, stop, remove or recovery is dispatched.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import socket
from types import SimpleNamespace

from prepare_d4_stopped_profile import ROOT, PROFILE, MODE, bound, regular, require, release, sha
from setup_d4_linux import Operator, process_identity, save

IMAGE = 'sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea'

def plans(final_baseline):
    current = release('0.4.0rc5', final_baseline)
    manifest = json.loads(bound(PROFILE/'preparation-manifest.json'))
    require(manifest['management_binding']==current, 'frozen preparation binding differs')
    for path, digest in manifest['files'].items(): bound(Path(path), digest)
    c = json.loads(bound(PROFILE/'control-settings.json'))
    s = json.loads(bound(PROFILE/'supervisor-settings.json'))
    case = json.loads(bound(PROFILE/'case.json', c['case_sha256']))
    require(c['mode']==s['mode']==MODE and c['host']==s['host']=='127.0.0.1'
        and c['port']==18557 and s['port']==18558, 'fixed new management mode/ports required')
    common = [ROOT/'owner.json', PROFILE/'case.json', Path(current['platform_root']), Path(current['baseline_path']),
        Path(case['source_release']['platform_root']),Path(case['source_release']['baseline_path']),
        Path(case['approval']['path']), *(Path(v['path']) for v in case['original'].values()),
        *(Path(v) for v in case['original_supervisor'].values()), Path(case['original_intake_root'])]
    all_plans=[]
    for role, settings, is_proof in [('stopped-rc5-proof',s,True),('stopped-rc5-control',c,False)]:
        settings_path=PROFILE/('supervisor-settings.json' if is_proof else 'control-settings.json')
        mounts={}
        def mount(path, rw=False):
            path=regular(path);require(path.exists(), 'declared mount missing')
            require(path not in mounts or mounts[path]==rw, 'mount read/write conflict');mounts[path]=rw
        for path in common:mount(path)
        mount(settings_path)
        for key in ('cert','key','ca','receipt_public_key'):mount(Path(settings[key]))
        if is_proof:
            mount(Path(s['receipt_private_key']))
            mount(Path(s['proof_root']),True);mount(Path(s['docker_config_dir']),True)
        else:
            for key in ('db_file','grant_public_key','registry_path'):mount(Path(c[key]))
            mount(Path(c['evidence_root']),True)
            mount(Path(c['management_proof_root']),True);mount(Path(c['supervisor_proof_root']))
            registry=json.loads(bound(Path(c['registry_path']),c['registry_sha256']))
            # This management case does not inspect the second project's tree.
            value=registry['projects']['inventree']
            require(value['source_root']==case['original_supervisor']['source_root'], 'original project source changed')
            mount(Path(value['config_dir']))
        options=['--entrypoint','/usr/local/bin/python3.12','--workdir','/','--user','0:0',
            '--read-only','--ipc','none','--cap-drop','ALL','--memory','512m','--pids-limit','128','--cpus','1',
            '--env','PYTHONPATH='+str(Path(current['platform_root'])/'src'),'--env','PYTHONDONTWRITEBYTECODE=1']
        if is_proof:
            options += ['--pid','host','--cgroupns','host',
                '--mount','type=bind,src=/usr/bin/docker,dst=/usr/bin/docker,readonly',
                '--mount','type=bind,src=/var/run/docker.sock,dst=/var/run/docker.sock']
        for path,rw in sorted(mounts.items(),key=lambda v:str(v[0])):
            options+=['--mount','type=bind,src='+str(path)+',dst='+str(path)+('' if rw else ',readonly')]
        module='quality_platform.d4_recovery_proof' if is_proof else 'quality_platform.d4_recovery_control'
        command=['-B','-m',module,'--settings',str(settings_path)]
        all_plans.append((role,settings,options,command,mounts,is_proof))
    return all_plans,manifest

def start(final_baseline):
    values, manifest=plans(final_baseline)
    op=Operator(SimpleNamespace(root=str(ROOT),role=None))
    # All protected input/mount and both-port checks precede the first create.
    for role,settings,*_ in values:
        require(not op.handle_path(role).exists() and not op.retirement_path(role).exists(), 'original service handle exists; no replay or recreation')
        with socket.socket() as probe:probe.bind(('127.0.0.1',settings['port']))
    services=[]
    for role,settings,options,command,mounts,is_proof in values:
        handle,actual=op.create_service(role,IMAGE,options,command)
        cfg,h=actual['Config'],actual['HostConfig']
        require(cfg['Cmd']==command and cfg['Entrypoint']==['/usr/local/bin/python3.12']
            and cfg['User']=='0:0' and h['ReadonlyRootfs'] is True and h['CapDrop']==['ALL']
            and not h.get('CapAdd') and not h['Privileged'] and h['NetworkMode']=='host'
            and h['PidsLimit']==128 and h['Memory']==512*1024*1024, 'actual service profile differs')
        require((h['PidMode']=='host' and h['CgroupnsMode']=='host') if is_proof
            else h['PidMode'] in ('',None), 'wrong host observation namespace')
        actual_mounts={Path(v['Destination']):(Path(v['Source']),v['RW']) for v in actual['Mounts']}
        expected={p:(p,rw) for p,rw in mounts.items()}
        if is_proof:
            expected[Path('/usr/bin/docker')]=(Path('/usr/bin/docker'),False)
            expected[Path('/var/run/docker.sock')]=(Path('/var/run/docker.sock'),True)
        require(len(actual_mounts)==len(actual['Mounts'])==len(expected)
            and all(dest in actual_mounts and actual_mounts[dest][1]==rw
                and actual_mounts[dest][0].resolve()==src.resolve() for dest,(src,rw) in expected.items()), 'exact service mounts differ')
        original=process_identity(actual['State']['Pid'])
        require(actual['State']['Running'] is True and original is not None, 'new service did not remain alive')
        save(op.events/(role+'-actual-inspect.json'),actual)
        services.append({'role':role,'handle':handle,'process':original,'port':settings['port'],'settings':str(PROFILE/('supervisor-settings.json' if is_proof else 'control-settings.json'))})
    save(op.events/'management-start-result.json',{'schema':'d4-stopped-management-start/v1',
        'case_sha256':manifest['case_sha256'],'services':services,'business_actions':0,'resolution_dispatched':False})
    return {'started':True,'events':str(op.events),'services':[v['role'] for v in services],'business_actions':0,'resolution_dispatched':False}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--baseline-sha256');p.add_argument('--execute',action='store_true');a=p.parse_args()
    print(json.dumps(start(a.baseline_sha256) if a.execute else {'prepared_only':True,'task_io':0}));return 0
if __name__=='__main__':raise SystemExit(main())
