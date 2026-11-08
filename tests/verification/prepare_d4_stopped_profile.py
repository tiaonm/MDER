"""Fixed RC4 stopped/removed case -> new RC5 management configuration.

An external host configuration writer, not a platform/target executor. Inert
without --execute; no DB, network, Docker, signal or application import.
"""
from __future__ import annotations
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re

ROOT = Path('/srv/quality-platform-d4-6a76cca0b89a')
PROFILE = ROOT / 'management-recovery/stopped-removed-rc5-v1'
MODE = 'd4-stopped-removed-management/v1'
RUN = 'a4cb226f-6fd3-4360-aa84-12cfee1edca3'
OP = '71417056-0b45-4911-96a0-e35dd8e46a38'
SOURCE = '9bd30e2f7e981ae06c33d2b789362f221705212b99743dfce9f07a5e42b6c390'
APPROVAL = '7679ab5369560b55779501a9c24b370bed10ad081272ee23c5022a05d30a785d'
MANIFEST = '92f6b09094a7dfacec7b21b81fa4a196a310a6f86f86fb514d1f9c358e6a7645'
JOURNAL = 'c01b3ab2bd67f808692c2b7678aa0022a0ff0f97aa9cd077e81d00d585036ba1'
UNKNOWN = '79c1c4320b75548518e4fdc967c474f84c524b61c109212fdb4161c7c627b885'

def require(value, message):
    if not value: raise ValueError(message)

def sha(raw): return hashlib.sha256(raw).hexdigest()
def canonical(value): return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
def encoded(value): return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False)+'\n').encode()

def regular(path):
    path = Path(path)
    require(path.is_absolute() and path.is_relative_to(ROOT) and '..' not in path.parts, 'fixed owned path required')
    require(not any(p.is_symlink() for p in (path, *path.parents)), 'links denied')
    return path

def bound(path, expected=None):
    path = regular(path); info = path.stat()
    require(path.is_file() and info.st_nlink == 1 and info.st_size <= 2*1024*1024, 'bounded ordinary file required')
    raw = path.read_bytes(); require(expected is None or sha(raw)==expected, 'original bytes changed')
    return raw

def release(version, expected):
    folder = ROOT / 'releases' / ('platform-'+version)
    baseline = ROOT / 'baselines' / ('platform-'+version+'.json')
    raw = bound(baseline, expected); entries = json.loads(raw)['files']
    actual = {p.relative_to(folder).as_posix():sha(bound(p)) for p in regular(folder).rglob('*') if p.is_file()}
    require(actual == entries and len(actual)>=45, 'complete release changed')
    return {'platform_root':str(folder), 'baseline_path':str(baseline), 'baseline_sha256':sha(raw), 'version':version}

def prepare(final_baseline):
    require(re.fullmatch('[0-9a-f]{64}', final_baseline or '') is not None, 'explicit frozen RC5 baseline required')
    require(json.loads(bound(ROOT/'owner.json'))['session']=='6a76cca0b89a', 'owner changed')
    require(not regular(PROFILE).exists(), 'profile already exists; no overwrite or automatic repair')
    source = release('0.4.0rc4', SOURCE); current = release('0.4.0rc5', final_baseline)
    inputs = ROOT/'management-inputs/stopped-removed-v1'
    raw_m = bound(inputs/'manifest.json', MANIFEST); m = json.loads(raw_m)
    journal_path = ROOT/'supervisor/rc4/inventree'/OP/'journal.json'
    unknown_path = journal_path.with_name('receipt.json')
    raw_j = bound(journal_path, JOURNAL); raw_u = bound(unknown_path, UNKNOWN)
    j, u = json.loads(raw_j), json.loads(raw_u); body = u['body']
    require(m['run_id']==RUN and m['operation_id']==OP and m['execution_platform_version']=='0.4.0rc4'
        and m['execution_baseline_sha256']==SOURCE and j['operation_id']==OP
        and j['manifest_digest']==sha(canonical(m))==body['manifest_digest'], 'original binding changed')
    require(body['status']=='unknown' and body['error']=='DOCKER_STOP_UNCONFIRMED'
        and body['cleanup']['confirmed'] is True and len(j['resources'])==1
        and len(j['dispatches'])==1 and j['dispatches'][0]['start_attempted'] is True, 'stopped/removed original required')
    from cryptography.hazmat.primitives import serialization
    pub = ROOT/'control-secrets/rc4/receipt-public.pem'
    serialization.load_pem_public_key(bound(pub)).verify(base64.b64decode(u['signature'], validate=True), canonical(body))
    approval_path = ROOT/'approvals/stopped-removed-v1/confirmation.json'
    approval = json.loads(bound(approval_path, APPROVAL))
    require(approval['schema']=='d4-unified-resolution-user-approval/v1' and approval['run_id']==RUN
        and approval['operation_id']==OP and approval['specification_section']==9
        and approval['timing']=={'ordinary_cli_seconds':10,'daemon_stop_grace_seconds':15,'stop_rpc_seconds':25,
             'listener_probe_seconds':15,'final_cleanup_total_seconds':180}, 'approved contract changed')
    resource = j['resources'][0]; h = resource['handle']; action = j['dispatches'][0]['action_id']
    require(resource['proof'] is not None and resource['final']['status']=='removed' and resource['action_id']==action,
        'original initial/final proof required')
    case = {'schema':'d4-stopped-removed-case/v1','proof_kind':'stopped_removed',
        'approval':{'path':str(approval_path),'sha256':APPROVAL},'source_release':source,
        'original':{'manifest':{'path':str(inputs/'manifest.json'),'sha256':MANIFEST,'digest':sha(canonical(m))},
            'unknown':{'path':str(unknown_path),'sha256':UNKNOWN,'digest':sha(canonical(u))},
            'journal':{'path':str(journal_path),'sha256':JOURNAL}},
        'original_supervisor':{'runs_root':str(ROOT/'runs/rc4/inventree'),'source_root':m['source_root']},
        'original_intake_root':str(ROOT/'intake/rc4'/m['scope_id']/RUN/OP),
        'bindings':{k:m[k] for k in ('workspace_id','scope_id','run_id','operation_id')}|{'action_id':action},
        'container':{'container_id':h['container_id'],'name':h['name'],'created_at':h['created_at'],'image_id':h['binding']['image_id']}}
    c = json.loads(bound(ROOT/'control-secrets/rc4/settings.ready-v1.json'))
    s = json.loads(bound(ROOT/'supervisor-secrets/rc4/inventree/settings.ready-v1.json'))
    client = json.loads(bound(ROOT/'client-secrets/rc4/inventree/verifier.json'))
    require(client['scope_id']==m['scope_id'] and client['project_ref']=='inventree', 'original operator binding changed')
    fp = c['project_principals']['inventree']['operator_fingerprint']
    require(c['project_principals']['inventree']['scope_id']==m['scope_id']
        and s['scope_id']==m['scope_id'], 'original configured Scope changed')
    case_raw = encoded(case)
    common = {'mode':MODE,'owned_root':str(ROOT),'platform_root':current['platform_root'],
        'baseline_path':current['baseline_path'],'case_path':str(PROFILE/'case.json'),
        'case_sha256':sha(case_raw),'receipt_public_key':c['receipt_public_key']}
    control = {k:c[k] for k in ('profile','registry_path','registry_sha256','db_file','receipt_public_key',
        'grant_public_key','evidence_root','intake_root','cert','key','ca')}
    control.update(common, host='127.0.0.1',port=18557,allowed_fingerprints=[fp],
        source_platform_root=source['platform_root'],source_baseline_path=source['baseline_path'],
        management_supervisor_url='https://127.0.0.1:18558',supervisor_proof_root=str(PROFILE/'supervisor-proof'),
        management_proof_root=str(PROFILE/'control-proof'))
    supervisor = common|{k:s[k] for k in ('cert','key','ca','receipt_private_key','allowed_control_fingerprints')}
    supervisor.update(host='127.0.0.1',port=18558,proof_root=str(PROFILE/'supervisor-proof'),
        docker_config_dir=str(PROFILE/'docker-config'),cli_timeout_seconds=10)
    files = {'case.json':case_raw,'control-settings.json':encoded(control),
        'supervisor-settings.json':encoded(supervisor),'operator-client.json':encoded(client|{'url':'https://127.0.0.1:18557'})}
    PROFILE.mkdir(mode=0o700, parents=True, exist_ok=False)
    for name, raw in files.items():
        with (PROFILE/name).open('xb') as f: os.fchmod(f.fileno(),0o600); f.write(raw); f.flush(); os.fsync(f.fileno())
    for name in ('supervisor-proof','control-proof','docker-config'): (PROFILE/name).mkdir(mode=0o700)
    manifest = {'schema':'d4-stopped-profile-preparation/v1','source_binding':source,'management_binding':current,
        'files':{str(PROFILE/name):sha(raw) for name,raw in files.items()},'case_sha256':sha(case_raw),
        'database_writes':0,'business_actions':0,'container_actions':0}
    with (PROFILE/'preparation-manifest.json').open('xb') as f: f.write(encoded(manifest));f.flush();os.fsync(f.fileno())
    return {'prepared':True,'profile':str(PROFILE),'case_sha256':sha(case_raw),'files_written':len(files)+1,
        'database_writes':0,'business_actions':0,'container_actions':0}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--baseline-sha256');p.add_argument('--execute',action='store_true');a=p.parse_args()
    print(json.dumps(prepare(a.baseline_sha256) if a.execute else {'prepared_only':True,'task_io':0}));return 0
if __name__=='__main__':raise SystemExit(main())
