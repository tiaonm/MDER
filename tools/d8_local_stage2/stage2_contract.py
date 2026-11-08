"""Closed, frozen external delivery/repair facts; never a substitute for session evidence."""
from pathlib import Path
import difflib
import hashlib
import json
import artifact_contract as c

HERE=Path(__file__).resolve().parent

def digest(raw):return hashlib.sha256(raw).hexdigest()

def lineage():
    return {'schema':'d8-source-lineage/v1','sources':{n:digest((HERE/'targets'/n).read_bytes()) for n in ('v.py','n.py','f.py')},'repair_diff_sha256':digest((HERE/'repair.diff').read_bytes()),'repair_base':'v.py','repair_derived':'f.py','change':'logout-server-revocation-only'}

def verify_sources():
    before=(HERE/'targets/v.py').read_text(encoding='utf-8');after=(HERE/'targets/f.py').read_text(encoding='utf-8')
    expected=''.join(difflib.unified_diff(before.splitlines(True),after.splitlines(True),fromfile='targets/v.py',tofile='targets/f.py'))
    if not expected or expected.encode()!=(HERE/'repair.diff').read_bytes():raise ValueError('repair_diff_not_exact')
    # Source changes must remain within the single logout block.
    start=before.index('        elif action == "logout":');end=before.index('        else:\n            raise ValueError("unsupported_action")',start)
    prefix,suffix=before[:start],before[end:]
    if not after.startswith(prefix) or not after.endswith(suffix) or (HERE/'targets/n.py').read_bytes()!=(HERE/'targets/f.py').read_bytes():raise ValueError('repair_outside_logout')

def schema():
    return c.obj({'schema':c.string(enum=['d8-external-delivery-control/v1']),'analysis_id':c.ID,'instance_nonce':c.NONCE,'profile_id':c.string(enum=['d8-local-windows-v2']),
       'scope_sha256':c.HASH,'source_snapshot':c.string(enum=['v.py','n.py','f.py']),'target_source_sha256':c.HASH,
       'audit_delivery':c.string(enum=['enabled','withheld']),'private_audit_present':c.BOOL,'public_session_members':c.arr(c.DESC,1),
       'operator':c.string(enum=['trusted-external-controller']),'at':c.UTC})

def validate(case,data,scope):
    verify_sources()
    value=json.loads(data['original/management/delivery-control.json']);c.validate(value,schema())
    expected_source={'V':'v.py','N':'n.py','F':'f.py','I':'v.py'}[scope['sample_id']]
    if any(value[k]!=scope[k] for k in ('analysis_id','instance_nonce','profile_id')) or value['scope_sha256']!=digest(data['original/scope.json']):raise ValueError('delivery_control_scope_mismatch')
    if value['source_snapshot']!=expected_source or value['target_source_sha256']!=lineage()['sources'][expected_source] or not value['private_audit_present']:raise ValueError('actual_target_source_or_private_audit_missing')
    if data['original/inputs/source-lineage.json']!=c.encoded(lineage()):raise ValueError('lineage_not_frozen_source')
    mode=scope['audit_delivery']
    if mode!=value['audit_delivery'] or mode not in {'enabled','withheld'} or (scope['sample_id']=='I')!=(mode=='withheld'):raise ValueError('delivery_mode_mismatch')
    actual=[{'path':n,'sha256':digest(raw),'size_bytes':len(raw)} for n,raw in sorted(data.items()) if n.startswith('original/session/')]
    if actual!=value['public_session_members']:raise ValueError('actual_public_session_set_mismatch')
    if mode=='enabled':
        if [x['path'] for x in actual]!=['original/session/audit.jsonl']:raise ValueError('required_audit_not_delivered')
    elif actual:raise ValueError('withheld_audit_was_delivered')
    if scope['sample_id']=='F':
        pairs={'original/repair/before.py':'targets/v.py','original/repair/after.py':'targets/f.py','original/repair/change.diff':'repair.diff'}
        for name,source in pairs.items():
            if data[name]!=(HERE/source).read_bytes():raise ValueError('repair_source_bytes_mismatch')
    return value
