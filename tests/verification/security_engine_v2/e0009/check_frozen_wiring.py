"""D126单次宿主接线控制：保留真实runtime拒绝，不直调lowerer绕门。"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import platform
import sys
import traceback

from frozen_projection import FrozenProjection, checked


def run(root):
    result={'schema':'e-frozen-host-wiring-check/1','source_execution':False,'target_calls':0,
            'product_model_calls':0,'native_acceptance':False,'controls':[]}
    projection=FrozenProjection(root).install()
    try:
        # 这些是读取/载入控制，不把它们算成检测规则、资料效果或原生检查。
        try:
            checked(b'changed', '0'*64)
        except ValueError:
            result['controls'].append({'name':'wrong_member_bytes_rejected','passed':True})
        else:
            raise AssertionError('digest mismatch was accepted')
        import importlib
        try:
            importlib.import_module('security_engine.__not_registered__')
        except ModuleNotFoundError:
            result['controls'].append({'name':'unregistered_engine_module_no_active_fallback','passed':True})
        else:
            raise AssertionError('unregistered module was accepted')
        from security_engine.rules.engine import RuleEngine
        from security_engine.rules.bindings import ModelBindings
        from security_engine.rules.evidence import candidates
        result['controls'].append({'name':'sealed_I3_and_parent_RuleEngine_import_wiring','passed':True,
                                   'execution':'module_import_only_not_analysis'})
        from security_engine.rules.framework import lower
        from security_engine.semantics.ir import SourcePermit
        from security_engine.semantics.limits import Budget, Bounds
        from security_engine.source import prepare_owned
        from security_engine.frontends.base import PYTHON_VERSION
        materials=projection.document('tests/verification/security_engine_v2/e0008/native_cases.json')
        case=next(c for c in materials['cases']if c['id']=='py-open-keyword')
        file=case['files'][0]; raw=file['text'].encode('utf-8'); digest=sha256(raw).hexdigest()
        binding={'workspace_id':'00000000-0000-0000-0000-000000000001',
                 'project_id':'00000000-0000-0000-0000-000000000002',
                 'snapshot_id':'00000000-0000-0000-0000-000000000003'}
        row={'path':file['path'],'language_hint':'python','content_ref':{'schema':'se.content_ref/1',
            'protocol_version':'1.0.0-rc1',**binding,'content_id':'00000000-0000-0000-0000-000000000004',
            'bytes':len(raw),'sha256':digest}}
        source=prepare_owned({**binding,'files':[row]},file['path'],raw)
        permit=SourcePermit(tuple(sorted(binding.items())),frozenset(((source.path,digest,'python'),)),
                            'd126-host-engineering-source-only')
        result['runtime']={'observed_python':platform.python_version(),'expected_python':list(PYTHON_VERSION),
                           'platform':sys.platform,'file_ms_unchanged':Bounds().file_ms}
        result['attempt']={'entry':'frozen security_engine.rules.framework.lower',
                           'case_id':case['id'],'path':source.path,'source_sha256':digest}
        try:
            unit,_facts=lower(source,permit,Budget())
        except Exception as error:
            result['attempt'].update(state='blocked',error_type=type(error).__name__,error=str(error),
                                     traceback=traceback.format_exc())
            result['full_engine']='not_run_after_lowering_rejection'
        else:
            result['attempt'].update(state='lowered',processing_state=unit.processing_state)
            result['full_engine']='not_run_by_this_gate_control'
        result['lowerer_direct_call']=False
        result['runtime_gate_modified']=False
        result['loaded_members']=projection.loaded
        result['state']='blocked'if result['attempt']['state']=='blocked'else'gate_control_only'
        return result
    finally:
        projection.close()


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--root',required=True);parser.add_argument('--output',required=True)
    args=parser.parse_args();path=Path(args.output)
    if path.exists():raise RuntimeError('refuse overwriting result')
    value=run(args.root)
    path.write_text(json.dumps(value,ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps({'state':value['state'],'controls':value['controls'],'attempt':{k:v for k,v in value['attempt'].items()if k!='traceback'}},ensure_ascii=False))
    raise SystemExit(3 if value['state']=='blocked'else 0)
