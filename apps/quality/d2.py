# D2受控profile操作入口；动作有真实建库／启停／写事务副作用，不是通用状态查看脚本。
"""Commands for the explicitly approved D2 controlled profile."""
import argparse
import json
from pathlib import Path
import sys

sys.dont_write_bytecode=True
sys.path.insert(0,str(Path(__file__).resolve().parent/'src'))


# 先核批准的Windows／Python精确版本与锁依赖，管理服务额外核发布基线。
# Control／Supervisor从socket客户端证书取身份；其他动作经固定本地mTLS端点，不直接绕进内部状态写入。
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['bootstrap','control','supervisor','run','dispatch','commit','report','shutdown'])
    parser.add_argument('--settings',type=Path,required=True)
    parser.add_argument('--run-id')
    parser.add_argument('--idempotency-key')
    args=parser.parse_args()
    settings=json.loads(args.settings.read_text(encoding='utf-8'))
    from quality_platform.release import verify_dependencies
    if sys.platform!='win32' or sys.version_info[:3]!=(3,12,3):
        raise RuntimeError('D2_APPROVED_ENVIRONMENT_MISMATCH')
    verify_dependencies(Path(__file__).resolve().parent)
    if args.action=='control':
        from quality_platform.d2_control import create_app
        from quality_platform.d2_common import serve_mtls
        from quality_platform.release import verify_release
        verify_release(Path(settings['platform_root']),Path(settings['baseline_path']))
        serve_mtls(create_app(settings),settings['host'],settings['port'],settings['cert'],settings['key'],settings['ca'],settings['allowed_fingerprints'])
        return
    if args.action=='supervisor':
        from quality_platform.d2_supervisor import create_app
        from quality_platform.d2_common import serve_mtls
        from quality_platform.release import verify_release
        verify_release(Path(settings['platform_root']),Path(settings['baseline_path']))
        serve_mtls(create_app(settings),settings['host'],settings['port'],settings['cert'],settings['key'],settings['ca'],settings['allowed_control_fingerprints'])
        return
    if args.action=='bootstrap':
        from quality_platform.d2_control import Repository
        print(json.dumps(Repository(settings).bootstrap()))
        return
    from quality_platform.d2_common import mtls_post
    payload={'run_id':args.run_id}
    # 创建Run必须携带Scope、PlanSpec和幂等键；后续动作以明确run_id绑定，不由最近运行猜测。
    if args.action=='run':
        payload={'plan_spec_id':settings['plan_spec_id'],'scope_id':settings['scope_id'],'center':'quality','idempotency_key':args.idempotency_key}
    if args.action=='shutdown':payload={}
    result=mtls_post(settings['control_url'],'/'+args.action,payload,settings['cert'],settings['key'],settings['ca'])
    if args.action=='report':
        print(result['markdown'])
    else:
        print(json.dumps(result))


if __name__=='__main__':
    main()
