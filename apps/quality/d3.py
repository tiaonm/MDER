# D3具名故障／取消／核清操作入口；沿用D2依赖及传输，未知恢复不是重启业务。
"""Commands for the confirmed, controlled D3 profile."""
import argparse
import json
from pathlib import Path
import sys

sys.dont_write_bytecode=True
sys.path.insert(0,str(Path(__file__).resolve().parent/'src'))


# 启动前核精确环境及发布字节；run必须选明确场景，cancel另带幂等键和expected_version。
# 管理服务退出时置deadline_stop；这里只请求停止扫描线程，不把ACK当资源收尾确认。
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['bootstrap','control','supervisor','run','dispatch','cancel','reconcile','commit','report','shutdown'])
    parser.add_argument('--settings',type=Path,required=True)
    parser.add_argument('--run-id');parser.add_argument('--idempotency-key')
    parser.add_argument('--scenario',choices=['normal','deadline','manual_cancel','connection_failure','http_timeout'])
    parser.add_argument('--expected-version',type=int)
    args=parser.parse_args()
    settings=json.loads(args.settings.read_text(encoding='utf-8'))
    from quality_platform.release import verify_dependencies,verify_release
    from quality_platform.d2_common import mtls_post,serve_mtls
    if sys.platform!='win32' or sys.version_info[:3]!=(3,12,3):raise RuntimeError('D3_APPROVED_ENVIRONMENT_MISMATCH')
    verify_dependencies(Path(__file__).resolve().parent)
    if args.action in ['control','supervisor']:
        verify_release(Path(settings['platform_root']),Path(settings['baseline_path']))
        if args.action=='control':
            from quality_platform.d3_control import create_app
            allowed=settings['allowed_fingerprints']
        else:
            from quality_platform.d3_supervisor import create_app
            allowed=settings['allowed_control_fingerprints']
        app=create_app(settings)
        try:serve_mtls(app,settings['host'],settings['port'],settings['cert'],settings['key'],settings['ca'],allowed)
        finally:
            if hasattr(app.state,'deadline_stop'):app.state.deadline_stop.set()
        return
    if args.action=='bootstrap':
        from quality_platform.d3_control import D3Repository
        print(json.dumps(D3Repository(settings).bootstrap()));return
    payload={'run_id':args.run_id}
    if args.action=='run':
        if not args.scenario:parser.error('--scenario is required for run')
        payload={'scope_id':settings['scope_id'],'plan_spec_id':settings['scenarios'][args.scenario]['plan_spec_id'],
            'center':'quality','scenario':args.scenario,'idempotency_key':args.idempotency_key}
    elif args.action=='cancel':
        payload.update(idempotency_key=args.idempotency_key,expected_version=args.expected_version,reason='user_cancel')
    elif args.action=='shutdown':payload={}
    result=mtls_post(settings['control_url'],'/'+args.action,payload,settings['cert'],settings['key'],settings['ca'])
    print(result['markdown'] if args.action=='report' else json.dumps(result))


if __name__=='__main__':main()
