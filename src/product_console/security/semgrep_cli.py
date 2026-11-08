# 用户显式准备与状态入口，不运行引擎或任意目标。
"""User-only Semgrep preparation/status. No container or engine version probe."""
import argparse
import json
from pathlib import Path
from .semgrep_tool import prepare, inspect, ImageIdentityError
from . import rule_pack
from .docker_cli import DockerCommandError


# prepare必须显式--execute，local-only只准配prepare；身份错误保留诊断和准备原件，不重置数据。
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("prepare","status"))
    from workspace_layout import workspace_root
    parser.add_argument("--root",type=Path,default=workspace_root(__file__))
    parser.add_argument("--execute",action="store_true")
    parser.add_argument("--local-only",action="store_true",help="Inspect the pinned local image only; never pull")
    args=parser.parse_args()
    if args.local_only and args.action!="prepare":
        parser.error("--local-only is valid only for prepare")
    try:
        if args.action=="prepare" and not args.execute:
            value={"prepared":False,"instruction":"由用户加--execute，拉取固定镜像并核本地Docker；不运行Semgrep。"}
        else:
            value=prepare(args.root,local_only=args.local_only) if args.action=="prepare" else inspect(args.root)
            value["rule_pack"]=rule_pack.inspect(args.root)
        print(json.dumps(value,ensure_ascii=True)); return 0
    except Exception as exc:
        value={"prepared":False,"error":type(exc).__name__+":"+str(exc)[:700],
               "message":"保留runtime/d26/tool-preparation原件；不重置数据或切换工具版本。"}
        if isinstance(exc,(DockerCommandError,ImageIdentityError)):
            value["diagnostic"]=exc.diagnostic
        print(json.dumps(value,ensure_ascii=False))
        return 1


if __name__=="__main__": raise SystemExit(main())
