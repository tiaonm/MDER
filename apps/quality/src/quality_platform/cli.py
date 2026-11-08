# 仅分派D1本地生命周期动作并输出JSON回执；不会据启动成功颁发架构验收凭证。
"""Explicit local operator commands for the D1 controlled experiment."""
import argparse
import json
from pathlib import Path

from .lifecycle import LifecycleError, LocalLifecycle
from .recipe import RecipeError
from .release import ReleaseError


# start需要配方；status／stop需要实例ID，三者都需运行根和外部基线。
# 只把已知生命周期／配方／发布错误码投影出去，不向用户泄露低层异常细节；失败退出码固定2。
def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("start", "status", "stop"):
        command = commands.add_parser(name)
        command.add_argument("--runtime-root", type=Path, required=True)
        command.add_argument("--baseline", type=Path, required=True)
        if name == "start":
            command.add_argument("--config", type=Path, required=True)
        else:
            command.add_argument("--instance", required=True)
    args = parser.parse_args(argv)
    try:
        lifecycle = LocalLifecycle(platform_root=Path(__file__).resolve().parents[2],
            runtime_root=args.runtime_root, baseline_path=args.baseline)
        result = lifecycle.start(args.config) if args.command == "start" else getattr(lifecycle, args.command)(args.instance)
        result.update(ok=True, profile="d1-local-windows-v1", slice="D1", runtime_AVs_executed=0,
            attestations_issued=0)
        exit_code = 0
    except (LifecycleError, RecipeError, ReleaseError) as exc:
        result = {"ok": False, "error": exc.code, "instance_id": getattr(exc, "instance_id", None), "slice": "D1"}
        exit_code = 2
    except (OSError, ValueError, TypeError, KeyError):
        result = {"ok": False, "error": "D1_REQUEST_FAILED", "slice": "D1"}
        exit_code = 2
    print(json.dumps(result, ensure_ascii=False, allow_nan=False, indent=2))
    return exit_code
