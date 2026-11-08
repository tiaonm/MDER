# 本地准备回执与固定容器配置核对，GET不启动Docker；实际运行另核隔离身份。
"""Local preparation receipt reads and fixed container identity; GET launches nothing."""
from pathlib import Path
import re
from ..local_projects import ordinary, read_json
from . import contracts as c
from .http_versions import BASE_IMAGE, BASE_MANIFEST, BASE_CONFIG, NODE_VERSION, PROFILE, recipe
from .docker_cli import DOCKER
from .osv_tool import file_sha

EXPECTED_ADDONS = {"commonlib": "1.44.0", "network": "0.32.0", "pscan": "0.6.0",
                   "pscanrules": "77.0.0", "exim": "0.22.0", "callhome": "0.20.0"}
BUNDLED_ADDONS = {"callhome-release-0.20.0.zap":
                  "a9e499dfa9f2fc85992faba66ab90db48d46b47e4241dc60106c78094412a679"}


# 按当前配方摘要查独立准备回执，保留旧配方和镜像，不覆盖旧证据。
def receipt(root):
    # Recipe changes create new receipts; earlier images/receipts remain evidence.
    return ordinary(Path(root) / "tools/security-engines/zap-http/2.17.0/recipes" /
                    recipe(root)["sha256"] / "prepared.json")


# 核回执字段、CLI及配方字节，ready不等于已执行引擎或方法效果通过。
def inspect(root):
    result = {"schema": "security-http-readiness/v1", "ready": False, "accepted": False,
              "reason": "请由用户先准备固定镜像；GET不启动Docker或引擎。",
              "base_image": BASE_IMAGE, "node_version": NODE_VERSION, "image_id": None,
              "receipt_sha256": None, "runtime_verified": False}
    try:
        path = receipt(root)
        if path.stat().st_size > 128 * 1024:
            return result
        raw = path.read_bytes()
        value = read_json(path)
        if (value["schema"] != "security-http-tool/v1" or value["recipe"] != recipe(root)
                or value["base_manifest"] != BASE_MANIFEST or value["base_config"] != BASE_CONFIG
                or value["docker_sha256"] != file_sha(DOCKER)
                or value["node_version"] != NODE_VERSION or value["profile"] != PROFILE
                or value["engine_executed"] is not False
                or not re.fullmatch(r"sha256:[0-9a-f]{64}", value["tool_image_id"])
                or not re.fullmatch(r"sha256:[0-9a-f]{64}", value["target_image_id"])):
            return result
        result.update(ready=True, image_id=value["tool_image_id"], receipt_sha256=c.digest(raw),
                      reason="已有本地构建身份回执；实际运行仍核镜像/隔离，未证明方法效果。")
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return result


# 生成无网络、无宿主挂载、非root及固定限额的材料分析容器参数；随后还需inspect核真。
def container_args(request):
    args = ["create", "--pull=never", "--platform=linux/amd64", "--interactive",
            "--hostname=security-http-local", "--add-host=security-http-local:127.0.0.1",
            "--name=security-http-" + request["id"], "--network=none", "--read-only",
            "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--pids-limit=128", "--cpus=2", "--memory=2g", "--memory-swap=2g",
            "--user=65532:65532", "--restart=no", "--no-healthcheck", "--log-driver=none",
            "--workdir=/tmp", "--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=536870912,mode=1777",
            "--env=HOME=/tmp", "--env=JAVA_HOME=/opt/jre",
            "--entrypoint=node", "--label=security.http.task=" + request["id"],
            "--label=security.http.request=" + c.digest(c.encoded(request)),
            request["image_id"], "/opt/http-worker.mjs"]
    return args


# 实际容器须对应请求／镜像／命令及权限、限额、环境；未知挂载或代理配置拒绝。
def validate_container(item, request):
    cfg, host = item["Config"], item["HostConfig"]
    labels = cfg.get("Labels") or {}
    if (not re.fullmatch(r"[0-9a-f]{64}", item.get("Id", ""))
            or item.get("Image") != request["image_id"]
            or item.get("Name") != "/security-http-" + request["id"]
            or labels.get("security.http.task") != request["id"]
            or labels.get("security.http.request") != c.digest(c.encoded(request))
            or cfg.get("Image") != request["image_id"] or cfg.get("Entrypoint") != ["node"]
            or cfg.get("Hostname") != "security-http-local"
            or host.get("ExtraHosts") != ["security-http-local:127.0.0.1"]
            or cfg.get("Cmd") != ["/opt/http-worker.mjs"] or cfg.get("User") != "65532:65532"
            or cfg.get("WorkingDir") != "/tmp" or cfg.get("Tty") is not False
            or cfg.get("OpenStdin") is not True or cfg.get("Healthcheck", {}).get("Test") not in (["NONE"], None)
            or host.get("NetworkMode") != "none" or host.get("ReadonlyRootfs") is not True
            or host.get("Privileged") is not False or host.get("PortBindings") or item.get("Mounts") and
               any(m.get("Type") != "tmpfs" or m.get("Destination") != "/tmp" for m in item["Mounts"])
            or host.get("Memory") != 2*1024**3 or host.get("MemorySwap") != 2*1024**3
            or host.get("NanoCpus") != 2000000000 or host.get("PidsLimit") != 128
            or host.get("AutoRemove") is not False or host.get("RestartPolicy", {}).get("Name") != "no"
            or {x.upper() for x in host.get("CapDrop", [])} != {"ALL"}
            or host.get("CapAdd") or host.get("PidMode") or host.get("IpcMode") == "host"
            or not any(x.split(":")[0] == "no-new-privileges" for x in host.get("SecurityOpt", []))
            or host.get("LogConfig", {}).get("Type") != "none"):
        raise ValueError("HTTP_CONTAINER_IDENTITY_OR_ISOLATION_MISMATCH")
    flags = host.get("Tmpfs", {}).get("/tmp", "").split(",")
    if any(x not in flags for x in ("nosuid", "nodev", "noexec")) or "size=536870912" not in flags:
        raise ValueError("HTTP_TMPFS_MISMATCH")
    env = {}
    for value in cfg.get("Env", []):
        name, val = value.split("=", 1)
        if name in env:
            raise ValueError("HTTP_ENV_DUPLICATE")
        env[name] = val
    if env.get("HOME") != "/tmp" or env.get("JAVA_HOME") != "/opt/jre" or any(
            key.casefold() in {"http_proxy", "https_proxy", "all_proxy", "no_proxy"} for key in env):
        raise ValueError("HTTP_ENVIRONMENT_MISMATCH")
    return item

