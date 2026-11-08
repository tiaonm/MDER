# 固定容器profile与任务绑定，创建参数及inspect事实分开；停止由上层协调器管理。
"""Container identity, fixed isolation, stop/exit/removal facts for Semgrep."""
from pathlib import Path
import re
from .adapters.osv import strict_json
from .semgrep_tool import IMAGE, MANIFEST_DIGEST, CONFIG_DIGEST, KNOWN_DOCKER_IDS

LEGACY_PROFILE="security-semgrep-linux/v1"
PROFILE="security-semgrep-linux/v2"


# 仅支持已登记新旧profile，兼容只针对原请求，不对任意字符串兜底。
def profile(request):
    value=request.get("specification",{}).get("container_profile",LEGACY_PROFILE)
    if value not in {LEGACY_PROFILE,PROFILE}: raise ValueError("CONTAINER_PROFILE_NOT_REGISTERED")
    return value


# 固定非秘密运行环境，旧profile与新版禁止代理的核验规则各自保留。
def environment(request):
    value={"HOME":"/tmp" if profile(request)==PROFILE else "/tmp/home",
           "XDG_CACHE_HOME":"/tmp/cache","SEMGREP_SETTINGS_FILE":"/tmp/settings.yml",
           "SEMGREP_LOG_FILE":"/tmp/semgrep.log","SEMGREP_SEND_METRICS":"off",
           "SEMGREP_ENABLE_VERSION_CHECK":"0","SEMGREP_APP_TOKEN":""}
    if profile(request)==LEGACY_PROFILE:
        value.update(HTTP_PROXY="",HTTPS_PROXY="",ALL_PROXY="")
    return value


def labels(request):
    from .contracts import digest, encoded
    return {"security.task":request["id"],"security.workspace":request["workspace"],
            "security.request":digest(encoded(request)),"security.profile":profile(request)}


# 锁定镜像引用、只读输入与规则、无网络和限额；pull=never不允许隐式联网替换。
def create_arguments(request,directory,arguments):
    directory=Path(directory)
    args=["create","--pull=never","--platform=linux/amd64","--name","security-sast-"+request["id"],
          "--network=none","--read-only","--cap-drop=ALL","--security-opt=no-new-privileges",
          "--pids-limit=128","--cpus=2","--memory=1536m","--memory-swap=1536m","--user=65532:65532",
          "--restart=no","--no-healthcheck","--log-driver=none","--workdir=/src",
          "--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=268435456,mode=1777",
          "--mount",f"type=bind,source={directory/'source'},target=/src,readonly",
          "--mount",f"type=bind,source={directory/'rules'},target=/rules,readonly"]
    args.extend("--env="+key+"="+value for key,value in environment(request).items())
    args.append("--entrypoint=semgrep")
    for key,value in labels(request).items(): args.extend(["--label",key+"="+value])
    # A digest-qualified repository reference works for both image-store ID
    # representations, and --pull=never forbids a network fallback.
    return args+[IMAGE,*arguments]


# 逐项核镜像／标签／命令／环境／只读挂载及资源配置；沿现有路径规范化行为比较，不宣称完整独立OS核验。
def inspect_container(cli, reference, request, directory, arguments):
    result=cli.require(cli.command(["container","inspect",reference]))
    values=strict_json(result["out"])
    if type(values) is not list or len(values)!=1: raise ValueError("CONTAINER_INSPECT_SHAPE")
    item=values[0]; cid=item.get("Id")
    if not re.fullmatch(r"[0-9a-f]{64}",cid or ""): raise ValueError("CONTAINER_ID_INVALID")
    cfg,host=item["Config"],item["HostConfig"]
    image_references=(IMAGE,"docker.io/"+IMAGE)
    if "identity_policy" not in request.get("specification",{}):
        # Compatibility only for already-owned pre-fix requests created by
        # the exact pinned config ID. New requests always use the repo digest.
        image_references += (CONFIG_DIGEST,)
    if (item["Name"]!="/security-sast-"+request["id"] or item["Image"] not in KNOWN_DOCKER_IDS
            or cfg.get("Image") not in image_references
            or any(cfg.get("Labels",{}).get(k)!=v for k,v in labels(request).items())
            or cfg.get("Entrypoint")!=["semgrep"] or cfg.get("Cmd")!=arguments
            or cfg.get("User")!="65532:65532" or cfg.get("WorkingDir")!="/src" or cfg.get("Tty") is not False
            or host.get("NetworkMode")!="none" or host.get("ReadonlyRootfs") is not True
            or host.get("Privileged") is not False or host.get("Memory")!=1536*1024*1024
            or host.get("MemorySwap")!=1536*1024*1024 or host.get("NanoCpus")!=2000000000
            or host.get("PidsLimit")!=128 or host.get("AutoRemove") is not False
            or host.get("RestartPolicy",{}).get("Name")!="no" or host.get("PortBindings")
            or {s.upper() for s in host.get("CapDrop",[])}!={"ALL"}
            or not any(s.split(":")[0]=="no-new-privileges" for s in host.get("SecurityOpt",[]))
            or host.get("LogConfig",{}).get("Type")!="none"):
        raise ValueError("CONTAINER_ISOLATION_OR_BINDING_MISMATCH")
    descriptor=item.get("ImageManifestDescriptor")
    if descriptor is not None and (type(descriptor) is not dict or descriptor.get("digest")!=MANIFEST_DIGEST):
        raise ValueError("CONTAINER_PLATFORM_MANIFEST_MISMATCH")
    if profile(request)==PROFILE:
        actual={}
        for row in cfg.get("Env",[]):
            if type(row) is not str or "=" not in row: raise ValueError("CONTAINER_ENVIRONMENT_SHAPE")
            key,value=row.split("=",1)
            if key in actual: raise ValueError("CONTAINER_DUPLICATE_ENVIRONMENT_KEY")
            actual[key]=value
        if any(actual.get(key)!=value for key,value in environment(request).items()):
            raise ValueError("CONTAINER_ENVIRONMENT_BINDING_MISMATCH")
        if any(key.casefold() in {"http_proxy","https_proxy","all_proxy","no_proxy"} for key in actual):
            raise ValueError("CONTAINER_UNEXPECTED_PROXY_ENVIRONMENT")
    def normalized(value):
        value=value.replace("\\","/").lower().rstrip("/")
        for prefix in ("/run/desktop/mnt/host/","/host_mnt/"):
            if value.startswith(prefix): value=value[len(prefix)]
        value=re.sub(r"^([a-z]):/",r"\1/",value)
        return value
    mounts=item.get("Mounts",[])
    for target,source in (("/src",Path(directory)/"source"),("/rules",Path(directory)/"rules")):
        matching=[m for m in mounts if m.get("Destination")==target]
        if (len(matching)!=1 or matching[0].get("Type")!="bind" or matching[0].get("RW") is not False
                or normalized(matching[0].get("Source",""))!=normalized(str(source))):
            raise ValueError("CONTAINER_READONLY_MOUNT_MISMATCH")
    if any(m.get("Destination") not in {"/src","/rules","/tmp"} for m in mounts):
        raise ValueError("CONTAINER_EXTRA_MOUNT")
    tmp=host.get("Tmpfs",{}).get("/tmp","")
    if any(flag not in tmp.split(",") for flag in ("nosuid","nodev","noexec")):
        raise ValueError("CONTAINER_TMPFS_FLAGS")
    return item


# 须先有成功daemon列表查询，inspect失败不是缺席；只判断本次完整CID是否仍在返回集合。
def absent(cli,cid):
    # A successful daemon query is needed; an inspect error is not absence.
    result=cli.require(cli.command(["container","ls","--all","--no-trunc","--filter","id="+cid,"--format","{{.ID}}"],stdout_limit=65536))
    ids=result["out"].decode("ascii").splitlines()
    if any(not re.fullmatch(r"[0-9a-f]{64}",value) for value in ids):
        raise ValueError("CONTAINER_ABSENCE_QUERY_INVALID")
    return cid not in ids
