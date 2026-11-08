# 固定OCI身份与显式准备回执；manifest摘要、config摘要和Docker存储ID不是同一概念。
"""Pinned OCI identity; user prepares, GET reads the preparation receipt only."""
from pathlib import Path
import uuid
from ..local_projects import ordinary, read_json, save_new
from .contracts import encoded
from .docker_cli import DOCKER, DockerCommands, CREDENTIAL_POLICY, DOCKER_PROFILE
from .osv_tool import file_sha
from .adapters.osv import strict_json

VERSION = "1.179.0"
MANIFEST_DIGEST = "sha256:cab19964e6c93019934252a9cd591d9b27df1e5b5d1734b26f4069ae51c295f8"
IMAGE = "semgrep/semgrep@" + MANIFEST_DIGEST
IMAGE_ID = "sha256:c361441b8fc8ab44d8e539b9adee2eb5ee3581c58b48accac1d138e2978e5a7e"
# Keep the original API binding value, but do not confuse config and manifest.
CONFIG_DIGEST = IMAGE_ID
IDENTITY_POLICY = "semgrep-oci-identity/v2"
KNOWN_DOCKER_IDS = (CONFIG_DIGEST, MANIFEST_DIGEST)
MANIFEST_MEDIA_TYPES = ("application/vnd.oci.image.manifest.v1+json",
                        "application/vnd.docker.distribution.manifest.v2+json")


# 诊断保留有界身份差异，不以ID字段名字相同就忽略存储格式区别。
class ImageIdentityError(ValueError):
    def __init__(self, item, mismatches):
        descriptor = item.get("Descriptor")
        descriptor = descriptor if type(descriptor) is dict else {}
        repos = item.get("RepoDigests")
        self.diagnostic = {"mismatches": mismatches, "expected_config_digest":CONFIG_DIGEST,
            "expected_manifest_digest":MANIFEST_DIGEST,"expected_repository":IMAGE,
            "actual_docker_image_id":item.get("Id"),"actual_architecture":item.get("Architecture"),
            "actual_os":item.get("Os"),"actual_descriptor_digest":descriptor.get("digest"),
            "actual_repo_digests":repos[:6] if type(repos) is list else None}
        super().__init__("SEMGREP_IMAGE_IDENTITY_MISMATCH: "+", ".join(mismatches))


def receipt_path(root):
    return ordinary(Path(root)/"tools/security-engines/semgrep/1.179.0/prepared.json")


# 核平台、仓库manifest和已知存储ID；manifest型ID必须有对应descriptor，不接受任意同名tag。
def validate_image(raw):
    values = strict_json(raw)
    if type(values) is not list or len(values)!=1 or type(values[0]) is not dict:
        raise ImageIdentityError({},["inspect_shape"])
    item=values[0]; mismatches=[]
    if item.get("Id") not in KNOWN_DOCKER_IDS: mismatches.append("docker_image_id")
    if item.get("Architecture")!="amd64": mismatches.append("architecture")
    if item.get("Os")!="linux": mismatches.append("os")
    repos=item.get("RepoDigests")
    if type(repos) is not list or not any(ref in (IMAGE,"docker.io/"+IMAGE) for ref in repos):
        mismatches.append("repository_manifest_digest")
    descriptor=item.get("Descriptor")
    # Manifest-style IDs require the matching platform-specific descriptor.
    # Older config-style stores may omit Descriptor; if provided it must match.
    if item.get("Id")==MANIFEST_DIGEST or descriptor is not None:
        if (type(descriptor) is not dict or descriptor.get("digest")!=MANIFEST_DIGEST
                or descriptor.get("mediaType") not in MANIFEST_MEDIA_TYPES):
            mismatches.append("platform_manifest_descriptor")
    if mismatches: raise ImageIdentityError(item,mismatches)
    return item


# 只核本地回执与Docker CLI字节，runtime_version_verified保持False，不启动daemon查询。
def inspect(root):
    ready, reason = False, "请由用户执行阶段4 PrepareEngine；不会自动拉取或探测。"
    docker_sha = None
    docker_image_id = None
    try:
        value = read_json(receipt_path(root))
        docker_sha = value.get("docker_sha256")
        docker_image_id = value.get("docker_image_id",value.get("image_id"))
        ready = (value["schema"]=="security-semgrep-tool/v1" and value["image"]==IMAGE
                 and value["image_id"]==IMAGE_ID and value["version"]==VERSION
                 and file_sha(DOCKER)==value["docker_sha256"])
        if "identity_policy" in value:
            ready = (ready and value["identity_policy"]==IDENTITY_POLICY
                     and value.get("config_digest")==CONFIG_DIGEST
                     and value.get("manifest_digest")==MANIFEST_DIGEST
                     and docker_image_id in KNOWN_DOCKER_IDS)
        if ready: reason="已保存固定镜像准备回执；本次准入仍会核实际镜像，尚非执行效果证明。"
    except (OSError, ValueError, KeyError, TypeError): pass
    return {"id":"semgrep-ce","version":VERSION,"image":IMAGE,"image_id":IMAGE_ID,
            "manifest_digest":MANIFEST_DIGEST,"ready":bool(ready),"reason":reason,
            "config_digest":CONFIG_DIGEST,"docker_image_id":docker_image_id,"identity_policy":IDENTITY_POLICY,
            "docker_sha256":docker_sha,
            "basis":"本地准备回执及CLI字节；GET不运行Docker","runtime_version_verified":False}


# 仅显式动作才准备镜像；已有冲突回执保留，local_only不拉取，制品摘要不冒称另做签名核验。
def prepare(root, *, local_only=False):
    root=Path(root).resolve()
    if receipt_path(root).exists():
        if not inspect(root)["ready"]: raise ValueError("PREPARATION_RECEIPT_CONFLICT_RETAINED")
        # Explicit user action rechecks the daemon; never silently repulls.
    directory=ordinary(Path(root)/"runtime/d26/tool-preparation"/uuid.uuid4().hex)
    directory.mkdir(parents=True,exist_ok=False)
    cli=DockerCommands(root,directory)
    if not receipt_path(root).exists() and not local_only:
        cli.require(cli.command(["pull","--platform","linux/amd64",IMAGE],timeout=900,stdout_limit=8*1024*1024))
    image=validate_image(cli.require(cli.command(["image","inspect",IMAGE]))["out"])
    value={"schema":"security-semgrep-tool/v1","version":VERSION,"image":IMAGE,"image_id":IMAGE_ID,
           "config_digest":CONFIG_DIGEST,"manifest_digest":MANIFEST_DIGEST,
           "docker_image_id":image["Id"],"identity_policy":IDENTITY_POLICY,"local_only_requested":local_only,
           "docker_sha256":file_sha(DOCKER),"runtime_version_verified":False,"engine_executed":False,
           "credential_policy":CREDENTIAL_POLICY,"management_job_profile":DOCKER_PROFILE,
           "signature_verification":"摘要绑定官方公开OCI元数据，未另做签名验证",
           "preparation_directory":directory.relative_to(root).as_posix()}
    save_new(directory/"result.json",encoded(value))
    if not receipt_path(root).exists(): save_new(receipt_path(root),encoded(value))
    return {"prepared":True,"receipt":str(directory/"result.json"),**inspect(root)}
