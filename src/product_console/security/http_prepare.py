# 用户显式镜像准备，仅组织固定制品和构建上下文，不由读取状态触发目标／引擎运行。
"""User-only image preparation. No containers/engines are started; no import-time effects."""
import argparse
import json
from pathlib import Path, PurePosixPath
import posixpath
import re
import shutil
import stat
import tarfile
import uuid
import zipfile
from workspace_layout import working_path
from ..local_projects import ordinary, save_new, read_json
from . import contracts as c
from .http_versions import (BASE_IMAGE, BASE_MANIFEST, BASE_CONFIG, BASE_INDEX, NODE_VERSION, PROFILE, recipe)
from .http_tool import receipt, inspect, EXPECTED_ADDONS, BUNDLED_ADDONS
from .docker_cli import DockerCommands, DOCKER
from .osv_tool import file_sha
from .adapters.osv import strict_json


# 基础镜像按平台、仓库manifest及已知存储ID核对，不凭可变tag判同一制品。
def require_base(item):
    repositories = item.get("RepoDigests") or []
    if (item.get("Architecture") != "amd64" or item.get("Os") != "linux"
            or item.get("Id") not in {BASE_CONFIG, BASE_MANIFEST}
            or not any(r in {BASE_IMAGE, "node@" + BASE_MANIFEST, "library/node@" + BASE_MANIFEST} for r in repositories)):
        raise ValueError("HTTP_BASE_IMAGE_IDENTITY_MISMATCH")
    descriptor = item.get("Descriptor")
    if item["Id"] == BASE_MANIFEST and (not isinstance(descriptor, dict) or descriptor.get("digest") != BASE_MANIFEST):
        raise ValueError("HTTP_BASE_MANIFEST_DESCRIPTOR_MISMATCH")


# 先限成员／展开大小，再拒绝越界、链接和大小写冲突名字，之后才解包已核ZIP。
def unzip_core(archive, destination):
    with zipfile.ZipFile(archive) as source:
        infos = source.infolist()
        if len(infos) > 10000 or sum(i.file_size for i in infos) > 1024**3:
            raise ValueError("CORE_ARCHIVE_LIMIT")
        names = set()
        for item in infos:
            path = PurePosixPath(item.filename)
            if path.is_absolute() or ".." in path.parts or "\\" in item.filename or ":" in item.filename:
                raise ValueError("CORE_ARCHIVE_PATH")
            if item.filename.casefold() in names or stat.S_ISLNK(item.external_attr >> 16):
                raise ValueError("CORE_ARCHIVE_LINK_OR_DUPLICATE")
            names.add(item.filename.casefold())
        source.extractall(destination)


# 归档内部链接有界解析为字节副本，不创建任意宿主链接；循环、外部目标和展开预算超限拒绝。
def untar(archive, destination):
    """Materialise archive-internal links as bytes; no Windows symlink privilege."""
    with tarfile.open(archive, "r:gz") as source:
        entries = source.getmembers()
        if len(entries) > 100000 or sum(x.size for x in entries) > 2*1024**3:
            raise ValueError("ARCHIVE_LIMIT")
        index = {}
        for item in entries:
            name = item.name.rstrip("/")
            path = PurePosixPath(name)
            if (not name or path.is_absolute() or ".." in path.parts or "\\" in name or ":" in name
                    or not (item.isfile() or item.isdir() or item.issym() or item.islnk())):
                raise ValueError("ARCHIVE_PATH_OR_MEMBER_TYPE")
            canonical = path.as_posix()
            if canonical in index:
                raise ValueError("ARCHIVE_DUPLICATE")
            index[canonical] = item
        def resolve(name, seen=()):
            if name not in index or name in seen or len(seen) >= 32:
                raise ValueError("ARCHIVE_LINK_TARGET_OR_CYCLE")
            item = index[name]
            if item.issym() or item.islnk():
                link = item.linkname
                if link.startswith("/") or "\\" in link or ":" in link:
                    raise ValueError("ARCHIVE_EXTERNAL_LINK")
                target = posixpath.normpath(posixpath.join(posixpath.dirname(name), link) if item.issym() else link)
                if target in {"..", "."} or target.startswith("../"):
                    raise ValueError("ARCHIVE_EXTERNAL_LINK")
                return resolve(target, (*seen, name))
            return name, item
        materialized_bytes, materialized_count = 0, 0
        def emit(name, relative, depth=0):
            nonlocal materialized_bytes, materialized_count
            if depth > 32:
                raise ValueError("ARCHIVE_LINK_DEPTH")
            resolved_name, item = resolve(name)
            target = ordinary(destination / relative)
            if item.isdir():
                target.mkdir(parents=True, exist_ok=True)
                if name != resolved_name:
                    descendants = [(n, i) for n, i in index.items() if n.startswith(resolved_name + "/")]
                    for child, child_item in descendants:
                        if not child_item.isdir():
                            emit(child, relative / PurePosixPath(child).relative_to(resolved_name), depth+1)
                return
            materialized_count += 1
            materialized_bytes += item.size
            if materialized_count > 150000 or materialized_bytes > 2*1024**3:
                raise ValueError("ARCHIVE_MATERIALIZED_LIMIT")
            target.parent.mkdir(parents=True, exist_ok=True)
            with source.extractfile(item) as incoming, target.open("xb") as output:
                shutil.copyfileobj(incoming, output, length=1024*1024)
            target.chmod(item.mode & 0o777)
        for name in index:
            emit(name, Path(name))


# 只认唯一顶层预构建应用，缺入口不临时npm安装或用内部重复package替代。
def target_package(directory):
    # Upstream ships both package.json and build/package.json with the same name.
    # Only the archive's single top-level app package owns build/app.js/dependencies.
    children = list(directory.iterdir())
    if len(children) != 1 or not children[0].is_dir():
        raise ValueError("HTTP_TARGET_ARCHIVE_ROOT")
    package = children[0] / "package.json"
    value = read_json(package)
    if value.get("name") != "juice-shop" or value.get("version") != "20.3.0":
        raise ValueError("TARGET_PACKAGE_VERSION_MISMATCH")
    if not (package.parent / "build/app.js").is_file():
        raise ValueError("TARGET_PREBUILT_ENTRY_MISSING_NO_NPM_FALLBACK")
    return package


def target_recipe():
    return ("FROM " + BASE_IMAGE + "\n"
        "COPY --chown=65532:65532 app /app\nUSER 65532:65532\nWORKDIR /app\n"
        'ENTRYPOINT ["node","build/app.js"]\n')


# 仅从旧完整准备原件匹配相同资产／Dockerfile，再由调用者核实际镜像，不凭tag复用。
def reusable_target(root, expected):
    """Reuse only an actually built target with unchanged archive and recipe.

    Current Docker image ID/config are independently rechecked before publication.
    Old receipts and contexts are not changed; no tag-only or guessed reuse.
    """
    base = ordinary(root / "tools/security-engines/zap-http/2.17.0/recipes")
    for path in sorted(base.glob("*/prepared.json")):
        try:
            old = read_json(ordinary(path))
            relative = old["preparation_directory"]
            if not re.fullmatch(r"runtime/d31/preparation/[0-9a-f]{32}", relative):
                continue
            previous = ordinary(root / relative)
            if (old["schema"] != "security-http-tool/v1" or old["base_manifest"] != BASE_MANIFEST
                    or old["base_config"] != BASE_CONFIG or old["node_version"] != NODE_VERSION
                    or old["docker_sha256"] != file_sha(DOCKER)
                    or old["target_started"] is not False or old["engine_executed"] is not False
                    or not re.fullmatch(r"sha256:[0-9a-f]{64}", old["target_image_id"])
                    or read_json(previous / "result.json") != old
                    or read_json(previous / "assets.json") != expected
                    or ordinary(previous / "target-context/Dockerfile").read_bytes() != target_recipe().encode("utf-8")):
                continue
            return {"image_id":old["target_image_id"],"receipt_path":path.relative_to(root).as_posix(),
                    "receipt_sha256":file_sha(path),"basis":"unchanged archives and exact target Dockerfile; image inspected again"}
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return None


# 当前成员字节和下载制品先核，准备上下文及镜像逐步留痕；前后配方变化或helper未知不发布成功回执。
def prepare(root, downloads, *, local_only=False):
    root, downloads = ordinary(Path(root).absolute()), ordinary(Path(downloads).absolute())
    if receipt(root).exists():
        status = inspect(root)
        if not status["ready"]:
            raise ValueError("HTTP_PREPARATION_CONFLICT_OLD_RECEIPT_RETAINED")
        return {"prepared": True, "existing_receipt": True, **status}
    before = recipe(root)
    expected = read_json(root / "实施记录/D30_准备制品清单.json")
    reuse = reusable_target(root, expected)
    assets = {}
    for item in expected["artifacts"]:
        path = ordinary(downloads / item["filename"])
        if not path.is_file() or file_sha(path) != item["sha256"]:
            raise ValueError("HTTP_PREPARATION_ASSET_MISMATCH:" + item["filename"])
        assets[item["id"]] = path
    directory = ordinary(root / "runtime/d31/preparation" / uuid.uuid4().hex)
    directory.mkdir(parents=True, exist_ok=False)
    save_new(directory / "assets.json", c.encoded(expected))
    work = directory / "unpacked"
    work.mkdir()
    unzip_core(assets["zap-core"], work / "core")
    untar(assets["temurin-jre"], work / "jre")
    if not reuse:
        untar(assets["juice-shop"], work / "target")
    jars = list((work / "core").rglob("zap-2.17.0.jar"))
    java = list((work / "jre").rglob("bin/java"))
    package = target_package(work / "target") if not reuse else None
    if len(jars) != 1 or len(java) != 1:
        raise ValueError("HTTP_ARCHIVE_LAYOUT_NOT_REGISTERED")
    tool_context, target_context = directory / "tool-context", directory / "target-context"
    tool_context.mkdir()
    target_context.mkdir()
    shutil.copytree(jars[0].parent, tool_context / "zap")
    shutil.copytree(java[0].parent.parent, tool_context / "jre", symlinks=True)
    # Remove the copied core archive's optional add-ons only, never user originals.
    for addon in (tool_context / "zap").rglob("*.zap"):
        ordinary(addon)
        if not addon.resolve().is_relative_to((tool_context / "zap").resolve()):
            raise ValueError("COPIED_ADDON_PATH_OUTSIDE_CONTEXT")
        if addon.name in BUNDLED_ADDONS:
            if file_sha(addon) != BUNDLED_ADDONS[addon.name]:
                raise ValueError("HTTP_BUNDLED_ADDON_MISMATCH")
        else:
            addon.unlink()
    plugin_dir = tool_context / "zap/plugin"
    plugin_dir.mkdir(exist_ok=True)
    for name in EXPECTED_ADDONS:
        if name in assets:
            shutil.copy2(assets[name], plugin_dir / assets[name].name)
    shutil.copy2(working_path(root, "product_console/security/http_worker.mjs"), tool_context / "http-worker.mjs")
    java_copy = tool_context / "jre/bin/java"
    java_copy.chmod(java_copy.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    # NTFS does not retain Linux executable bits. A local tar carries the frozen
    # JRE file modes without BuildKit-only COPY flags or any build-time RUN.
    def jre_mode(info):
        info.mode = 0o755
        info.uid = info.gid = 0
        info.uname = info.gname = ""
        return info
    with tarfile.open(tool_context / "jre.tar", "w") as archive:
        archive.add(tool_context / "jre", arcname=".", filter=jre_mode)
    if package is not None:
        shutil.copytree(package.parent, target_context / "app", symlinks=True)
    if not reuse and not (target_context / "app/build/app.js").is_file():
        raise ValueError("TARGET_PREBUILT_ENTRY_MISSING_NO_NPM_FALLBACK")
    tool_dockerfile = (
        "FROM " + BASE_IMAGE + "\n"
        "COPY zap /opt/zap\nADD jre.tar /opt/jre/\nCOPY http-worker.mjs /opt/http-worker.mjs\n"
        "LABEL security.http.recipe=" + before["sha256"] + "\n"
        "ENV HOME=/tmp JAVA_HOME=/opt/jre\nUSER 65532:65532\nWORKDIR /tmp\n"
        'ENTRYPOINT ["node","/opt/http-worker.mjs"]\n')
    target_dockerfile = target_recipe()
    save_new(tool_context / "Dockerfile", tool_dockerfile.encode("utf-8"))
    save_new(target_context / "Dockerfile", target_dockerfile.encode("utf-8"))
    cli = DockerCommands(root, directory)
    if not local_only:
        cli.require(cli.command(["pull", "--platform", "linux/amd64", BASE_IMAGE],
                                timeout=900, stdout_limit=4*1024*1024))
    base_item = strict_json(cli.require(cli.command(["image", "inspect", BASE_IMAGE]))["out"])[0]
    require_base(base_item)
    image_ids = {}
    if reuse:
        image = strict_json(cli.require(cli.command(["image", "inspect", reuse["image_id"]]))["out"])[0]
        cfg = image.get("Config") or {}
        if (image.get("Id") != reuse["image_id"] or image.get("Os") != "linux" or image.get("Architecture") != "amd64"
                or cfg.get("User") != "65532:65532" or cfg.get("WorkingDir") != "/app"
                or cfg.get("Entrypoint") != ["node", "build/app.js"]):
            raise ValueError("HTTP_REUSED_TARGET_IMAGE_MISMATCH")
        image_ids["target"] = image["Id"]
    for name, context in (("tool", tool_context), ("target", target_context)):
        if name == "target" and reuse:
            continue
        tag = "security-http-" + name + ":d31-" + directory.name[:12]
        iidfile = directory / (name + ".iid")
        cli.require(cli.command(["build", "--platform=linux/amd64", "--network=none", "--pull=false",
                                 "--tag", tag, "--iidfile", str(iidfile), str(context)],
                                timeout=1200, stdout_limit=4*1024*1024))
        image = strict_json(cli.require(cli.command(["image", "inspect", tag]))["out"])[0]
        iid = iidfile.read_text("ascii").strip()
        if (image.get("Os") != "linux" or image.get("Architecture") != "amd64"
                or iid not in {image.get("Id"), (image.get("Descriptor") or {}).get("digest")}):
            raise ValueError("LOCAL_DOCKER_IMAGE_ID_NOT_CLOSED")
        image_ids[name] = image["Id"]
    if before != recipe(root) or cli.unknown:
        raise ValueError("HTTP_RECIPE_CHANGED_OR_HELPER_UNKNOWN")
    value = {"schema": "security-http-tool/v1", "recipe": before, "node_version": NODE_VERSION,
             "base_index": BASE_INDEX, "base_manifest": BASE_MANIFEST, "base_config": BASE_CONFIG,
             "tool_image_id": image_ids["tool"], "target_image_id": image_ids["target"],
             "derived_image_identity_kind": "local_docker_image_id_not_registry_digest",
             "profile": PROFILE, "docker_sha256": file_sha(DOCKER),
             "engine_executed": False, "runtime_verified": False,
             "target_started": False, "preparation_directory": directory.relative_to(root).as_posix()}
    if reuse:
        value["target_reuse"] = reuse
    save_new(directory / "result.json", c.encoded(value))
    save_new(receipt(root), c.encoded(value))
    return {"prepared": True, **value}


# 低磁盘路径仍核旧worker／资产及实际镜像，只新建标签元数据，不把变更worker当同一旧包。
def refresh_unchanged_tool(root, downloads):
    """Explicit low-disk path: verified old engine image, metadata-only new label.

    Never treats changed worker/assets as reusable, never runs a container, and
    keeps the previous image, receipt, failed preparation and build contexts.
    """
    root,downloads=ordinary(Path(root).absolute()),ordinary(Path(downloads).absolute())
    if receipt(root).exists():
        if not inspect(root)['ready']:raise ValueError('HTTP_PREPARATION_CONFLICT_OLD_RECEIPT_RETAINED')
        return inspect(root)
    before=recipe(root);expected=read_json(root/'实施记录/D30_准备制品清单.json')
    for item in expected['artifacts']:
        if file_sha(ordinary(downloads/item['filename']))!=item['sha256']:raise ValueError('HTTP_PREPARATION_ASSET_MISMATCH')
    reuse=reusable_target(root,expected)
    if reuse is None:raise ValueError('HTTP_NO_VERIFIED_TARGET_FOR_LOW_DISK_REUSE')
    candidate=None
    for path in sorted((root/'tools/security-engines/zap-http/2.17.0/recipes').glob('*/prepared.json')):
        try:
            old=read_json(path);relative=old['preparation_directory']
            if not re.fullmatch(r'runtime/d31/preparation/[0-9a-f]{32}',relative):continue
            previous=ordinary(root/relative)
            worker=[x for x in old['recipe']['files'] if x['path']=='product_console/security/http_worker.mjs']
            if (read_json(previous/'result.json')!=old or read_json(previous/'assets.json')!=expected
                or old['base_manifest']!=BASE_MANIFEST or old['base_config']!=BASE_CONFIG
                or old['docker_sha256']!=file_sha(DOCKER) or old['node_version']!=NODE_VERSION
                or old['target_started'] is not False or old['engine_executed'] is not False
                or len(worker)!=1 or worker[0]['sha256']!=file_sha(working_path(root,'product_console/security/http_worker.mjs'))
                or file_sha(previous/'tool-context/http-worker.mjs')!=worker[0]['sha256']):continue
            candidate=(path,old);break
        except (OSError,KeyError,TypeError,ValueError):continue
    if candidate is None:raise ValueError('HTTP_NO_VERIFIED_UNCHANGED_WORKER_IMAGE')
    path,old=candidate
    directory=ordinary(root/'runtime/d31/preparation'/uuid.uuid4().hex);directory.mkdir(parents=True,exist_ok=False)
    save_new(directory/'assets.json',c.encoded(expected))
    cli=DockerCommands(root,directory)
    require_base(strict_json(cli.require(cli.command(['image','inspect',BASE_IMAGE]))['out'])[0])
    image=strict_json(cli.require(cli.command(['image','inspect',old['tool_image_id']]))['out'])[0];cfg=image.get('Config') or {}
    if (image.get('Id')!=old['tool_image_id'] or image.get('Os')!='linux' or image.get('Architecture')!='amd64'
        or cfg.get('User')!='65532:65532' or cfg.get('WorkingDir')!='/tmp'
        or cfg.get('Entrypoint')!=['node','/opt/http-worker.mjs']
        or (cfg.get('Labels') or {}).get('security.http.recipe')!=old['recipe']['sha256']):
        raise ValueError('HTTP_REUSED_TOOL_IMAGE_MISMATCH')
    target=strict_json(cli.require(cli.command(['image','inspect',reuse['image_id']]))['out'])[0];cfg=target.get('Config') or {}
    if (target.get('Id')!=reuse['image_id'] or target.get('Os')!='linux' or target.get('Architecture')!='amd64'
        or cfg.get('User')!='65532:65532' or cfg.get('WorkingDir')!='/app'
        or cfg.get('Entrypoint')!=['node','build/app.js'] or cfg.get('Volumes')):raise ValueError('HTTP_REUSED_TARGET_IMAGE_MISMATCH')
    context=directory/'tool-context'
    save_new(context/'Dockerfile',('FROM '+image['Id']+'\nLABEL security.http.recipe='+before['sha256']+'\n').encode())
    save_new(context/'http-worker.mjs',working_path(root,'product_console/security/http_worker.mjs').read_bytes())
    save_new(directory/'target-context/Dockerfile',target_recipe().encode())
    iidfile=directory/'tool.iid';tag='security-http-tool:d33-'+directory.name[:12]
    cli.require(cli.command(['build','--platform=linux/amd64','--network=none','--pull=false','--tag',tag,'--iidfile',str(iidfile),str(context)],timeout=300))
    built=strict_json(cli.require(cli.command(['image','inspect',tag]))['out'])[0]
    if (iidfile.read_text('ascii').strip() not in {built['Id'],(built.get('Descriptor') or {}).get('digest')}
        or built['Os']!='linux' or built['Architecture']!='amd64'
        or built['Config'].get('Labels',{}).get('security.http.recipe')!=before['sha256']
        or before!=recipe(root) or cli.unknown):raise ValueError('HTTP_REFRESH_IDENTITY_NOT_CLOSED')
    value={'schema':'security-http-tool/v1','recipe':before,'node_version':NODE_VERSION,
        'base_index':BASE_INDEX,'base_manifest':BASE_MANIFEST,'base_config':BASE_CONFIG,
        'tool_image_id':built['Id'],'target_image_id':target['Id'],'profile':PROFILE,'docker_sha256':file_sha(DOCKER),
        'engine_executed':False,'runtime_verified':False,'target_started':False,
        'preparation_directory':directory.relative_to(root).as_posix(),'derived_image_identity_kind':'local_docker_image_id_not_registry_digest',
        'target_reuse':reuse,'tool_reuse':{'receipt_path':path.relative_to(root).as_posix(),'receipt_sha256':file_sha(path),
            'image_id':image['Id'],'worker_sha256':worker[0]['sha256'],'basis':'unchanged worker and all archive identities; actual prior image checked; metadata-only label build'}}
    save_new(directory/'result.json',c.encoded(value));save_new(receipt(root),c.encoded(value));return value


# status、默认说明和显式执行分流，准备参数不能与只读status混用。
def main():
    parser = argparse.ArgumentParser(description="阶段8B用户准备；无--execute只输出说明，不启动应用。")
    from workspace_layout import workspace_root
    parser.add_argument("--root", type=Path, default=workspace_root(__file__))
    parser.add_argument("--downloads", type=Path)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--status", action="store_true", help="仅读本地回执与CLI字节，不调用Docker")
    parser.add_argument("--local-only", action="store_true")
    parser.add_argument('--reuse-unchanged-tool',action='store_true',help='明确请求低磁盘复用：严格核旧工具原件/镜像，只新建配方标签，不启动容器')
    args = parser.parse_args()
    if args.status:
        if args.execute or args.local_only or args.reuse_unchanged_tool or args.downloads is not None:
            parser.error("--status不能与准备参数混用")
        print(json.dumps(inspect(args.root), ensure_ascii=False, indent=2))
        return
    if not args.execute:
        print(json.dumps({"executed": False, "base_image": BASE_IMAGE, "node_version": NODE_VERSION,
                          "notice": "提供固定downloads目录和--execute才准备镜像；无应用/引擎启动。"}, ensure_ascii=False))
        return
    if args.downloads is None:
        parser.error("--execute需要--downloads")
    result=refresh_unchanged_tool(args.root,args.downloads) if args.reuse_unchanged_tool else prepare(args.root,args.downloads,local_only=args.local_only)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

