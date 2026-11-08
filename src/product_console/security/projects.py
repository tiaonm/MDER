# 安全中心源码接入主链：声明清单→分批核字节→提交不可变快照→生成适用计划；导入和计划不运行目标。
"""Workspace-scoped multi-batch intake, durable commit and read-only planning."""
import base64
import binascii
from copy import deepcopy
import uuid

from ..store import timestamp
from . import FRAMEWORK_VERSION
from . import contracts as c
from .catalog import default_registry
from .evidence import SourceFiles
from .inventory import analyze
from .planning import build
from .repository import SecurityRepository
from . import intake_capacity


class SecurityProjects:
    # 元数据仓库与按工作区隔离的源文件存储分离，能力目录允许显式注入，不由上传内容自行启用引擎。
    def __init__(self, root, store, registry=None):
        self.store = store
        self.repository = SecurityRepository(store)
        self.sources = SourceFiles(root, store.workspace)
        self.registry = registry if registry is not None else default_registry()

    # 公开快照仅取既定字段并深拷贝，完整内部上传清单由来源仓库管理。
    @staticmethod
    def public(value):
        keys = ("id", "project_id", "name", "version_label", "created_at", "source_sha256",
                "selection_sha256", "file_count", "total_bytes", "source_scope", "plan_id",
                "intake_policy_version", "environment_roots", "calibration")
        return {key: deepcopy(value[key]) for key in keys if key in value}

    # 先核声明契约；带calibration标记时必须与登记对照集原文件集合及摘要精确一致，普通项目不能冒充校准。
    def begin(self, payload, key):
        selected = c.manifest(payload)
        if "calibration" in selected:
            from .calibration_datasets import load
            dataset = load(self.sources.root, selected["calibration"]["dataset_id"])
            if (selected["calibration"]["dataset_sha256"] != dataset["sha256"]
                    or selected["files"] != dataset["source_files"] or selected["excluded"]):
                c.fail("CALIBRATION_SOURCE", "只有登记对照集的确切文件集合可标记为平台校准，未改写普通项目归属。", 409)

        # 工作区锁内核上传容量和累计声明字节，再以幂等键稳定生成上传身份；此时只登记清单。
        def operation(db):
            self.repository.lock(db)
            uploads = self.repository.list("upload", db)
            intake_capacity.require_room(self.sources.root,self.store.workspace,len(uploads),selected)
            if sum(row["total_bytes"] for row in uploads) + selected["total_bytes"] > c.LIMITS["workspace_bytes"]:
                c.fail("WORKSPACE_LIMIT", "工作区声明源文件总量超过500MiB。", 409)
            upload_id = "su-" + uuid.uuid5(uuid.NAMESPACE_URL, self.store.workspace + ":security-upload:" + key).hex
            value = {"schema": "security-upload/v3" if "calibration" in selected else "security-upload/v2" if "intake_policy_version" in selected else "security-upload/v1", "workspace": self.store.workspace,
                     "id": upload_id, "project_id": str(uuid.uuid5(uuid.NAMESPACE_URL, upload_id)),
                     "created_at": timestamp(), **selected, "file_count": len(selected["files"]),
                     "source_scope": "platform-fixed-calibration" if "calibration" in selected else "browser-selected-files", "framework_version": FRAMEWORK_VERSION}
            self.repository.insert(db, "upload", value)
            return self.public(value)

        return self.store.command(key, "security.upload.begin", selected, operation)

    # 到达状态只核存在和大小，明确received_bytes_verified=false；SHA及完整集合留给提交重核。
    def status(self, upload_id):
        upload = self.repository.get("upload", upload_id)
        received, missing = [], []
        for entry in upload["files"]:
            path = self.sources.path(upload_id, entry["path"])
            (received if path.is_file() and path.stat().st_size == entry["bytes"] else missing).append(entry["path"])
        with self.store.connect() as db:
            committed = self.repository.committed(db, upload_id)
        return {**self.public(upload), "received_files": len(received), "missing_paths": missing,
                "received_bytes_verified": False,
                "note": "此处只核到达大小；提交快照前重新核完整集合和逐文件SHA256。",
                "snapshot_id": committed["id"] if committed else None}

    # 整批先核已声明路径、规范Base64、大小／SHA及预算，任何一项不符都在写本批前拒绝。
    def upload_batch(self, upload_id, payload, key):
        c.fields(payload, {"schema", "files"})
        c.schema(payload["schema"], "security-upload-batch/v1")
        upload = self.repository.get("upload", upload_id)
        expected = {item["path"]: item for item in upload["files"]}
        if type(payload["files"]) is not list or not 1 <= len(payload["files"]) <= 100:
            c.fail("BATCH_COUNT", "每批需要1至100个文件。")
        rows, seen, total = [], set(), 0
        for item in payload["files"]:
            c.fields(item, {"path", "content_base64"})
            name = c.relative_path(item["path"])
            if name in seen or name not in expected:
                c.fail("BATCH_PATH", "批次重复或包含未声明的文件。")
            seen.add(name)
            entry = expected[name]
            value = item["content_base64"]
            if type(value) is not str or len(value) > 4 * ((entry["bytes"] + 2) // 3):
                c.fail("BATCH_ENCODING", "源文件编码或长度无效。")
            try:
                raw = base64.b64decode(value, validate=True)
            except (ValueError, binascii.Error):
                c.fail("BATCH_ENCODING", "源文件不是有效base64。")
            if (base64.b64encode(raw).decode("ascii") != value or len(raw) != entry["bytes"]
                    or c.digest(raw) != entry["sha256"]):
                c.fail("BATCH_DIGEST", "上传字节与预先声明的文件摘要不一致，未写入本批。", 409)
            total += len(raw)
            if total > c.LIMITS["batch_bytes"]:
                c.fail("BATCH_SIZE", "本批原始字节超过4MiB。")
            rows.append((entry, raw))
        request = {"upload_id": upload_id, "files": [entry for entry, _ in rows]}

        # 持工作区锁后再核上传未提交，写入遵循SourceFiles规则；数据库失败不能假设磁盘写入自动回滚。
        def operation(db):
            self.repository.lock(db)
            self.repository.get("upload", upload_id, db)
            if self.repository.committed(db, upload_id):
                c.fail("UPLOAD_COMMITTED", "该上传已经形成快照，不能追加或改写源文件。", 409)
            for entry, raw in rows:
                self.sources.write(upload_id, entry, raw)
            return {"id": upload_id, "accepted_paths": [entry["path"] for entry, _ in rows],
                    "accepted_bytes": total, "snapshot_committed": False}

        return self.store.command(key, "security.upload.batch", request, operation)

    # 必须提交看到的选择摘要，防止排除范围或清单已经变化却沿旧意图封快照。
    def commit(self, upload_id, payload, key):
        c.fields(payload, {"schema", "expected_selection_sha256"})
        c.schema(payload["schema"], "security-upload-commit/v1")
        c.sha(payload["expected_selection_sha256"])

        # 锁内核完整源集合后建立稳定快照和计划，画像／规划只读源字节，不安装依赖或启动引擎。
        def operation(db):
            self.repository.lock(db)
            upload = self.repository.get("upload", upload_id, db)
            if upload["selection_sha256"] != payload["expected_selection_sha256"]:
                c.fail("SELECTION_CHANGED", "待提交文件清单或排除范围不一致。", 409)
            prior = self.repository.committed(db, upload_id)
            if prior:
                return self.public(self.repository.get("snapshot", prior["id"], db))
            if len(self.repository.list("snapshot", db)) >= c.LIMITS["snapshots"]:
                c.fail("SNAPSHOT_LIMIT", "工作区快照达到50份上限。", 409)
            self.sources.verify(upload)
            snapshot_id = "ss-" + uuid.uuid5(uuid.NAMESPACE_URL, upload_id).hex
            plan_id = "sp-" + uuid.uuid5(uuid.NAMESPACE_URL, snapshot_id).hex
            snapshot = {**deepcopy(upload), "schema": "security-source-snapshot/v3" if upload["schema"] == "security-upload/v3" else "security-source-snapshot/v2" if upload["schema"] == "security-upload/v2" else "security-source-snapshot/v1", "id": snapshot_id,
                        "upload_id": upload_id, "created_at": timestamp(), "plan_id": plan_id,
                        "source_execution": False, "engine_execution": False}
            inventory = analyze(snapshot["files"], lambda entry: self.sources.read(upload_id, entry))
            plan = build(snapshot, inventory, self.registry)
            plan["created_at"] = snapshot["created_at"]
            plan.pop("sha256")
            plan["sha256"] = c.digest(c.encoded(plan))
            self.repository.insert(db, "snapshot", snapshot)
            self.repository.insert(db, "plan", plan)
            return self.public(snapshot)

        return self.store.command(key, "security.upload.commit", {"upload_id": upload_id, **payload}, operation)

    # 只列已提交快照，不把尚在传输的upload当可执行项目。
    def list(self):
        return [self.public(row) for row in self.repository.list("snapshot")]

    # 快照、原upload和plan须在身份／清单／选择范围／摘要上闭合；verify_sources=False只省当前源字节复核，不表示已核当前文件。
    def detail(self, snapshot_id, *, verify_sources=True):
        snapshot = self.repository.get("snapshot", snapshot_id)
        upload = self.repository.get("upload", snapshot["upload_id"])
        if (snapshot["project_id"] != upload["project_id"] or snapshot["files"] != upload["files"]
                or snapshot["excluded"] != upload["excluded"]
                or snapshot["source_sha256"] != upload["source_sha256"]
                or snapshot["selection_sha256"] != upload["selection_sha256"]
                or c.selection_scope(snapshot) != c.selection_scope(upload)
                or snapshot["source_sha256"] != c.digest(c.encoded(snapshot["files"]))
                or snapshot["selection_sha256"] != c.digest(c.encoded(c.selection_scope(snapshot)))):
            c.fail("SNAPSHOT_BINDING", "快照与原上传的身份或清单不一致。", 409)
        if verify_sources:
            self.sources.verify(upload)
        plan = self.repository.get("plan", snapshot["plan_id"])
        if (plan["workspace"] != snapshot["workspace"] or plan["snapshot_id"] != snapshot_id
                or plan["source_sha256"] != snapshot["source_sha256"]
                or plan["selection_sha256"] != snapshot["selection_sha256"]
                or c.digest(c.encoded({k: v for k, v in plan.items() if k != "sha256"})) != plan["sha256"]):
            c.fail("PLAN_BINDING", "计划与快照或内容摘要不一致。", 409)
        return {"snapshot": snapshot, "plan": plan, "source_current": True if verify_sources else None,
                "execution_enabled": False, "findings": None}
