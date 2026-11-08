# 已登记历史包的只读适配：核冻结字节后生成展示记录，不重新执行目标，也不创建正式Run或Evaluation。
"""Read-only projections of the explicitly approved historical delivery ZIPs.

This module never extracts archives, contacts targets, or creates
core Run/Evaluation records. ``verified`` means package byte integrity only.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path, PurePosixPath
import re
import stat
import unicodedata
import zipfile


MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_MEMBER_BYTES = 16 * 1024 * 1024
MAX_EXPANDED_BYTES = 96 * 1024 * 1024
MAX_MEMBERS = 10_000
INTEGRITY_SCOPE = "仅核对冻结ZIP及manifest所列原件字节；不等于独立复核或正式证据准入。"
CUSTOMER_INTEGRITY_SCOPE = "仅核对当前客户ZIP及manifest所列交付字节；派生摘录不等于内部原件，不构成完整校准、原环境收尾的独立复核或正式证据准入。"


# 统一携带来源失败码与可展示说明，让缺失、损坏和不支持保持不同状态。
class HistoryError(ValueError):
    def __init__(self, code: str, message: str):
        self.code = code
        self.message = message
        super().__init__(message)


# 拒绝重复JSON键，避免解析后的单值掩盖原件中互相矛盾的字段。
def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise HistoryError("unsupported", "来源JSON含重复字段。")
        result[key] = value
    return result


# 来源须为UTF-8 JSON且不含非有限值；格式失败不按空对象继续。
def _json(raw: bytes):
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(ValueError("non-finite")))
    except (UnicodeError, ValueError, RecursionError) as exc:
        if isinstance(exc, HistoryError):
            raise
        raise HistoryError("unsupported", "来源不是受支持的UTF-8 JSON。") from exc


# 适配器只接受对象形状，不从列表或标量猜测元数据。
def _object(value):
    if not isinstance(value, dict):
        raise HistoryError("unsupported", "来源元数据结构不受支持。")
    return value


# 读取随工作源码登记的来源目录；目录登记不证明ZIP存在或完整。
def _sources():
    content = _json(Path(__file__).with_name("sources.json").read_bytes())
    if not isinstance(content, list):
        raise HistoryError("unsupported", "历史来源目录格式不受支持。")
    return content


# 只允许具名来源，不能通过API传入任意宿主文件路径。
def _definition(source_id: str):
    for source in _sources():
        if source["id"] == source_id:
            return source
    raise HistoryError("unsupported", "未登记的历史来源；本轮只接入具名冻结材料。")


# 按包内POSIX路径拒绝绝对路径、回退段和Windows歧义字符。
def _path(name: str):
    if (not isinstance(name, str) or not name or "\\" in name or ":" in name
            or any(ord(c) < 32 for c in name) or name.startswith("/")):
        raise HistoryError("unsafe_path", "历史包包含不规范路径。")
    parts = name.split("/")
    if any(part in {"", ".", ".."} or part.endswith((".", " ")) for part in parts):
        raise HistoryError("unsafe_path", "历史包包含不规范路径。")
    return name


# 登记路径解析后仍须位于材料根内，不能跨出已批准来源。
def _source_path(root: Path, source):
    relative = _path(source["path"])
    resolved_root = Path(root).resolve()
    candidate = resolved_root.joinpath(*relative.split("/")).resolve()
    try:
        candidate.relative_to(resolved_root)
    except ValueError as exc:
        raise HistoryError("unsafe_path", "来源路径超出项目材料根。") from exc
    return candidate


# 这里只探测文件可用性；完整摘要和manifest核对在实际读取时进行。
def catalog(root: Path) -> list[dict]:
    result = []
    for source in _sources():
        path = _source_path(root, source)
        result.append({key: source[key] for key in ("id", "title", "domain", "description")}
                      | {"available": path.is_file()}
                      | ({"format": "project_checks"} if source.get("format") == "project_checks" else {}))
    return result


# 摘要绑定原始字节，不对来源重排或格式化后再核。
def _digest(raw: bytes):
    return sha256(raw).hexdigest()


# 用带分隔符的来源标识生成稳定展示ID；它不是新的执行标识。
def _hash_id(prefix: str, *parts):
    return prefix + _digest("\0".join(parts).encode("utf-8"))[:24]


# 逐条核路径、大小和摘要；exact模式还要求除manifest自身外成员集合完全相同。
# 非exact模式保留旧格式的非文件声明，不把无摘要声明算作字节完整性依据。
def _check_manifest(payload: dict[str, bytes], name: str, *, exact=False, size_field="size_bytes"):
    manifest = _object(_json(payload[name]))
    entries = manifest.get("files")
    if not isinstance(entries, list):
        raise HistoryError("unsupported", "manifest缺少文件清单。")
    parent = str(PurePosixPath(name).parent)
    parent = "" if parent == "." else parent + "/"
    seen = set()
    for entry in entries:
        entry = _object(entry)
        # Some source-specific manifests carry non-file declarations. Only
        # digest-bearing file declarations are accepted as integrity evidence.
        if "sha256" not in entry:
            if exact:
                raise HistoryError("unsupported", "manifest条目缺少摘要。")
            continue
        member = parent + _path(entry.get("path"))
        if member in seen:
            raise HistoryError("unsafe_path", "manifest含重复文件。")
        seen.add(member)
        if member not in payload:
            raise HistoryError("missing_file", "manifest所列原件缺失：" + member)
        expected_size = entry.get(size_field)
        if not isinstance(expected_size, int) or isinstance(expected_size, bool):
            raise HistoryError("unsupported", "manifest文件大小无效。")
        digest = entry.get("sha256")
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise HistoryError("unsupported", "manifest摘要格式无效。")
        raw = payload[member]
        if len(raw) != expected_size or _digest(raw) != digest:
            raise HistoryError("digest_mismatch", "原件大小或摘要不符：" + member)
    if exact and seen != set(payload) - {name}:
        raise HistoryError("missing_file", "包成员与manifest完整文件集合不一致。")


# 先核整个ZIP冻结摘要，再在内存中检查成员路径、类型、展开预算及专属manifest；不解压到宿主。
# 旁页另核嵌套manifest，客户项目包另核实际ZIP路径门，不能只相信外层清单。
def _verified(root: Path, source_id: str):
    source = _definition(source_id)
    path = _source_path(root, source)
    try:
        if path.stat().st_size > MAX_ARCHIVE_BYTES:
            raise HistoryError("limits_exceeded", "历史包超过本轮大小上限。")
        raw = path.read_bytes()
    except OSError as exc:
        raise HistoryError("missing_file", "已登记的历史ZIP不存在或不可读取。") from exc
    if len(raw) > MAX_ARCHIVE_BYTES:
        raise HistoryError("limits_exceeded", "历史包超过本轮大小上限。")
    if _digest(raw) != source["sha256"]:
        raise HistoryError("digest_mismatch", "历史ZIP与冻结来源摘要不符。")
    payload = {}
    folded = set()
    try:
        with zipfile.ZipFile(BytesIO(raw)) as archive:
            members = archive.infolist()
            if len(members) > MAX_MEMBERS:
                raise HistoryError("limits_exceeded", "历史包成员数超过本轮上限。")
            if sum(item.file_size for item in members) > MAX_EXPANDED_BYTES:
                raise HistoryError("limits_exceeded", "历史包展开总大小超过本轮上限。")
            for member in members:
                if member.orig_filename != member.filename:
                    raise HistoryError("unsafe_path", "历史包成员名含截断字符。")
                name = _path(member.filename.rstrip("/") if member.is_dir() else member.filename)
                # 规范化和大小写折叠共同防止跨文件系统解压后的同名覆盖。
                folded_name = unicodedata.normalize("NFC", name).casefold()
                if folded_name in folded:
                    raise HistoryError("unsafe_path", "历史包存在重复或大小写冲突成员。")
                folded.add(folded_name)
                mode = stat.S_IFMT(member.external_attr >> 16)
                if mode not in (0, stat.S_IFREG, stat.S_IFDIR) or member.flag_bits & 1:
                    raise HistoryError("unsafe_path", "历史包含链接、特殊文件或加密成员。")
                if member.file_size > MAX_MEMBER_BYTES:
                    raise HistoryError("limits_exceeded", "历史包单个成员过大。")
                if member.file_size > max(1, member.compress_size) * 1000:
                    raise HistoryError("limits_exceeded", "历史包成员压缩比例超过上限。")
                if not member.is_dir():
                    payload[name] = archive.read(member)
    except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError) as exc:
        raise HistoryError("unsupported", "ZIP损坏或压缩格式不受支持。") from exc
    if source["format"] == "d4":
        manifest_name = "evidence/" + source["run_id"] + "/manifest.json"
        for name, digest in ((manifest_name, source["manifest_sha256"]),
                             ("report.md", source["report_sha256"])):
            if name not in payload:
                raise HistoryError("missing_file", "历史包缺少必需文件：" + name)
            if _digest(payload[name]) != digest:
                raise HistoryError("digest_mismatch", "历史报告或manifest摘要不符。")
        _check_manifest(payload, manifest_name)
    elif source["format"] == "security_v3":
        if "manifest.json" not in payload:
            raise HistoryError("missing_file", "安全历史包缺少manifest。")
        _check_manifest(payload, "manifest.json", exact=True)
        # The outer manifest binds nested manifests as bytes. Validate the
        # file references in the nested manifests as well.
        for name in payload:
            if name != "manifest.json" and name.endswith("manifest.json"):
                value = _object(_json(payload[name]))
                if isinstance(value.get("files"), list):
                    _check_manifest(payload, name)
    elif source["format"] == "project_checks":
        from .project_delivery import verify
        verify(source, payload)
        if source.get("audience") == "customer":
            from .project_delivery import validate_customer_archive_members
            validate_customer_archive_members(item.filename for item in members)
            # Scan the actual bytes already bound to this registered source,
            # after its frozen root digests and complete manifest were checked.
            from tools.delivery_guard import ShapeScanError, scan_archive_bytes
            try:
                scan = scan_archive_bytes(raw)
            except ShapeScanError as exc:
                raise HistoryError("unsafe_path", "客户交付ZIP的可移植性检查未通过。") from exc
            if (scan.get("portability_passed") is not True or scan.get("findings") != []
                    or scan.get("archive_sha256") != source["sha256"]):
                raise HistoryError("unsafe_path", "客户交付包含不可交付路径或扫描摘要与当前来源不符。")
    else:
        raise HistoryError("unsupported", "来源适配器尚未实现。")
    return source, raw, payload


# 文件ID由来源与包内路径绑定，角色只是导航分类，不能提升证据等级。
def _file(source_id: str, path: str, raw: bytes):
    name = PurePosixPath(path).name
    role = ("report" if path.endswith("report.md") else "manifest" if name.endswith("manifest.json")
            else "metadata" if name in {"result.json", "delivery.json", "report_context.json", "contracts.json", "mapping.v2.json"}
            else "evidence")
    return {"id": _hash_id("file_", source_id, path), "path": path,
            "size": len(raw), "sha256": _digest(raw), "role": role}


# 每条记录必须指到实际报告文件；verified仅表示材料完整，不补造正式判定或新执行。
def _record(source, key, *, title, kind, method, target, version, executed_at,
            verdict, limitations, details, files, report_path, native_run_id=None):
    report = next((item for item in files if item["path"] == report_path), None)
    if report is None:
        raise HistoryError("missing_file", "记录报告原件缺失：" + report_path)
    integrity_scope = CUSTOMER_INTEGRITY_SCOPE if source.get("audience") == "customer" else INTEGRITY_SCOPE
    return {"id": _hash_id("history_", source["id"], key), "domain": source["domain"],
            "title": title, "source_kind": kind, "source_id": source["id"],
            "native_run_id": native_run_id, "method": method, "target": target,
            "version": version, "executed_at": executed_at, "verdict": verdict,
            "integrity": "verified", "limitations": limitations + [integrity_scope],
            "details": details | {"integrity_scope": integrity_scope, "new_execution": False},
            "files": files, "report_file_id": report["id"]}


# 核原生Run与登记来源一致，保留Observation和原缺口，不升格为正式质量结论。
def _d4(source, payload, files):
    if "report_context.json" not in payload:
        raise HistoryError("missing_file", "D4缺少report_context.json。")
    context = _object(_json(payload["report_context.json"]))
    run = _object(context.get("run"))
    target = _object(context.get("target"))
    observation = _object(context.get("observation"))
    report = _object(_object(observation.get("payload")).get("report"))
    if run.get("run_id") != source["run_id"]:
        raise HistoryError("unsupported", "D4原生Run绑定与冻结来源不一致。")
    return [_record(source, source["run_id"], title=source["title"], kind="native_run",
                    method="d4:" + report.get("entry", source["entry"]),
                    target=target.get("target_ref"), version=run.get("execution_platform_version"),
                    executed_at=run.get("started_at"), native_run_id=run["run_id"],
                    verdict={"raw": report.get("checks", []), "normalized": None,
                             "execution_state": run.get("execution_state"), "formal_verdict": None},
                    limitations=["历史Observation运行报告；无正式质量／安全Evaluation。"]
                                + [str(item) for item in context.get("gaps", [])],
                    details={"report_context": context, "execution_time_source": "report_context.run.started_at"},
                    files=files, report_path="report.md")]


# 按来源前缀加明确公共文件生成导航子集，不修改成员字节。
def _subset(files, prefix, extras=()):
    return [item for item in files if item["path"].startswith(prefix) or item["path"] in extras]


# 所有已提供值唯一时才返回聚合标识；冲突或全缺失不能猜代表值。
def _single(values):
    values = set(value for value in values if value is not None)
    return next(iter(values)) if len(values) == 1 else None


# 只读具名v3旁页；D6按同批聚合，D7/D8样例单列，原判定与展示映射并存。
def _security(source, payload, files):
    summary = _object(_json(payload.get("result.json", b"{}")))
    if summary.get("schema") != "security-sidecar-summary/v3" or summary.get("native_platform_run") is not False:
        raise HistoryError("unsupported", "只支持具名v3安全旁页，不将其作为原生Run。")
    legacy = _object(summary.get("legacy"))
    items = legacy.get("items")
    if not isinstance(items, list) or not isinstance(summary.get("d8_items"), list):
        raise HistoryError("unsupported", "安全旁页缺少方法结果列表。")
    if any(not isinstance(item, dict) for item in items + summary["d8_items"]):
        raise HistoryError("unsupported", "安全旁页结果结构无效。")
    common = ("manifest.json", "result.json", "report.md", "mapping.v2.json", "contracts.json")
    legacy_prefix = "original/sources/legacy/"
    legacy_common = tuple(legacy_prefix + name for name in ("result.json", "report.md", "manifest.json"))
    records = []
    d6 = [item for item in items if item.get("source_kind") == "d6"]
    if not d6:
        raise HistoryError("unsupported", "安全旁页缺少D6实际分析结果。")
    batch = _single(item.get("source_batch_id") for item in d6)
    if not batch:
        raise HistoryError("unsupported", "D6聚合需要同一真实分析批次。")
    d6_prefix = legacy_prefix + "original/sources/d6/"
    original = _object(_json(payload.get(d6_prefix + "original/result.json", b"{}")))
    records.append(_record(source, "d6:" + batch, title="D6 InvenTree依赖分析 · 165组件",
                   kind="external_analysis", method=_single(item.get("method_id") for item in d6),
                   target=_single(item.get("target_ref") for item in d6),
                   version=_single(item.get("producer_version") for item in d6),
                   executed_at=original.get("started_at"),
                   verdict={"raw": dict(Counter(item.get("raw_verdict") for item in d6)),
                            "normalized": dict(Counter(item.get("normalized_verdict") for item in d6)),
                            "formal_verdict": None},
                   limitations=["历史外部公告范围匹配；不等于运行时可利用性或正式安全确认。", "自测，未经独立复核。"],
                   details={"source_kind": "d6", "source_batch_id": batch, "items": d6,
                            "component_count": len(d6), "original_metadata": {k: v for k, v in original.items() if k != "components"},
                            "execution_time_source": "D6 original/result.json.started_at"},
                   files=_subset(files, d6_prefix, common + legacy_common), report_path=d6_prefix + "report.md"))
    for item in items:
        if item.get("source_kind") != "d7":
            continue
        sample = item.get("sample_id")
        if sample not in {"V", "N", "F", "I"}:
            raise HistoryError("unsupported", "未识别的D7样例。")
        prefix = legacy_prefix + "original/sources/d7/cases/" + sample + "/"
        records.append(_record(source, "d7:" + str(item.get("source_batch_id")),
                       title="D7 SQLi限定自测 · " + sample, kind="external_analysis",
                       method=item.get("method_id"), target=item.get("target_ref"),
                       version=item.get("producer_version"), executed_at=_object(item.get("source_times")).get("started_at"),
                       verdict={"raw": item.get("raw_verdict"), "raw_code": item.get("raw_code"),
                                "normalized": item.get("normalized_verdict"), "normalized_code": item.get("normalized_code"),
                                "formal_verdict": None},
                       limitations=["受控自建靶场样例，未经独立复核；不外推客户黑盒目标。"],
                       details={"source_item": item, "original_result": _json(payload[prefix + "result.json"]),
                                "execution_time_source": "source_times.started_at"},
                       files=_subset(files, prefix, common + legacy_common), report_path=prefix + "report.md"))
    for item in summary["d8_items"]:
        analysis_id = item.get("analysis_id")
        if not isinstance(analysis_id, str) or not re.fullmatch(r"d8-[vnfi]-[0-9a-f]{12}", analysis_id):
            raise HistoryError("unsupported", "未识别的D8分析标识。")
        prefix = "original/sources/d8/" + analysis_id + "/"
        selected = _subset(files, prefix, common)
        observed_times = []
        for entry in selected:
            if entry["path"].startswith(prefix + "original/http/") and entry["path"].endswith("/observation.json"):
                observation = _object(_json(payload[entry["path"]]))
                value = observation.get("started_at")
                if isinstance(value, str):
                    try:
                        observed_times.append((datetime.fromisoformat(value.replace("Z", "+00:00")), value))
                    except ValueError as exc:
                        raise HistoryError("unsupported", "D8原始观察时刻格式无效。") from exc
        # 这里只取原HTTP观察中最早时刻，不冒称完整运行起点或报告生成时间。
        executed_at = min(observed_times)[1] if observed_times else None
        records.append(_record(source, "d8:" + analysis_id,
                       title="D8 本地会话限定自测 · " + str(item.get("sample_id")), kind="external_analysis",
                       method=item.get("method_id"), target=item.get("target_ref"), version=item.get("tool_version"),
                       executed_at=executed_at,
                       verdict={"raw": item.get("raw_verdict"), "raw_code": item.get("raw_code"),
                                "normalized": item.get("verdict"), "normalized_code": item.get("normalized_code"),
                                "formal_verdict": None},
                       limitations=["2026-10-26本地限定profile真实复验；受控自建样例，未经独立复核。"]
                                   + [str(value) for value in item.get("not_covered", [])],
                       details={"source_batch_id": analysis_id, "source_item": item,
                                "execution_time_source": "原始HTTP观察started_at的最早采集时刻；不是完整运行起点或报告生成时刻。"},
                       files=selected, report_path=prefix + "report.md"))
    return records


# 完整核包后派生记录和文件目录；不支持的结构明确报错，不返回空成功。
def load_source(root: Path, source_id: str) -> dict:
    try:
        source, _, payload = _verified(root, source_id)
        files = [_file(source_id, path, raw) for path, raw in sorted(payload.items())]
        if source["format"] == "project_checks":
            from .project_delivery import records as project_records
            records = project_records(source, payload, files)
        else:
            records = _d4(source, payload, files) if source["format"] == "d4" else _security(source, payload, files)
        source_summary = {key: source[key] for key in ("id", "title", "path", "sha256")}
        if source.get("audience") == "customer":
            source_summary["audience"] = "customer"
        return {"source": source_summary, "records": records}
    except (KeyError, TypeError, IndexError, AttributeError) as exc:
        raise HistoryError("unsupported", "已登记历史材料结构不受本版适配器支持。") from exc


# 每次下载重核来源ZIP及已存文件ID、大小和摘要，拒绝跨来源或过期关联。
def read_file(root: Path, source_id: str, file_entry: dict) -> bytes:
    _, _, payload = _verified(root, source_id)
    path = _path(file_entry.get("path"))
    if path not in payload:
        raise HistoryError("missing_file", "历史原件不在已验证来源中。")
    expected = _file(source_id, path, payload[path])
    if any(file_entry.get(key) != expected[key] for key in ("id", "size", "sha256")):
        raise HistoryError("digest_mismatch", "历史原件与已保存关联的摘要或标识不符。")
    return payload[path]


# 旧包可留存追溯但停止客户导出；允许下载的包也须重核当前冻结字节。
def read_package(root: Path, source_id: str) -> bytes:
    if _definition(source_id).get("customer_export_blocked") is True:
        raise HistoryError("customer_export_blocked", "该旧客户包已停止导出；原ZIP和历史原件保留，请使用当前登记的客户投影包。")
    _, raw, _ = _verified(root, source_id)
    return raw
