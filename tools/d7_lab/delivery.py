"""D6-shaped D7 side-page export: originals are copied, never rewritten."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import html
import json
import os
from pathlib import Path
import re
import zipfile

try:
    from .evaluate import METHOD_ID, LABELS, evaluate_case, ordinary, relative, strict_json
except ImportError:
    from evaluate import METHOD_ID, LABELS, evaluate_case, ordinary, relative, strict_json

MAX_CASE_BYTES = 8 * 1024 * 1024
MAX_CASE_FILES = 128


class DeliveryError(ValueError):
    pass


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def write_new(path, raw):
    with Path(path).open("xb") as handle:
        handle.write(raw)
        handle.flush()
        os.fsync(handle.fileno())


def public_bytes(name, raw):
    if re.search(rb"(?m)^\s*-----BEGIN (?:OPENSSH |RSA |EC |DSA )?PRIVATE KEY-----", raw):
        raise DeliveryError("private_key_material_denied")
    if name.endswith(".json"):
        data = strict_json(raw)
        forbidden = {"password", "passwd", "passphrase", "private_key", "private_key_pem", "private_key_bytes", "key_content"}
        def walk(value):
            if isinstance(value, dict):
                for key, item in value.items():
                    if key.lower() in forbidden and item not in (None, "", [], {}):
                        raise DeliveryError("concrete_secret_denied")
                    if key.lower() in {"identity_file", "identity_file_path"} and item not in (None, ""):
                        raise DeliveryError("ssh_identity_path_must_be_reference")
                    walk(item)
            elif isinstance(value, list):
                for item in value:
                    walk(item)
        walk(data)


def safe_files(source):
    ordinary(source, directory=True)
    result = []
    for path in sorted(source.rglob("*")):
        if path.is_dir():
            ordinary(path, directory=True)
            continue
        ordinary(path)
        name = relative(path.relative_to(source).as_posix())
        raw = path.read_bytes()
        public_bytes(name, raw)
        result.append((name, raw))
    return result


def cell(value):
    return html.escape(str(value) if value is not None else "未知").replace("|", "&#124;").replace("\n", " ")


def original_optional(case_root, name):
    """Consume the real producer layout; legacy root copies may only agree.

    No caller needs to copy or relocate a cleanup/retest fact to satisfy export.
    """
    relative(name)
    primary, legacy = case_root / "original" / name, case_root / name
    primary_raw = ordinary(primary).read_bytes() if primary.exists() else None
    legacy_raw = ordinary(legacy).read_bytes() if legacy.exists() else None
    if primary_raw is not None and legacy_raw is not None and sha(primary_raw) != sha(legacy_raw):
        raise DeliveryError("conflicting_original_and_root_" + name)
    return primary_raw if primary_raw is not None else legacy_raw


def markdown(case_root, result, metadata, available):
    def link(name, label=None):
        if name not in available:
            return "未取得：" + cell(label or name)
        return "[" + cell(label or name) + "](./" + relative(name) + ")"
    collection_path = case_root / "original/http/collection.json"
    collection = strict_json(collection_path.read_bytes()) if collection_path.is_file() else {}
    cleanup_raw = original_optional(case_root, "cleanup.json")
    cleanup_record = strict_json(cleanup_raw) if cleanup_raw is not None else {}
    cleanup = cleanup_record.get("cleanup", {})
    target = metadata.get("target_ref", "d7_sqlite_items")
    version = metadata.get("tool_version", "未知")
    source = metadata.get("target_source_sha256", "未盘点")
    generated = metadata.get("generated_at") or datetime.now(timezone.utc).isoformat()
    lines = ["# SQLi 布尔型检查 · " + cell(target),
             "", "受控靶场自测，未经独立复核；只涉及合成数据。", "",
             "目标：" + cell(target) + " · 源码摘要：`" + cell(source) + "` · 实例：`" + cell(result.get("instance_nonce")) + "`",
             "", "## 查了什么", "",
             "一个自建SQLite接口的GET /items参数id；固定真/假谓词，三轮交错对照并复查正常功能。",
             "正式执行 " + cell(result.get("request_count")) + " / 计划12次请求；这是1个输入点的1种方法，不是12项漏洞检查。",
             "开始 " + cell(collection.get("started_at")) + " · 结束 " + cell(collection.get("finished_at"))
             + " · 采集耗时 " + cell(collection.get("elapsed_seconds")) + " 秒。", "",
             "## 查出什么", "", "**" + cell(result["verdict"]) + ("（有候选）" if result.get("candidate") and result["code"] == "inconclusive" else "") + "**。",
             {"confirmed_in_lab": "三轮真条件均保留id7记录、假条件均排除该记录，且逐请求SQL执行事实与HTTP一致。",
              "not_detected": "输入均作为值绑定；本组真/假表达式未改变查询条件，正常有记录/无记录功能保持。",
              "inconclusive": "已有HTTP真/假差异，但缺少足够SQL执行事实，仍不能确认。" if result.get("candidate") else "执行、对照或证据不完整，无法确认或排除；具体缺口见结果原件。",
              "not_run": "采集器记录未启动正式检查；不能把health就绪请求算成已执行漏洞检查。"}[result["code"]],
             "查询证据来自靶场进程内插桩；HTTP由外部采集器保存，插桩不等于独立数据库审计。", "",
             "| 对照 | 期望 | 实际记录 |", "| --- | --- | --- |"]
    formal = [r for r in collection.get("requests", []) if r.get("phase") == "formal"]
    for index, record in enumerate(formal, 1):
        rid = record.get("request_id", "")
        relative(rid)
        base = "original/http/" + rid + "/"
        expectation = "id7记录" if record.get("symbol") == "B" else "空（M）" if record.get("symbol") == "M" else "真/假条件对照"
        body_path = case_root / base / "body.bin"
        actual = "正文未取得"
        if base + "body.bin" in available:
            try:
                parsed = strict_json(body_path.read_bytes())
                actual = "返回id=" + cell([item["id"] for item in parsed.get("items", [])])
            except (ValueError, TypeError, KeyError):
                actual = "正文无法解析"
        lines.append("| " + str(index) + " · " + cell(record.get("symbol")) + " | " + expectation
                     + " | HTTP " + cell(record.get("status")) + "；" + actual + "；" + link(base + "request.json", "请求")
                     + " / " + link(base + "response.json", "响应元数据") + " / " + link(base + "body.bin", "响应正文") + " |")
    if not formal:
        lines.append("| 正式检查 | 计划12次 | 未执行或未取得完整采集事实 |")
    lines += ["", "## 证据与缺口", "",
              link("original/scope.json", "授权与范围") + " · " + link("original/environment.json", "环境")
              + " · " + link("original/inputs/binding.json", "目标绑定") + " · " + link("original/sql/queries.jsonl", "逐请求SQL执行记录"),
              "", "响应正文摘要用于核对HTTP正文；证据文件摘要用于核对存储文件，两者不应当成同一个摘要。"]
    if formal:
        rid = formal[0]["request_id"]
        response_name = "original/http/" + rid + "/response.json"
        if response_name in available:
            response = strict_json((case_root / response_name).read_bytes())
            lines.append("示例响应正文摘要：`" + cell(response.get("body_sha256")) + "`；证据文件摘要见" + link("manifest.json", "清单") + "。")
    lines += ["", "未复核：全部结论尚无独立复核。未执行/无法确认原因见" + link("result.json", "结果原件") + "。",
              "不覆盖：其他数据库方言、输入点、注入方法、真实第三方项目、数据泄露影响、生产隔离与正式安全准入；未检出不表示无漏洞或安全。", "",
              "## 复测与收尾", "", link("original/retest.json", "绑定修复复测") if "original/retest.json" in available else "本例未登记绑定修复复测；不能把独立样例称为首次运行或修复复测。",
              "收尾确认：" + ("已确认" if cleanup.get("confirmed") is True else "未确认，禁止交付ZIP") + "；" + link("original/cleanup.json", "逐次真实清理记录") + "。",
              "", "---", "D7工具 " + cell(version) + " · 方法 " + METHOD_ID + " · 生成于 " + cell(generated),
              "RC7和模板v4只读保留；本报告是外部安全旁页，不是原生安全Run或模板v4改版。", ""]
    return "\n".join(lines).encode("utf-8")


def deliver_case(case_root: Path, output: Path, metadata: dict) -> Path:
    """Create a new self-contained directory+ZIP. Original case stays untouched.

    No ZIP is emitted until the caller's actual cleanup record confirms stopping.
    Failed export leaves its new directory, so errors are not erased as cleanup.
    """
    case_root = ordinary(Path(case_root), directory=True)
    output = Path(output).absolute()
    zip_path = output.with_name(output.name + ".zip")
    if output.exists() or zip_path.exists():
        raise DeliveryError("new_delivery_path_required")
    output.parent.mkdir(parents=True, exist_ok=True)
    ordinary(output.parent, directory=True)
    cleanup_raw = original_optional(case_root, "cleanup.json")
    cleanup = strict_json(cleanup_raw).get("cleanup", {}) if cleanup_raw is not None else {}
    if cleanup.get("confirmed") is not True or type(cleanup.get("attempts")) is not list or not cleanup["attempts"]:
        # Do not enumerate/read live HTTP/SQL streams merely to make a report.
        output.mkdir()
        blocked = {"schema": "d7-delivery-blocked/v1", "delivery_status": "blocked",
                   "reason": "actual_cleanup_not_confirmed", "runtime_originals_read": False,
                   "runtime_originals_copied": False, "zip_emitted": False}
        write_new(output / "result.json", encoded(blocked))
        if cleanup_raw is not None:
            public_bytes("cleanup.json", cleanup_raw)
            (output / "original").mkdir()
            write_new(output / "original/cleanup.json", cleanup_raw)
        write_new(output / "report.md", ("# D7交付受阻\n\n实际退出尚未确认；未读取或复制运行原件，不生成ZIP。"
                  "原始实验结论与未决资源责任仍保留在原批次。\n\n[交付状态](./result.json)\n").encode("utf-8"))
        raise DeliveryError("actual_cleanup_not_confirmed_zip_withheld")
    fresh = evaluate_case(case_root)
    saved_path = case_root / "result.json"
    result = strict_json(ordinary(saved_path).read_bytes()) if saved_path.exists() else fresh
    if not all(result.get(key) == value for key, value in fresh.items()):
        raise DeliveryError("saved_result_does_not_match_original_facts")
    files = [("original/" + name, raw) for name, raw in safe_files(case_root / "original")]
    for name in ("cleanup.json", "retest.json"):
        raw = original_optional(case_root, name)
        if raw is not None:
            public_bytes(name, raw)
            reference = "original/" + name
            if reference not in {path for path, _ in files}:
                files.append((reference, raw))
    names = [name for name, _ in files]
    if len(names) != len(set(names)) or len(names) != len({name.casefold() for name in names}):
        raise DeliveryError("duplicate_original_reference")
    if len(files) + 3 > MAX_CASE_FILES or sum(len(raw) for _, raw in files) > MAX_CASE_BYTES:
        raise DeliveryError("case_evidence_budget_exceeded")
    output.mkdir()
    for name, raw in files:
        target = output / relative(name)
        target.parent.mkdir(parents=True, exist_ok=True)
        write_new(target, raw)
    result_raw = encoded(result)
    public_bytes("result.json", result_raw)
    write_new(output / "result.json", result_raw)
    available = set(names) | {"result.json", "manifest.json"}
    report_raw = markdown(case_root, result, metadata, available)
    write_new(output / "report.md", report_raw)
    manifest_files = {name: {"sha256": sha(raw), "size_bytes": len(raw)} for name, raw in files}
    manifest_files.update({"result.json": {"sha256": sha(result_raw), "size_bytes": len(result_raw)},
                           "report.md": {"sha256": sha(report_raw), "size_bytes": len(report_raw)}})
    manifest = {"schema": "d7-delivery-manifest/v1", "analysis_id": result.get("analysis_id"),
                "files": manifest_files, "manifest_self_hash": "excluded_to_avoid_self_reference"}
    write_new(output / "manifest.json", encoded(manifest))
    for name, descriptor in manifest_files.items():
        raw = ordinary(output / relative(name)).read_bytes()
        if sha(raw) != descriptor["sha256"] or len(raw) != descriptor["size_bytes"]:
            raise DeliveryError("delivery_original_hash_changed")
    for match in re.findall(rb"\]\(\./([^)]+)\)", report_raw):
        name = relative(match.decode("utf-8"))
        if not (output / name).is_file():
            raise DeliveryError("report_link_not_resolved")
    all_files = sorted(p for p in output.rglob("*") if p.is_file())
    if sum(p.stat().st_size for p in all_files) > MAX_CASE_BYTES or len(all_files) > MAX_CASE_FILES:
        raise DeliveryError("delivery_budget_exceeded")
    with zipfile.ZipFile(zip_path, "x", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in all_files:
            archive.write(path, path.relative_to(output).as_posix())
    with zipfile.ZipFile(zip_path) as archive:
        if archive.testzip() is not None or set(archive.namelist()) != {p.relative_to(output).as_posix() for p in all_files}:
            raise DeliveryError("zip_roundtrip_failed")
        for path in all_files:
            if archive.read(path.relative_to(output).as_posix()) != path.read_bytes():
                raise DeliveryError("zip_member_bytes_changed")
    return zip_path
