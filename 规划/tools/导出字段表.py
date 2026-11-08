#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 人读表是契约JSON的派生物，不建立第二份字段定义；本轮未执行导出或覆盖既有速查表。
"""从契约快照导出人读字段表（唯一真相 → 一页纸）。

用法：
    python 导出字段表.py                              # 默认 5 个对象
    python 导出字段表.py --objects Scope,Attempt      # 指定对象
    python 导出字段表.py --objects all --out 字段速查.md
    python 导出字段表.py --columns-only               # 只列列名，供测试断言用

设计原则：
  1. 不做第二次定义。字段只存在于 core_dictionary.v0.json。
  2. 本脚本只读，不写回契约。
  3. 生成的 markdown 是派生物，可随时重生成；不手工编辑。
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

DEFAULT_OBJECTS = ["Scope", "TargetSnapshot", "Attempt", "ExecutionGrant", "Observation"]


# 明确--dict优先，否则按脚本位置及当前目录候选找；缺字典时失败，不构造空字段表。
def find_dictionary(explicit: str | None) -> Path:
    if explicit:
        p = Path(explicit)
        if not p.exists():
            sys.exit(f"找不到字典文件：{p}")
        return p
    here = Path(__file__).resolve()
    # tools/导出字段表.py -> 规划/ -> 测试/ -> 框架设计/契约快照/
    candidates = [
        here.parent.parent.parent / "框架设计" / "契约快照" / "core_dictionary.v0.json",
        here.parent.parent / "契约快照" / "core_dictionary.v0.json",
        Path.cwd() / "契约快照" / "core_dictionary.v0.json",
    ]
    for c in candidates:
        if c.exists():
            return c
    sys.exit("找不到 core_dictionary.v0.json，请用 --dict 指定路径。")


# 只展示字典声明的默认kind／rule，不执行默认表达式或替调用方填字段。
def fmt_default(field: dict) -> str:
    d = field.get("default")
    if not d:
        return "—"
    if isinstance(d, dict):
        kind = d.get("kind", "")
        rule = d.get("rule", "")
        return f"{kind}：{rule}" if rule else kind
    return str(d)


# 引用关系与检查说明合并为阅读文本，原契约对象不被修改。
def fmt_ref(field: dict) -> str:
    parts = []
    ref = field.get("reference")
    if ref:
        parts.append(str(ref))
    checks = field.get("checks") or []
    if checks:
        parts.append("；".join(str(c) for c in checks))
    return " / ".join(parts) if parts else "—"


# 从同一对象读取主键、writer及字段，表格值转义竖线，避免说明内容拆坏Markdown列。
def render_object(obj: dict) -> str:
    out = [f"### {obj.get('object_name')}", ""]
    if obj.get("semantics"):
        out += [str(obj["semantics"]).strip(), ""]
    meta = []
    if obj.get("primary_key"):
        meta.append(f"主键：{', '.join(obj['primary_key'])}")
    if obj.get("allowed_writers"):
        meta.append(f"写者：{', '.join(obj['allowed_writers'])}")
    if meta:
        out += [" · ".join(meta), ""]
    uq = obj.get("unique_constraints") or []
    if uq:
        out.append("唯一键：")
        for u in uq:
            out.append(f"- `{u}`" if isinstance(u, str) else f"- `{json.dumps(u, ensure_ascii=False)}`")
        out.append("")
    out += [
        "| 字段 | 类型 | 必填 | 默认 | 可变性 | 含义 | 引用/检查 |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for f in obj.get("fields", []):
        out.append(
            "| `{name}` | {type} | {req} | {dft} | {mut} | {mean} | {ref} |".format(
                name=f.get("name", ""),
                type=f.get("postgresql_type", ""),
                req="必" if f.get("required") else "可",
                dft=fmt_default(f).replace("|", "\\|"),
                mut=f.get("mutability", ""),
                mean=str(f.get("meaning", "")).replace("|", "\\|").strip(),
                ref=fmt_ref(f).replace("|", "\\|"),
            )
        )
    out.append("")
    return "\n".join(out)


# 对象名必须在字典中存在；columns-only用于列声明读取，不表示数据库迁移已执行。
# --out显式指定时才写派生文件，契约原件始终只读。
def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dict", dest="dict_path", default=None, help="core_dictionary 路径")
    ap.add_argument("--objects", default=",".join(DEFAULT_OBJECTS),
                    help="逗号分隔的对象名；all 表示全部")
    ap.add_argument("--out", default=None, help="输出文件；缺省打印到标准输出")
    ap.add_argument("--columns-only", action="store_true", help="只输出每个对象的列名，供测试断言")
    args = ap.parse_args()

    src = find_dictionary(args.dict_path)
    data = json.loads(src.read_text(encoding="utf-8"))
    objs = {o["object_name"]: o for o in data.get("objects", [])}

    wanted = list(objs) if args.objects.strip() == "all" else [
        x.strip() for x in args.objects.split(",") if x.strip()
    ]
    missing = [w for w in wanted if w not in objs]
    if missing:
        sys.exit(f"字典中没有这些对象：{missing}\n可选：{list(objs)}")

    if args.columns_only:
        lines = []
        for name in wanted:
            cols = [f["name"] for f in objs[name].get("fields", [])]
            lines.append(f"{name}: {', '.join(cols)}")
        print("\n".join(lines))
        return

    parts = [
        "# 字段速查（自动生成，请勿手工编辑）",
        "",
        f"> 来源：`{src.name}`（{data.get('dictionary_version', '')} / {data.get('delivery_patch', '')}）",
        "> 生成方式：`python tools/导出字段表.py --objects all`",
        f"> 本次对象：{', '.join(wanted)}",
        "",
        "规则：字段只有这一份真相。要改字段，走契约版本变更，然后重新生成本文件。",
        "",
    ]
    for name in wanted:
        parts.append(render_object(objs[name]))

    text = "\n".join(parts).rstrip() + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"已写入 {args.out}（{len(text)} 字符，{len(wanted)} 个对象）")
    else:
        print(text)


if __name__ == "__main__":
    main()
