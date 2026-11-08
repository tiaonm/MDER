# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Register the five real historical subject groups and link their saved results.

This is a one-time, idempotent product-catalogue import. It performs no target
actions and does not create core Runs, Assessments or Evaluations.
"""
from __future__ import annotations

from collections import defaultdict
import getpass
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from product_console import history
from product_console.store import Store


def main():
    store = Store.from_root(ROOT, getpass.getuser())
    groups = defaultdict(list)
    imported = 0
    for source in history.catalog(ROOT):
        bundle = history.load_source(ROOT, source["id"])
        result = store.import_source(bundle, "d9-initial-import:" + source["id"])
        imported += result["imported_count"]
        for record in bundle["records"]:
            if record["domain"] == "quality":
                group = "d4-inventree" if "inventree" in record["target"] else "d4-paperless"
            else:
                group = "d6" if record["method"] == "pypi-advisory-range" else "d7" if record["method"].startswith("d7-") else "d8"
            groups[group].append(record)
    subject_ids = []
    for group, records in groups.items():
        first = records[0]
        details = first["details"]
        target = details.get("report_context", {}).get("target", {})
        quality = first["domain"] == "quality"
        names = {"d4-inventree": "InvenTree · D4质量历史", "d4-paperless": "Paperless-ngx · D4质量历史",
                 "d6": "InvenTree组件清单 · D6安全历史", "d7": "SQLite受控样例资产 · D7历史", "d8": "本地会话样例资产 · D8复验历史"}
        revision = target.get("revision_digest") if quality else details.get("original_metadata", {}).get("snapshot_ref")
        fields = {"kind": "project" if quality else "asset_group", "name": names[group],
                  "revision": revision or "多份历史基线，逐条原值见关联记录",
                  "target": first["target"],
                  "profile": target.get("profile", "") if quality else details.get("source_item", {}).get("profile_id", ""),
                  "identity_ref": target.get("identity_ref", "") if quality else "",
                  "notes": "根据已有真实历史材料登记，仅用于来源导航；不是新目标执行。" +
                           ("D7/D8为自建受控样例，未外推客户或黑盒能力。" if group in ("d7", "d8") else "")}
        # This fixed bootstrap command must not overwrite subsequent user edits.
        subject = store.create_subject(fields, "d9-initial-subject:" + group)
        subject_ids.append(subject["id"])
        for record in records:
            store.associate(subject["id"], record["id"], "d9-initial-link:" + group + ":" + record["id"])
    result = {"schema": "d9-initial-history-import/v1", "new_history_records": imported,
              "registered_subject_groups": len(subject_ids), "subject_ids": subject_ids,
              "total_history_records": len(store.histories()), "new_target_runs": 0,
              "new_security_experiments": 0, "historical_sample_labels_preserved": True}
    directory = ROOT / "runtime/d9/imports"
    directory.mkdir(parents=True, exist_ok=True)
    from datetime import datetime, timezone
    result["recorded_at"] = datetime.now(timezone.utc).isoformat()
    path = directory / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + ".json")
    with path.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
