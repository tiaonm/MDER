# 固定校准资料登记与只读原件核对；标签是评价依据，不在导入时执行资料代码。
"""Fixed-oracle data registry. Sources are data, never imported or executed."""
from copy import deepcopy
from pathlib import Path
from workspace_layout import working_path
from ..local_projects import ordinary
from . import contracts as c
from .adapters.osv import strict_json
from .process_crypto_pins import DATASET_PINS as PROCESS_CRYPTO_PINS

FOLDER = "calibration/security-baseline-v1"
PINS = {
    **PROCESS_CRYPTO_PINS,
    "python-sql-four-v1": ("d36-sql-four.json", "c99048c312b56bdd73ad73fa7a0a6732faf48caec72b54d3082fd555c1edd136"),
    "python-sql-regression-v1": ("d36-sql-regression.json", "d6b9215aa8c922ac367ecc8429213e86790223843ce3e129eea5e53f934bffbd"),
    "python-sql-models-v1": ("d36-sql-models.json", "5c31f515a08199a6c2b4b52e5ef264034d0473e7ba44245e069638b4e992cf4a"),
    "sast-baseline-v1": ("sast.json", "36bfb73892c461fadd5bb8ba12c36f33a0cc8dc64fc3f23ee1093841494f0fd2"),
    "sca-django-cve-2023-36053": ("sca.json", "5fc70c6af4107e86252196444e1dee74be549b90e420e86d6d1acb86e4787463"),
    "sast-repair-revision-v1": ("sast-repair.json", "87e63a9df3cb492d1f4691eee5da5dd5dbfff2fae249601fdaf036fed58f1a5d"),
    "sca-django-repair-revision-v1": ("sca-repair.json", "03cf8dc3a35cde95a5564254e545b3abe17e70baf4dcf563839cb74ff678ab64"),
}


# 先核登记文件的固定摘要，再逐份核源文件及许可证／预期等参考字节，缺件拒绝使用标签。
def load(root, dataset_id):
    if dataset_id not in PINS:
        c.fail("CALIBRATION_DATASET", "没有登记此对照集或版本。", 404)
    filename, expected = PINS[dataset_id]
    path = ordinary(Path(root) / FOLDER / filename)
    raw = path.read_bytes()
    if len(raw) > 1024 * 1024 or c.digest(raw) != expected:
        c.fail("CALIBRATION_DATASET_CHANGED", "固定预期或来源登记已变化，未继续评价。", 409)
    value = strict_json(raw)
    if value.get("schema") != "security-calibration-dataset/v1" or value.get("id") != dataset_id:
        c.fail("CALIBRATION_DATASET_SCHEMA", "对照集契约无效。", 409)
    for entry in value["source_files"]:
        read_source(root, value, entry)
    for entry in value["reference_files"]:
        path = ordinary(working_path(root, c.relative_path(entry["path"])))
        raw = path.read_bytes()
        if len(raw) != entry["bytes"] or c.digest(raw) != entry["sha256"]:
            c.fail("CALIBRATION_REFERENCE_CHANGED", "预期CSV/许可证/依据原件发生变化，未采用标签。", 409)
    return {**value, "sha256": expected}


# 只从两个登记资料域读取原文件，核字节、大小和摘要，不凭文件名替换样例。
def read_source(root, dataset, entry):
    origin = dataset["file_origins"][entry["path"]]
    path = ordinary(working_path(root, c.relative_path(origin["local_path"])))
    if not (path.is_relative_to(Path(root) / FOLDER) or path.is_relative_to(working_path(root, "verification/fixtures/d26_semgrep"))):
        c.fail("CALIBRATION_PATH", "校准文件不在已登记资料目录。", 409)
    raw = path.read_bytes()
    if len(raw) != entry["bytes"] or len(raw) > c.LIMITS["file_bytes"] or c.digest(raw) != entry["sha256"]:
        c.fail("CALIBRATION_SOURCE_CHANGED", "校准来源字节与冻结预期不一致，未执行或评价。", 409)
    return raw


# 仅深拷贝公开登记字段，不把本地来源路径或读取器能力暴露给视图。
def public(value):
    return {key: deepcopy(value[key]) for key in ("id", "name", "version", "sha256", "engine", "cases", "strata",
            "selection", "limitations", "references", "expected_rule_pack_sha256", "scope")}
