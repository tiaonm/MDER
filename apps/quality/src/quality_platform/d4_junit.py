# D4的JUnit原件读取与退出观察对照；记录单位是XML阶段记录，不推断完整pytest收集分母。
"""Bounded, observation-only reader for the frozen D4 pytest xunit2 profile.

This module never launches pytest, resolves a filename, or changes execution
state.  ``observe_pytest`` compares a recorded process exit with recorded XML;
its labels describe those facts, not a quality or security verdict.  The raw XML
must also be retained by the caller as evidence.
"""
from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass, field
from xml.parsers import expat


PROFILE = "d4-pytest-xunit2-v1"
MAX_XML_BYTES = 2 * 1024 * 1024
MAX_DEPTH = 16
MAX_TESTCASES = 10_000
MAX_ELEMENTS = 100_000
_MAX_DECLARED_COUNT = (1 << 63) - 1
_COUNT_NAMES = frozenset({"tests", "failures", "errors", "skipped", "assertions"})
_UINT = re.compile(r"[0-9]+\Z", re.ASCII)
_NUMBER = re.compile(r"(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?\Z", re.ASCII)
_LABELS = {"passed": "观察一致", "failed": "观察不一致", "error": "错误", "skipped": "未执行"}
_LIMITATIONS = (
    "JUnit 记录数不等于唯一收集用例数；同名调用失败与 teardown 错误记录分别保留。",
    "failure 表示调用阶段失败，不仅限于 AssertionError；XML 不足以还原全部异常事实。",
    "非 strict XPASS 与普通成功通常无法仅凭 XML 区分；不推断未记录的收集或覆盖事实。",
    "suite 声明统计保留而不替代记录计数；声明非零 failure/error/skipped 却无对应记录时禁止一致。",
    "统计一致性目前只检查上述存在性矛盾；未以 tests 等同记录数，未宣称完整统计已核验。",
    "这些标签只比较 pytest 退出与 JUnit 观察，不做质量或安全判定。",
)


class JUnitInputError(ValueError):
    """Rejected or uncollectable XML; ``code`` is a stable diagnostic key."""

    def __init__(self, code: str, message: str = ""):
        self.code = code
        self.message = message or code
        super().__init__(f"{code}: {self.message}")


@dataclass(slots=True)
class _Node:
    name: str
    attrs: dict[str, str]
    children: list["_Node"] = field(default_factory=list)
    text: list[str] = field(default_factory=list)


def _fail(code: str, message: str) -> None:
    raise JUnitInputError(code, message)


# 只接受有限非负的时长数字，拒绝NaN／无穷和隐含符号。
def _number(value: str, name: str) -> float:
    if not _NUMBER.fullmatch(value):
        _fail("JUNIT_INVALID_NUMBER", f"{name} must be finite and nonnegative")
    try:
        result = float(value)
    except (ValueError, OverflowError):
        _fail("JUNIT_INVALID_NUMBER", f"{name} must be finite and nonnegative")
    if not math.isfinite(result) or result < 0:
        _fail("JUNIT_INVALID_NUMBER", f"{name} must be finite and nonnegative")
    return result


# 声明计数限制到有界十进制整数；保留声明而不把它覆盖为实际记录数。
def _count(value: str, name: str) -> int:
    if not _UINT.fullmatch(value) or len(value) > 19:
        _fail("JUNIT_INVALID_NUMBER", f"{name} must be a bounded nonnegative integer")
    result = int(value)
    if result > _MAX_DECLARED_COUNT:
        _fail("JUNIT_INVALID_NUMBER", f"{name} exceeds the declared-count limit")
    return result


# 先限制字节、UTF-8及NUL，再用有界Expat事件构造树；DTD、实体与命名空间均拒绝。
def _read_tree(raw: bytes) -> _Node:
    if not isinstance(raw, bytes):
        _fail("JUNIT_INPUT_TYPE", "XML input must be bytes")
    if len(raw) > MAX_XML_BYTES:
        _fail("JUNIT_TOO_LARGE", "XML exceeds 2 MiB")
    if not raw:
        _fail("JUNIT_EMPTY_XML", "XML is empty")
    try:
        source = raw.decode("utf-8-sig", errors="strict")
    except UnicodeDecodeError:
        _fail("JUNIT_INVALID_UTF8", "XML is not UTF-8")
    if "\x00" in source:
        # NUL is never legal in XML 1.0. Reject it before Expat can auto-detect
        # BOM-less UTF-16/32 even when its input was provided as Python text.
        _fail("JUNIT_INVALID_XML", "NUL is forbidden in UTF-8 XML")
    stack: list[_Node] = []
    root: _Node | None = None
    elements = 0
    testcases = 0
    parser = expat.ParserCreate(namespace_separator="}")
    parser.buffer_text = True

    def xml_decl(version, encoding, standalone):
        if version != "1.0":
            _fail("JUNIT_UNSUPPORTED_XML_VERSION", "only XML 1.0 is supported")
        if encoding is not None and encoding.lower().replace("-", "") != "utf8":
            _fail("JUNIT_UNSUPPORTED_ENCODING", "the XML declaration must select UTF-8")

    def start(name, attrs):
        nonlocal root, elements, testcases
        # The predefined xml namespace can qualify attributes without an
        # explicit declaration, so the declaration handler alone is not enough.
        if "}" in name or any("}" in attribute for attribute in attrs):
            _fail("JUNIT_UNSUPPORTED_SHAPE", "XML namespaces are not registered in this profile")
        elements += 1
        if elements > MAX_ELEMENTS:
            _fail("JUNIT_TOO_MANY_ELEMENTS", "XML element limit exceeded")
        if len(stack) + 1 > MAX_DEPTH:
            _fail("JUNIT_TOO_DEEP", "XML depth limit exceeded")
        if name == "testcase":
            testcases += 1
            if testcases > MAX_TESTCASES:
                _fail("JUNIT_TOO_MANY_RECORDS", "JUnit testcase record limit exceeded")
        node = _Node(name, attrs)
        if stack:
            stack[-1].children.append(node)
        else:
            root = node
        stack.append(node)

    def end(name):
        stack.pop()

    def chars(value):
        if stack:
            stack[-1].text.append(value)

    def doctype(*args):
        _fail("JUNIT_DTD_FORBIDDEN", "DTD declarations are forbidden")

    def entity(*args):
        _fail("JUNIT_ENTITY_FORBIDDEN", "entity declarations or external entities are forbidden")

    def namespace(*args):
        _fail("JUNIT_UNSUPPORTED_SHAPE", "XML namespace declarations are not registered in this profile")

    parser.XmlDeclHandler = xml_decl
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = chars
    parser.StartDoctypeDeclHandler = doctype
    parser.EntityDeclHandler = entity
    parser.UnparsedEntityDeclHandler = entity
    parser.ExternalEntityRefHandler = entity
    parser.SkippedEntityHandler = entity
    parser.StartNamespaceDeclHandler = namespace
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    try:
        # Decode first and reject NUL above; Expat's encoding auto-detection
        # alone is insufficient to enforce the frozen UTF-8 boundary.
        parser.Parse(source, True)
    except JUnitInputError:
        raise
    except expat.ExpatError as exc:
        _fail("JUNIT_INVALID_XML", f"malformed XML at line {exc.lineno}, column {exc.offset}")
    if root is None:
        _fail("JUNIT_INVALID_XML", "XML has no document element")
    return root


# 仅接受当前profile登记的子元素和空白容器文本，不静默忽略陌生结构。
def _container(node: _Node, allowed: set[str]) -> None:
    if "".join(node.text).strip():
        _fail("JUNIT_UNSUPPORTED_SHAPE", f"unexpected text in {node.name}")
    if any(child.name not in allowed for child in node.children):
        _fail("JUNIT_UNSUPPORTED_SHAPE", f"unsupported child in {node.name}")


def _leaf(node: _Node) -> str:
    if node.children:
        _fail("JUNIT_UNSUPPORTED_SHAPE", f"nested markup in {node.name} is unsupported")
    return "".join(node.text)


def _properties(node: _Node) -> list[dict]:
    _container(node, {"property"})
    result = []
    for item in node.children:
        if _leaf(item).strip() or "name" not in item.attrs or "value" not in item.attrs:
            _fail("JUNIT_UNSUPPORTED_SHAPE", "property requires name/value attributes and no text")
        result.append(dict(item.attrs))
    return result


def _declared(node: _Node) -> dict:
    result = {name: _count(value, name) for name, value in node.attrs.items() if name in _COUNT_NAMES}
    if "time" in node.attrs:
        result["time"] = _number(node.attrs["time"], "time")
    return result


# 只否决“声明非零失败／错误／跳过却没有对应记录”的矛盾，不宣称总计数完整对账。
def _outcome_presence_diagnostics(declared: dict, observed: dict, **scope) -> list[dict]:
    """Keep a narrow contradiction guard, not a reconstructed suite total.

    Pytest 8.4.2/9.1.1 _NodeReporter.append counts outcome tags and writes the
    three statistics directly in pytest_sessionfinish. The tests total follows
    separate multi-phase adjustments. Until real selected-version XML fixtures
    are collected, only a nonzero declaration with no matching outcome is used
    to veto consistency; this does not assert complete count reconciliation.
    """
    return [{"code": "JUNIT_DECLARED_OUTCOME_WITHOUT_RECORD",
             "message": f"declared {name} is nonzero but no corresponding outcome record exists",
             **scope, "field": name, "declared": declared[name], "recorded": 0}
            for name in ("failures", "errors", "skipped")
            if declared.get(name, 0) > 0 and observed[name] == 0]


# 逐条保留阶段结果、输出和属性；同名teardown记录不去重，xfail是skipped子集。
def parse_junit_xml(raw: bytes) -> dict:
    """Read bounded xunit2-shaped XML without trusting aggregate statistics.

    Both common JUnit document roots (testsuites and a single testsuite) are
    accepted. Nested suites, namespaces and other unregistered structures are
    rejected. ``counts.skipped`` includes ``counts.xfail``; the latter is the
    subset explicitly marked ``type=pytest.xfail``. No unique-case count is
    invented, and recorded wall durations are not summed into a run duration.
    """
    root = _read_tree(raw)
    if root.name == "testsuites":
        _container(root, {"testsuite"})
        suites = root.children
    elif root.name == "testsuite":
        suites = [root]
    else:
        _fail("JUNIT_UNSUPPORTED_SHAPE", "expected testsuites or testsuite document root")
    statistics, diagnostics = [], []
    if root.name == "testsuites":
        statistics.append({"scope": "document", "name": root.attrs.get("name"), "values": _declared(root)})
    records = []
    suite_metadata = []
    counts = dict(records=0, passed=0, failed=0, errors=0, skipped=0, xfail=0)
    for suite_index, suite in enumerate(suites):
        suite_outcomes = dict(failures=0, errors=0, skipped=0)
        _container(suite, {"properties", "testcase", "system-out", "system-err"})
        statistics.append({"scope": "suite", "suite_index": suite_index,
                           "name": suite.attrs.get("name"), "values": _declared(suite)})
        metadata = {"suite_index": suite_index, "attributes": dict(suite.attrs),
                    "properties": [], "output": []}
        for item in suite.children:
            if item.name == "properties":
                metadata["properties"].extend(_properties(item))
            elif item.name in {"system-out", "system-err"}:
                metadata["output"].append({"stream": item.name, "text": _leaf(item)})
            else:
                _container(item, {"properties", "failure", "error", "skipped", "system-out", "system-err"})
                if not item.attrs.get("name"):
                    _fail("JUNIT_UNSUPPORTED_SHAPE", "testcase requires a nonempty name")
                _declared(item)  # Validate any registered numeric attributes here too.
                # A testcase represents a recorded phase outcome. Pytest may
                # write a separate record with the same identity for teardown.
                outcomes = [child for child in item.children if child.name in {"failure", "error", "skipped"}]
                if len(outcomes) > 1:
                    _fail("JUNIT_UNSUPPORTED_SHAPE", "multiple outcome elements in one testcase record")
                outcome_node = outcomes[0] if outcomes else None
                outcome = {"failure": "failed", "error": "error", "skipped": "skipped"}.get(
                    outcome_node.name if outcome_node else "", "passed")
                detail = None
                if outcome_node is not None:
                    detail = {"attributes": dict(outcome_node.attrs), "text": _leaf(outcome_node)}
                record = {
                    "index": len(records), "suite_index": suite_index,
                    "suite_name": suite.attrs.get("name"), "name": item.attrs["name"],
                    "classname": item.attrs.get("classname"), "attributes": dict(item.attrs),
                    "duration_seconds": _number(item.attrs["time"], "testcase.time") if "time" in item.attrs else None,
                    "outcome": outcome, "observation": _LABELS[outcome], "detail": detail,
                    "properties": [], "output": [], "skip_kind": None,
                }
                for child in item.children:
                    if child.name == "properties":
                        record["properties"].extend(_properties(child))
                    elif child.name in {"system-out", "system-err"}:
                        record["output"].append({"stream": child.name, "text": _leaf(child)})
                if outcome == "skipped":
                    skip_type = outcome_node.attrs.get("type")
                    record["skip_kind"] = "xfail" if skip_type == "pytest.xfail" else "skip" if skip_type == "pytest.skip" else "unspecified"
                    counts["xfail"] += record["skip_kind"] == "xfail"
                counts[{"error": "errors"}.get(outcome, outcome)] += 1
                if outcome != "passed":
                    suite_outcomes[{"failed": "failures", "error": "errors", "skipped": "skipped"}[outcome]] += 1
                counts["records"] += 1
                records.append(record)
        suite_metadata.append(metadata)
        diagnostics.extend(_outcome_presence_diagnostics(
            _declared(suite), suite_outcomes, scope="suite", suite_index=suite_index))
    if root.name == "testsuites":
        diagnostics.extend(_outcome_presence_diagnostics(
            _declared(root), {"failures": counts["failed"], "errors": counts["errors"], "skipped": counts["skipped"]}, scope="document"))
    return {"profile": PROFILE, "xml_sha256": hashlib.sha256(raw).hexdigest(),
            "records": records, "counts": counts, "declared_statistics": statistics,
            "suites": suite_metadata, "diagnostics": diagnostics, "limitations": list(_LIMITATIONS)}


# 退出码与可解析XML独立保留；异常退出、缺XML及统计矛盾不能降成通过。
# 退出1的用例失败不等于执行器故障；零记录和全跳过也不算观察一致。
def observe_pytest(exit_code: int | None, xml_bytes: bytes | None, *, exit_reason: str = "exited") -> dict:
    """Compare recorded pytest facts; never assert authoritative execution state.

    Exit 1 with a normal test failure is not an executor failure. Setup/teardown
    errors remain distinct from call failures. An abnormal process exit and all
    XML collection errors preserve any independently parseable XML records.
    """
    if (exit_code is not None and (isinstance(exit_code, bool) or not isinstance(exit_code, int))
            or not isinstance(exit_reason, str) or not exit_reason):
        raise ValueError("exit_code must be int or None and exit_reason must be a nonempty string")
    diagnostics = []
    collection_error = None
    parsed = None
    try:
        if xml_bytes is None:
            _fail("JUNIT_MISSING", "no JUnit XML was collected")
        parsed = parse_junit_xml(xml_bytes)
        diagnostics.extend(parsed["diagnostics"])
    except JUnitInputError as exc:
        collection_error = {"code": exc.code, "message": exc.message}
        diagnostics.append(collection_error)

    result = {
        "profile": PROFILE, "exit_code": exit_code, "exit_reason": exit_reason,
        "observation": "错误", "tool_status": "collection_error",
        "executor_error": exit_reason != "exited" or exit_code is None or exit_code < 0,
        "collection_error": collection_error, "diagnostics": diagnostics,
        "xml_sha256": hashlib.sha256(xml_bytes).hexdigest() if isinstance(xml_bytes, bytes) else None,
        "junit": parsed, "limitations": list(_LIMITATIONS),
    }

    def diagnostic(code, message):
        diagnostics.append({"code": code, "message": message})

    if exit_reason != "exited" or exit_code is None:
        result["tool_status"] = "process_error"
        diagnostic("PYTEST_PROCESS_NOT_NORMALLY_EXITED", "the recorded process did not exit normally; partial XML is retained")
        return result
    if exit_code in {2, 3, 4}:
        result["tool_status"] = {2: "interrupted", 3: "internal_error", 4: "usage_error"}[exit_code]
        diagnostic("PYTEST_NON_TEST_EXIT", "pytest reported interruption, internal error, or invocation error")
        return result
    if exit_code not in {0, 1, 5}:
        result["tool_status"] = "unsupported_exit"
        diagnostic("PYTEST_UNSUPPORTED_EXIT", "exit code is outside the frozen pytest exit profile")
        return result
    if parsed is None:
        return result
    if exit_code == 0 and parsed["diagnostics"]:
        result["tool_status"] = "contradictory_xml_statistics"
        return result
    counts = parsed["counts"]
    problems = counts["failed"] + counts["errors"]
    if (exit_code == 0 and problems) or (exit_code == 1 and not problems) or (exit_code == 5 and counts["records"]):
        result["tool_status"] = "contradictory_exit_xml"
        diagnostic("PYTEST_EXIT_XML_CONTRADICTION", "the pytest exit code contradicts its JUnit outcome records")
    elif exit_code == 5:
        result.update(tool_status="no_tests", observation="未执行")
        diagnostic("PYTEST_NO_TESTS", "pytest reported no collected tests; this is not test success")
    elif not counts["records"]:
        result["tool_status"] = "zero_records"
        diagnostic("JUNIT_ZERO_RECORDS", "no testcase records were collected; this is not test success")
    elif counts["errors"]:
        result["tool_status"] = "test_errors"
        diagnostic("PYTEST_TEST_PHASE_ERRORS", "setup, teardown, collection, or other error records exist; not an executor failure")
    elif counts["failed"]:
        result.update(tool_status="test_failures", observation="观察不一致")
        diagnostic("PYTEST_CALL_FAILURES", "recorded call-phase failures are not limited to AssertionError")
    elif counts["passed"]:
        result.update(tool_status="observed_consistent", observation="观察一致")
    else:
        result.update(tool_status="all_skipped", observation="未执行")
        diagnostic("PYTEST_ALL_SKIPPED", "all JUnit records were skipped or xfailed; this is not test success")
    return result
