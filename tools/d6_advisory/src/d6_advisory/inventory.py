"""Bounded, offline dependency declarations for the approved D6 PyPI profile.

This reads registered data only. It never resolves, installs, imports, or runs a
project, and never borrows this machine's environment for dependency markers.
"""
from __future__ import annotations

import ast
from copy import deepcopy
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat
import tomllib

import yaml

from .matching import canonical_name, release_version


_CONFIGS = ("startup.yaml", "business_rules.yaml", "identity_data.yaml")
_HASH = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_DECLARATION = re.compile(r"(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?:\[(?P<extras>[^\]]*)\])?\s*(?P<tail>.*)\Z", re.ASCII)
_VERSION_KEYS = frozenset({"python_version", "python_full_version", "implementation_version"})
_ENV_KEYS = frozenset({"os_name", "sys_platform", "platform_release", "platform_system", "platform_version", "platform_machine", "platform_python_implementation", "python_version", "python_full_version", "implementation_name", "implementation_version", "extra"})
_MAX_SOURCE_BYTES = 4 * 1024 * 1024


class InventoryError(ValueError):
    """The declared input snapshot cannot be trusted or read as registered."""


def _require(value, code):
    if not value:
        raise InventoryError(code)


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _regular(path):
    for item in (path, *path.parents):
        info = item.lstat()
        _require(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 1024), "INPUT_LINK_DENIED")
    info = path.lstat()
    _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "INPUT_ORDINARY_FILE_REQUIRED")
    return info


def _relative(value):
    _require(type(value) is str and value and value not in {".", ".."} and "\\" not in value and ":" not in value and "\x00" not in value, "INPUT_RELATIVE_PATH_REQUIRED")
    p = PurePosixPath(value)
    _require(not p.is_absolute() and all(x not in {"", ".", ".."} for x in p.parts) and p.as_posix() == value, "INPUT_PATH_ESCAPE_DENIED")
    return p


def _read(path, maximum):
    info = _regular(path)
    _require(info.st_size <= maximum, "INPUT_SIZE_LIMIT")
    raw = path.read_bytes()
    _require(len(raw) == info.st_size, "INPUT_CHANGED_DURING_READ")
    return raw


def _pairs(rows):
    out = {}
    for key, value in rows:
        _require(key not in out, "INPUT_DUPLICATE_FIELD")
        out[key] = value
    return out


def _json(raw):
    try:
        return json.loads(raw, object_pairs_hook=_pairs, parse_constant=lambda _: (_ for _ in ()).throw(InventoryError("INPUT_NONFINITE_JSON")))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise InventoryError("INPUT_JSON_INVALID") from exc


class _Yaml(yaml.SafeLoader):
    pass


def _mapping(loader, node):
    return _pairs([(loader.construct_object(key, deep=True), loader.construct_object(value, deep=True)) for key, value in node.value])


_Yaml.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)


def _yaml(raw):
    try:
        _require(not any(isinstance(x, (yaml.tokens.AnchorToken, yaml.tokens.AliasToken)) for x in yaml.scan(raw)), "INPUT_YAML_ALIAS_DENIED")
        return yaml.load(raw, Loader=_Yaml)
    except (yaml.YAMLError, TypeError) as exc:
        raise InventoryError("INPUT_YAML_INVALID") from exc


def _fields(value, required):
    _require(type(value) is dict and set(value) == set(required), "INPUT_CLOSED_FIELDS_REQUIRED")


def _marker(expression, environment):
    """Interpret a small PEP 508 marker AST without eval or implicit values."""
    try:
        tree = ast.parse(expression, mode="eval")
    except (SyntaxError, ValueError):
        return None

    def operand(node):
        if isinstance(node, ast.Constant) and type(node.value) is str:
            return node.value, None
        if isinstance(node, ast.Name) and node.id in _ENV_KEYS:
            if node.id not in environment:
                raise ValueError("marker environment missing")
            return environment[node.id], node.id
        raise ValueError("unsupported marker operand")

    def compare(left, op, right):
        a, an = operand(left)
        b, bn = operand(right)
        if isinstance(op, (ast.In, ast.NotIn)):
            answer = a in b
            return not answer if isinstance(op, ast.NotIn) else answer
        if an in _VERSION_KEYS or bn in _VERSION_KEYS:
            av, bv = release_version(a), release_version(b)
            if av is None or bv is None:
                raise ValueError("unsupported marker version")
            length = max(len(av), len(bv))
            a, b = av + (0,) * (length - len(av)), bv + (0,) * (length - len(bv))
        elif not isinstance(op, (ast.Eq, ast.NotEq)):
            raise ValueError("ordered non-version marker unsupported")
        operations = {ast.Eq: lambda: a == b, ast.NotEq: lambda: a != b, ast.Lt: lambda: a < b, ast.LtE: lambda: a <= b, ast.Gt: lambda: a > b, ast.GtE: lambda: a >= b}
        if type(op) not in operations:
            raise ValueError("unsupported marker operator")
        return operations[type(op)]()

    def visit(node):
        if isinstance(node, ast.BoolOp) and isinstance(node.op, (ast.And, ast.Or)):
            values = [visit(x) for x in node.values]
            return all(values) if isinstance(node.op, ast.And) else any(values)
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            return compare(node.left, node.ops[0], node.comparators[0])
        raise ValueError("unsupported marker expression")

    try:
        return visit(tree.body)
    except (ValueError, TypeError, KeyError):
        return None


def _declaration(text, reference, environment, *, constrained=False):
    record = {"name": None, "original_name": None, "version": None, "status": "unknown", "reasons": [], "source_refs": [reference], "extras": [], "constrained": constrained}
    text = re.sub(r"\s+#.*$", "", text).strip()
    body, separator, expression = text.partition(";")
    match = _DECLARATION.fullmatch(body.strip())
    if not match or canonical_name(match["name"]) is None:
        record["reasons"].append("DECLARATION_UNSUPPORTED")
        return record
    record.update(name=canonical_name(match["name"]), original_name=match["name"])
    if match["extras"] is not None:
        extras = [x.strip() for x in match["extras"].split(",")]
        if not extras or any(canonical_name(x) is None for x in extras):
            record["reasons"].append("EXTRAS_INVALID")
        else:
            record["extras"] = sorted(set(canonical_name(x) for x in extras))
    tail = match["tail"].strip()
    if tail.startswith("@"):
        record["reasons"].append("DIRECT_REFERENCE_UNSUPPORTED")
    elif re.fullmatch(r"==[^=,<>\s;*]+", tail, re.ASCII):
        version = tail[2:]
        record["version"] = version
        if release_version(version) is None:
            record["reasons"].append("VERSION_FORMAT_UNSUPPORTED")
    else:
        record["reasons"].append("EXACT_PUBLIC_RELEASE_REQUIRED")
    record["constraint_text"] = tail
    if separator:
        selected = _marker(expression.strip(), environment)
        if selected is None:
            record["reasons"].append("MARKER_ENVIRONMENT_OR_SYNTAX_UNRESOLVED")
        elif selected is False:
            record["status"] = "unexecuted"
            record["reasons"].append("MARKER_NOT_SELECTED")
    if not record["reasons"] and record["version"] is not None:
        record["status"] = "eligible"
    return record


def _constraint_allows(version, text):
    """Check an existing pin; never derive a version from a constraint."""
    parsed = release_version(version)
    if parsed is None:
        return None
    for part in text.split(","):
        match = re.fullmatch(r"\s*(==|!=|<=|>=|<|>)\s*([0-9]+(?:\.[0-9]+)*)\s*", part)
        if match is None:
            return None
        other = release_version(match[2]); length = max(len(parsed), len(other))
        a, b = parsed + (0,) * (length - len(parsed)), other + (0,) * (length - len(other))
        check = {"==": a == b, "!=": a != b, "<=": a <= b, ">=": a >= b, "<": a < b, ">": a > b}[match[1]]
        if not check:
            return False
    return True


def load_inventory(folder):
    """Load the closed three-YAML profile and registered original input files."""
    root = Path(folder).absolute()
    _require(root.is_dir() and not root.is_symlink(), "INPUT_ROOT_DIRECTORY_REQUIRED")
    configs = {name: _read(root / name, 65536) for name in _CONFIGS}
    _require({p.name for p in root.iterdir() if p.suffix.lower() in {".yaml", ".yml"}} == set(_CONFIGS), "INPUT_EXACT_THREE_YAML_REQUIRED")
    startup, rules, identity = (_yaml(configs[name]) for name in _CONFIGS)
    _fields(startup, {"schema", "project_ref", "inventory_format", "source_files", "primary_file", "snapshot_ref"})
    _fields(rules, {"schema", "ecosystem", "environment", "optional_groups"})
    _fields(identity, {"schema", "provenance_ref", "public_pypi_declared", "operator_ref"})
    _require(startup["schema"] == "d6-inventory-input/v1" and rules["schema"] == "d6-advisory-policy/v1" and identity["schema"] == "d6-input-provenance/v1" and rules["ecosystem"] == "PyPI", "INPUT_PROFILE_UNSUPPORTED")
    _require(all(type(startup[k]) is str and 0 < len(startup[k]) <= 200 for k in ("project_ref", "snapshot_ref", "inventory_format")) and type(identity["operator_ref"]) is str and identity["operator_ref"], "INPUT_REFERENCE_REQUIRED")
    environment = rules["environment"]
    _require(type(environment) is dict and set(environment) <= _ENV_KEYS and all(type(v) is str for v in environment.values()), "INPUT_EXPLICIT_ENVIRONMENT_REQUIRED")
    selected_groups = rules["optional_groups"]
    _require(type(selected_groups) is list and all(type(x) is str and x for x in selected_groups) and len(selected_groups) == len(set(selected_groups)), "INPUT_GROUPS_INVALID")
    _require(type(identity["public_pypi_declared"]) is bool, "INPUT_SOURCE_DECLARATION_REQUIRED")
    entries = startup["source_files"]
    _require(type(entries) is list and 0 < len(entries) <= 128, "INPUT_SOURCE_FILES_REQUIRED")
    declared, raw_files = {}, dict(configs)
    for entry in entries:
        _fields(entry, {"path", "sha256"})
        name = _relative(entry["path"]).as_posix()
        _require(name not in declared and name not in _CONFIGS and type(entry["sha256"]) is str and _HASH.fullmatch(entry["sha256"]), "INPUT_SOURCE_IDENTITY_INVALID")
        raw = _read(root / name, _MAX_SOURCE_BYTES)
        _require(_digest(raw) == entry["sha256"], "INPUT_SOURCE_DIGEST_MISMATCH")
        declared[name], raw_files[name] = entry["sha256"], raw
    primary = _relative(startup["primary_file"]).as_posix()
    _require(primary in declared, "INPUT_PRIMARY_NOT_REGISTERED")
    provenance_name = _relative(identity["provenance_ref"]).as_posix()
    _require(provenance_name not in raw_files, "INPUT_PROVENANCE_COLLISION")
    provenance_raw = _read(root / provenance_name, 262144)
    provenance = _json(provenance_raw)
    _require(type(provenance) is dict and provenance.get("schema") == "d6-input-source-binding/v1" and type(provenance.get("source_files")) is list, "INPUT_SOURCE_BINDING_REQUIRED")
    binding = {}
    for entry in provenance["source_files"]:
        _require(type(entry) is dict and {"path", "sha256"} <= set(entry), "INPUT_SOURCE_BINDING_INVALID")
        name = _relative(entry["path"]).as_posix()
        _require(name not in binding, "INPUT_SOURCE_BINDING_DUPLICATE")
        binding[name] = entry["sha256"]
        if "bytes" in entry:
            _require(type(entry["bytes"]) is int and name in raw_files and entry["bytes"] == len(raw_files[name]), "INPUT_SOURCE_BINDING_SIZE_MISMATCH")
    _require(binding == declared and provenance.get("public_pypi_declared") is identity["public_pypi_declared"], "INPUT_SOURCE_BINDING_MISMATCH")
    raw_files[provenance_name] = provenance_raw
    records, constraints, input_gaps, unselected_groups = [], [], [], []
    source_override = False

    def ref(name, line=None, locator=None):
        value = {"path": name, "sha256": declared[name]}
        if line is not None:
            value["line"] = line
        if locator is not None:
            value["locator"] = locator
        return value

    def unknown(name, reason, line=None, locator=None):
        records.append({"name": None, "original_name": None, "version": None, "status": "unknown", "reasons": [reason], "source_refs": [ref(name, line, locator)], "extras": [], "constrained": False})

    def requirements(name, stack=(), constrained=False):
        nonlocal source_override
        _require(name in declared, "INPUT_INCLUDE_NOT_REGISTERED")
        _require(name not in stack and len(stack) < 16, "INPUT_INCLUDE_CYCLE_OR_DEPTH")
        try:
            lines = raw_files[name].decode("utf-8-sig").splitlines()
        except UnicodeError:
            unknown(name, "INPUT_UTF8_REQUIRED"); return
        buffer, first = "", 0
        for number, line in enumerate(lines, 1):
            part = line.strip()
            if not buffer and (not part or part.startswith("#")):
                continue
            if not buffer:
                first = number
            continued = part.endswith("\\")
            buffer += (" " if buffer else "") + (part[:-1] if continued else part)
            if continued:
                continue
            value, buffer = buffer.strip(), ""
            value = re.sub(r"\s+#.*$", "", value).strip()
            include = re.fullmatch(r"(?:-r|--requirement|-c|--constraint)(?:\s+|=)([^\s]+)", value)
            if include:
                relative = str(PurePosixPath(name).parent / _relative(include[1]))
                _relative(relative)
                requirements(relative, (*stack, name), constrained or value.startswith(("-c", "--constraint")))
                continue
            if value.startswith(("--index-url", "--extra-index-url", "--find-links", "--no-index", "--trusted-host", "-i ", "-f ")):
                source_override = True
                input_gaps.append({"reason": "PACKAGE_SOURCE_OVERRIDE_UNSUPPORTED", "source_ref": ref(name, first)})
                continue
            if value.startswith("-"):
                unknown(name, "REQUIREMENTS_DIRECTIVE_UNSUPPORTED", first); continue
            hash_bad = False
            def hash_option(match):
                nonlocal hash_bad
                token = match[1]
                if ":" not in token:
                    hash_bad = True; return " "
                algorithm, hexdigest = token.split(":", 1)
                try:
                    length = hashlib.new(algorithm).digest_size * 2
                    valid = length > 0 and len(hexdigest) == length and re.fullmatch(r"[0-9a-fA-F]+", hexdigest)
                except (ValueError, TypeError):
                    valid = False
                hash_bad |= not bool(valid)
                return " "
            value = re.sub(r"\s+--hash(?:=|\s+)(\S+)", hash_option, value)
            record = _declaration(value, ref(name, first, f"lines:{first}-{number}"), environment, constrained=constrained)
            if hash_bad:
                record["status"] = "unknown"; record["reasons"].append("REQUIREMENTS_HASH_INVALID")
            (constraints if constrained else records).append(record)
        if buffer:
            unknown(name, "REQUIREMENTS_DANGLING_CONTINUATION", first)

    format_name = startup["inventory_format"]
    if format_name == "requirements":
        requirements(primary)
    elif format_name == "pyproject":
        try:
            doc = tomllib.loads(raw_files[primary].decode("utf-8-sig"))
        except (UnicodeError, tomllib.TOMLDecodeError):
            unknown(primary, "PYPROJECT_INVALID"); doc = {}
        project = doc.get("project")
        if type(project) is not dict:
            unknown(primary, "STATIC_PROJECT_TABLE_REQUIRED")
        else:
            dynamic = project.get("dynamic", [])
            if type(dynamic) is not list or any(type(x) is not str for x in dynamic):
                unknown(primary, "PYPROJECT_DYNAMIC_FIELD_INVALID", locator="/project/dynamic")
                dynamic = ["dependencies", "optional-dependencies"]
            dynamic_dependencies = "dependencies" in dynamic
            if dynamic_dependencies:
                unknown(primary, "DYNAMIC_DEPENDENCIES_UNSUPPORTED", locator="/project/dynamic")
            dependencies = project.get("dependencies", [])
            if type(dependencies) is not list:
                unknown(primary, "STATIC_DEPENDENCIES_LIST_REQUIRED", locator="/project/dependencies")
            elif not dynamic_dependencies:
                for index, item in enumerate(dependencies):
                    if type(item) is str:
                        records.append(_declaration(item, ref(primary, locator=f"/project/dependencies/{index}"), environment))
                    else:
                        unknown(primary, "DEPENDENCY_STRING_REQUIRED", locator=f"/project/dependencies/{index}")
            groups = project.get("optional-dependencies", {})
            if type(groups) is not dict:
                unknown(primary, "OPTIONAL_GROUPS_INVALID"); groups = {}
            unselected_groups = sorted(set(groups) - set(selected_groups))
            if "optional-dependencies" in dynamic:
                input_gaps.append({"reason": "DYNAMIC_OPTIONAL_DEPENDENCIES_UNSUPPORTED", "source_ref": ref(primary, locator="/project/dynamic")})
            for group in selected_groups:
                if "optional-dependencies" in dynamic:
                    unknown(primary, "DYNAMIC_SELECTED_GROUP_UNSUPPORTED", locator=f"/project/optional-dependencies/{group}")
                    continue
                items = groups.get(group)
                if type(items) is not list:
                    unknown(primary, "SELECTED_GROUP_MISSING_OR_INVALID", locator=f"/project/optional-dependencies/{group}"); continue
                for index, item in enumerate(items):
                    location = f"/project/optional-dependencies/{group}/{index}"
                    if type(item) is str:
                        context = dict(environment); context["extra"] = group
                        records.append(_declaration(item, ref(primary, locator=location), context))
                    else:
                        unknown(primary, "DEPENDENCY_STRING_REQUIRED", locator=location)
    elif format_name in {"pip-list", "pip-inspect"}:
        try:
            doc = _json(raw_files[primary])
        except InventoryError:
            unknown(primary, "ENVIRONMENT_EXPORT_INVALID"); doc = None
        items = doc if format_name == "pip-list" else doc.get("installed") if type(doc) is dict else None
        if type(items) is not list:
            unknown(primary, "ENVIRONMENT_EXPORT_LIST_REQUIRED")
        else:
            for index, item in enumerate(items):
                location = f"/{index}" if format_name == "pip-list" else f"/installed/{index}/metadata"
                metadata = item if format_name == "pip-list" else item.get("metadata") if type(item) is dict else None
                if type(metadata) is not dict or type(metadata.get("name")) is not str or type(metadata.get("version")) is not str:
                    unknown(primary, "ENVIRONMENT_COMPONENT_IDENTITY_MISSING", locator=location); continue
                record = _declaration(metadata["name"] + "==" + metadata["version"], ref(primary, locator=location), environment)
                if type(item) is dict and ("direct_url" in item or "editable_project_location" in item):
                    record["status"] = "unknown"; record["reasons"].append("ENVIRONMENT_DIRECT_SOURCE_UNSUPPORTED")
                if format_name == "pip-inspect" and type(item) is dict and type(item.get("requested")) is bool:
                    record["direct_dependency_declared"] = item["requested"]
                records.append(record)
        if provenance.get("environment_ref") is None or provenance.get("exported_at") is None:
            for item in records:
                item["status"] = "unknown"; item["reasons"].append("ENVIRONMENT_EXPORT_PROVENANCE_INCOMPLETE")
    else:
        unknown(primary, "INVENTORY_FORMAT_UNSUPPORTED")

    constraints_by_name = {}
    for constraint in constraints:
        if constraint["name"] is None:
            input_gaps.append({"reason": "CONSTRAINT_IDENTITY_UNRESOLVED", "source_ref": constraint["source_refs"][0]})
        else:
            constraints_by_name.setdefault(constraint["name"], []).append(constraint)
    for item in records:
        for constraint in constraints_by_name.get(item["name"], []):
            if constraint["status"] == "unexecuted":
                continue
            item["source_refs"].extend(constraint["source_refs"])
            allowed = _constraint_allows(item["version"], constraint.get("constraint_text", ""))
            additional_errors = set(constraint["reasons"]) - {"EXACT_PUBLIC_RELEASE_REQUIRED"}
            if allowed is not True or additional_errors:
                item["status"] = "unknown"; item["reasons"].append("CONSTRAINT_CONFLICT" if allowed is False else "CONSTRAINT_UNRESOLVED")
        if source_override or identity["public_pypi_declared"] is not True:
            item["status"] = "unknown"; item["reasons"].append("PUBLIC_PYPI_SOURCE_UNCONFIRMED")
        if any(gap["reason"] == "CONSTRAINT_IDENTITY_UNRESOLVED" for gap in input_gaps):
            item["status"] = "unknown"; item["reasons"].append("SNAPSHOT_CONSTRAINT_UNRESOLVED")

    grouped = {}
    for item in records:
        version_key = release_version(item["version"]) if item["version"] is not None else None
        if item["version"] is not None and version_key is None:
            version_key = ("unsupported", item["version"])
        key = (item["name"], version_key)
        if item["name"] is None or item["version"] is None:
            key = (*key, json.dumps(item["source_refs"], sort_keys=True))
        item.pop("constrained", None); item.pop("constraint_text", None)
        if key not in grouped:
            grouped[key] = deepcopy(item)
        else:
            old = grouped[key]
            old["source_refs"].extend(x for x in item["source_refs"] if x not in old["source_refs"])
            old["reasons"] = list(dict.fromkeys(old["reasons"] + item["reasons"]))
            old["extras"] = sorted(set(old["extras"]) | set(item["extras"]))
            if "unknown" in {old["status"], item["status"]}:
                old["status"] = "unknown"
            elif "eligible" in {old["status"], item["status"]}:
                old["status"] = "eligible"
    components = list(grouped.values())
    named = {}
    for item in components:
        if item["name"] is not None and item["status"] != "unexecuted":
            named.setdefault(item["name"], []).append(item)
    for rows in named.values():
        if len({release_version(x["version"]) or ("unsupported", x["version"]) for x in rows if x["version"] is not None}) > 1:
            for item in rows:
                item["status"] = "unknown"; item["reasons"].append("EXACT_VERSION_CONFLICT")
    for item in components:
        item["reasons"] = list(dict.fromkeys(item["reasons"]))
        key = {"project_ref": startup["project_ref"], "snapshot_ref": startup["snapshot_ref"], "name": item["name"], "version": item["version"], "source_refs": item["source_refs"]}
        item["component_id"] = "component-" + _digest(json.dumps(key, sort_keys=True, separators=(",", ":")).encode())[:24]
    return {"project_ref": startup["project_ref"], "snapshot_ref": startup["snapshot_ref"], "components": components, "raw_files": raw_files,
            "coverage": {"declared_records": len(records), "components": len(components), "eligible_components": sum(x["status"] == "eligible" for x in components), "unknown_items": sum(x["status"] == "unknown" for x in components), "unexecuted_items": sum(x["status"] == "unexecuted" for x in components), "constraint_records": len(constraints), "unselected_groups": unselected_groups, "input_gaps": input_gaps, "registered_unparsed_sources": sorted(set(declared) - {r["path"] for x in records for r in x["source_refs"]})},
            "provenance": deepcopy(provenance)}
