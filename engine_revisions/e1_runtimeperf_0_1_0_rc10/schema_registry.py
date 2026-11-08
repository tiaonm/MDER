"""B1-compatible pinned-schema runtime, compiled once; every input still checked.

This is b1-runtime-perf/0.1.0-rc8, NOT the original D56 implementation bytes.
Wire, schema bytes, exported API and rejection bounds remain unchanged.
"""

from functools import lru_cache
from pathlib import Path
from types import MappingProxyType
import re
from typing import Any

from .bindings import ValidatedRecord, freeze_validated, _freeze, _thaw
from .canonical import canonical_bytes, loads_canonical, sha256_bytes, _checked_snapshot_bytes
from .errors import ErrorCode as E, ProtocolError, fail
from .versions import (
    MAX_CONTROL_BYTES, MAX_MANIFEST_BYTES, PACKAGE_VERSION, PROTOCOL_VERSION,
    SCHEMA_INDEX_SHA256,
)

RUNTIME_IMPLEMENTATION_REVISION = 'b1-runtime-perf/0.1.0-rc8'
_KEYWORDS = frozenset((
    '$schema', '$id', '$defs', '$ref', 'title', 'description', 'type', 'const',
    'enum', 'properties', 'required', 'additionalProperties', 'items',
    'minItems', 'maxItems', 'uniqueItems', 'minimum', 'maximum', 'minLength',
    'maxLength', 'pattern', 'oneOf', 'anyOf', 'allOf',
))
_TYPES = {'null': type(None), 'boolean': bool, 'integer': int, 'string': str,
          'array': list, 'object': dict}


def _eq(a, b):
    return type(a) is type(b) and a == b


class _Compiler:
    """Only trusted, digest-checked local schema nodes; never user code/eval.

    Cached closures contain schema constraints, not data or successful results.
    A closed cycle/unknown vocabulary is rejected, not silently interpreted.
    """
    def __init__(self, definitions, *, closed_domain=False):
        self.definitions = definitions
        if type(closed_domain) is not bool:
            fail(E.VERSION_UNSUPPORTED, '$schema', 'static domain mode must be boolean')
        self.closed_domain = closed_domain
        self.named = {}
        self.compiling = set()

    def reference(self, name):
        if name in self.named:
            return self.named[name]
        if name not in self.definitions or name in self.compiling:
            fail(E.VERSION_UNSUPPORTED, '$schema', 'unknown or cyclic schema reference')
        self.compiling.add(name)
        try:
            result = self.node(self.definitions[name])
            self.named[name] = result
            return result
        finally:
            self.compiling.remove(name)

    def branch_tags(self, node):
        """Only necessary conditions proved by the trusted schema itself.

        This is not a successful-data cache or a replacement validator. Every
        potentially matching branch is still evaluated, including ambiguous
        oneOf branches. Optional tags and nullable object types cannot prune.
        """
        seen = set()
        while '$ref' in node and set(node) <= {'$ref', '$schema', '$id', '$defs', 'title', 'description'}:
            target = node['$ref']
            if not isinstance(target, str) or not target.startswith('#/$defs/') or target in seen:
                return ()
            seen.add(target)
            node = self.definitions.get(target[8:], {})
        if node.get('type') != 'object':
            return ()
        required = node.get('required', ())
        properties = node.get('properties', {})
        return tuple((name, properties[name]['const']) for name in ('kind', 'schema')
                     if name in required and name in properties and 'const' in properties[name])

    def tagged_union(self, branches):
        """Compile a disjoint NECESSARY discriminator, never a success cache.

        All branches are compiled before this proof. Only required const fields
        on nonnullable objects qualify. A shared/optional/overlapping tag falls
        back to the complete existing union evaluator. Other necessary tags and
        the selected branch's FULL validator still run, in the old error order.
        """
        if not branches or any(not tags for _, tags in branches):
            return None
        common = set(dict(branches[0][1]))
        for _, tags in branches[1:]:
            common.intersection_update(dict(tags))
        for name in ('kind', 'schema'):
            if name not in common:
                continue
            dispatch = {}
            for branch, tags in branches:
                expected = dict(tags)[name]
                if type(expected) not in (str, int, bool, type(None)):
                    break
                key = (type(expected), expected)  # bool is NOT integer.
                if key in dispatch:
                    break
                dispatch[key] = (branch, tuple((k, v) for k, v in tags if k != name))
            else:
                def tagged(value, path, name=name, dispatch=dispatch):
                    if type(value) is not dict or name not in value:
                        fail(E.SCHEMA_INVALID, path, 'schema union mismatch')
                    discriminator = value[name]
                    if type(discriminator) not in (str, int, bool, type(None)):
                        fail(E.SCHEMA_INVALID, path, 'schema union mismatch')
                    selected = dispatch.get((type(discriminator), discriminator))
                    if selected is None:
                        fail(E.SCHEMA_INVALID, path, 'schema union mismatch')
                    branch, rest = selected
                    for field, expected in rest:
                        if field not in value or not _eq(value[field], expected):
                            fail(E.SCHEMA_INVALID, path, 'schema union mismatch')
                    try:
                        branch(value, path)
                    except ProtocolError as error:
                        if error.code != E.SCHEMA_INVALID:
                            raise
                        fail(E.SCHEMA_INVALID, path, 'schema union mismatch')
                return tagged
        return None

    def node(self, node):
        if type(node) is not dict or set(node) - _KEYWORDS:
            fail(E.VERSION_UNSUPPORTED, '$schema', 'unsupported schema vocabulary')
        checks = []
        if '$ref' in node:
            target = node['$ref']
            if type(target) is not str or not target.startswith('#/$defs/'):
                fail(E.VERSION_UNSUPPORTED, '$schema', 'unknown or remote schema reference')
            referenced = self.reference(target[8:])
            definition = self.definitions[target[8:]]
            # A bare ref need not apply identical default scalar/collection
            # caps a second time, but a looser target still needs its wrapper.
            descriptive = {'$ref', '$schema', '$id', '$defs', 'title', 'description'}
            covered = (definition.get('maxItems',100000) <= 100000
                       and definition.get('maxLength',16384) <= 16384
                       and definition.get('minimum',-9007199254740991) >= -9007199254740991
                       and definition.get('maximum',9007199254740991) <= 9007199254740991)
            if set(node) <= descriptive and covered:
                return referenced
            checks.append(referenced)
        for kind in ('oneOf', 'anyOf'):
            if kind in node:
                branches = tuple((self.node(x), self.branch_tags(x)) for x in node[kind])
                exact = kind == 'oneOf'
                def union(value, path, branches=branches, exact=exact):
                    matches = 0
                    for branch, tags in branches:
                        if tags and (type(value) is not dict or any(
                                name not in value or not _eq(value[name], expected) for name, expected in tags)):
                            continue
                        try:
                            branch(value, path)
                        except ProtocolError as error:
                            if error.code != E.SCHEMA_INVALID:
                                raise
                        else:
                            matches += 1
                    if matches == 0 or (exact and matches != 1):
                        fail(E.SCHEMA_INVALID, path, 'schema union mismatch')
                checks.append(self.tagged_union(branches) or union)
        checks.extend(self.node(x) for x in node.get('allOf', ()))
        if 'type' in node:
            names = node['type'] if type(node['type']) is list else [node['type']]
            if any(name not in _TYPES for name in names):
                fail(E.VERSION_UNSUPPORTED, '$schema', 'unsupported schema type')
            allowed = tuple(_TYPES[name] for name in names)
            def types(value, path, allowed=allowed):
                if type(value) not in allowed:
                    fail(E.SCHEMA_INVALID, path, 'strict JSON type mismatch')
            checks.append(types)
        if 'const' in node:
            expected = node['const']
            def constant(value, path, expected=expected):
                if not _eq(value, expected):
                    fail(E.SCHEMA_INVALID, path, 'constant mismatch')
            checks.append(constant)
        if 'enum' in node:
            values = tuple(node['enum'])
            def enumeration(value, path, values=values):
                if not any(_eq(value, item) for item in values):
                    fail(E.SCHEMA_INVALID, path, 'enum mismatch')
            checks.append(enumeration)

        properties = {key: self.node(child) for key, child in node.get('properties', {}).items()}
        required = frozenset(node.get('required', ()))
        closed = node.get('additionalProperties') is False
        allowed_keys = frozenset(properties)
        min_items, max_items = node.get('minItems', 0), node.get('maxItems', 100000)
        unique = node.get('uniqueItems', False)
        closed_domain = self.closed_domain
        items = self.node(node['items']) if 'items' in node else None
        minimum, maximum = node.get('minimum', -9007199254740991), node.get('maximum', 9007199254740991)
        min_length, max_length = node.get('minLength', 0), node.get('maxLength', 16384)
        pattern = re.compile(node['pattern']).search if 'pattern' in node else None
        checks = tuple(checks)

        scalar_keys = {'type','const','enum','minLength','maxLength','pattern',
                       '$schema','$id','$defs','title','description'}
        if node.get('type') == 'string' and set(node) <= scalar_keys:
            # Same strict type -> const -> enum -> length -> pattern order, but
            # avoid several Python closure calls per already-typed string.
            has_constant, constant_value = 'const' in node, node.get('const')
            has_enum = 'enum' in node
            enum_strings = frozenset(x for x in node.get('enum', ()) if type(x) is str)
            def validate_string(value, path):
                if type(value) is not str:
                    fail(E.SCHEMA_INVALID, path, 'strict JSON type mismatch')
                if has_constant and (type(constant_value) is not str or value != constant_value):
                    fail(E.SCHEMA_INVALID, path, 'constant mismatch')
                if has_enum and value not in enum_strings:
                    fail(E.SCHEMA_INVALID, path, 'enum mismatch')
                if not min_length <= len(value) <= max_length:
                    fail(E.SCHEMA_INVALID, path, 'string length mismatch')
                if pattern is not None and pattern(value) is None:
                    fail(E.SCHEMA_INVALID, path, 'string pattern mismatch')
            return validate_string

        integer_keys = {'type', 'const', 'enum', 'minimum', 'maximum',
                        '$schema', '$id', '$defs', 'title', 'description'}
        if node.get('type') == 'integer' and set(node) <= integer_keys:
            has_constant, constant_value = 'const' in node, node.get('const')
            has_enum = 'enum' in node
            enum_integers = frozenset(x for x in node.get('enum', ()) if type(x) is int)
            def validate_integer(value, path):
                if type(value) is not int:
                    fail(E.SCHEMA_INVALID, path, 'strict JSON type mismatch')
                if has_constant and (type(constant_value) is not int or value != constant_value):
                    fail(E.SCHEMA_INVALID, path, 'constant mismatch')
                if has_enum and value not in enum_integers:
                    fail(E.SCHEMA_INVALID, path, 'enum mismatch')
                if not minimum <= value <= maximum:
                    fail(E.SCHEMA_INVALID, path, 'integer range mismatch')
            return validate_integer

        object_keys = {'type', 'properties', 'required', 'additionalProperties',
                       '$schema', '$id', '$defs', 'title', 'description'}
        if node.get('type') == 'object' and set(node) <= object_keys:
            def validate_object(value, path):
                if type(value) is not dict:
                    fail(E.SCHEMA_INVALID, path, 'strict JSON type mismatch')
                if not required <= value.keys():
                    fail(E.SCHEMA_INVALID, path, 'required field missing')
                if closed and not value.keys() <= allowed_keys:
                    fail(E.SCHEMA_INVALID, path, 'unknown field')
                for key, child in value.items():
                    validator = properties.get(key)
                    if validator is not None:
                        validator(child, f'{path}.{key}')
            return validate_object

        def validate_node(value, path):
            for check in checks:
                check(value, path)
            kind = type(value)
            if kind is dict:
                if not required <= value.keys():
                    fail(E.SCHEMA_INVALID, path, 'required field missing')
                if closed and not value.keys() <= allowed_keys:
                    fail(E.SCHEMA_INVALID, path, 'unknown field')
                for key, child in value.items():
                    validator = properties.get(key)
                    if validator is not None:
                        validator(child, f'{path}.{key}')
            elif kind is list:
                if not min_items <= len(value) <= max_items:
                    fail(E.SCHEMA_INVALID, path, 'array length mismatch')
                # A singleton is vacuously unique. The registry's private mode
                # is used ONLY after a full owned-domain + whole-input byte-bound
                # proof, so do not encode that same singleton just to count it.
                # Independent kernel callers default to the legacy full check.
                if unique and (not closed_domain or len(value) > 1):
                    encoded = [canonical_bytes(item) for item in value]
                    if len(encoded) != len(set(encoded)):
                        fail(E.SCHEMA_INVALID, path, 'duplicate array item')
                if items is not None:
                    for i, child in enumerate(value):
                        items(child, f'{path}[{i}]')
            elif kind is int:
                if not minimum <= value <= maximum:
                    fail(E.SCHEMA_INVALID, path, 'integer range mismatch')
            elif kind is str:
                if not min_length <= len(value) <= max_length:
                    fail(E.SCHEMA_INVALID, path, 'string length mismatch')
                if pattern is not None and pattern(value) is None:
                    fail(E.SCHEMA_INVALID, path, 'string pattern mismatch')
        return validate_node


def _read_schema_file(path: Path, limit: int) -> bytes:
    try:
        with path.open('rb') as source:
            data = source.read(limit + 1)
    except OSError:
        fail(E.INPUT_UNAVAILABLE, '$schema', 'public schema member unavailable')
    if len(data) > limit:
        fail(E.BUDGET_LIMIT, '$schema', 'schema file byte limit')
    return data


@lru_cache(maxsize=1)
def _registry():
    # One immutable local schema snapshot. Check every registered definition once
    # before publishing any compiled validator; failures never populate the cache.
    root = Path(__file__).with_name('schemas')
    index_bytes = _read_schema_file(root/'index.json', MAX_CONTROL_BYTES)
    if sha256_bytes(index_bytes) != SCHEMA_INDEX_SHA256:
        fail(E.ARTIFACT_INTEGRITY, '$schema_index', 'schema index differs from package pin')
    index = loads_canonical(index_bytes, max_bytes=MAX_CONTROL_BYTES)
    if type(index) is not dict or set(index) != {'format','package_version','protocol_version','bundle','schemas'}:
        fail(E.VERSION_UNSUPPORTED, '$schema_index', 'registry shape')
    if index['format'] != 'se-schema-index/1' or index['package_version'] != PACKAGE_VERSION or index['protocol_version'] != PROTOCOL_VERSION:
        fail(E.VERSION_UNSUPPORTED, '$schema_index', 'registry version')
    descriptor = index['bundle']
    if type(descriptor) is not dict or set(descriptor) != {'file','bytes','sha256'} or descriptor['file'] != 'definitions.json':
        fail(E.VERSION_UNSUPPORTED, '$schema_index', 'registry member')
    data = _read_schema_file(root/'definitions.json', MAX_MANIFEST_BYTES)
    if len(data) != descriptor['bytes'] or sha256_bytes(data) != descriptor['sha256']:
        fail(E.ARTIFACT_INTEGRITY, '$schema_bundle', 'schema bytes differ')
    bundle = loads_canonical(data, max_bytes=MAX_MANIFEST_BYTES)
    for entry in index['schemas'].values():
        definition = bundle['$defs'][entry['definition']]
        if sha256_bytes(canonical_bytes(definition)) != entry['sha256']:
            fail(E.ARTIFACT_INTEGRITY, '$schema', 'definition digest mismatch')
    # All entrypoints using these closures first call checked_snapshot_bytes or
    # loads_canonical. No wire field or external flag can select this mode.
    compiler = _Compiler(bundle['$defs'], closed_domain=True)
    validators = {key: compiler.reference(entry['definition']) for key, entry in index['schemas'].items()}
    return _freeze(index), _freeze(bundle), MappingProxyType(validators)


def schema_catalog() -> dict[str, dict[str, str]]:
    index, _, _ = _registry()
    return _thaw(index['schemas'])


def schema_document(schema_id: str) -> dict[str, Any]:
    index, bundle, validators = _registry()
    if schema_id not in validators:
        fail(E.VERSION_UNSUPPORTED, '$schema', 'schema not registered')
    entry = index['schemas'][schema_id]
    return {'$schema': bundle['$schema'], '$id': bundle['$id']+':'+entry['definition'],
            '$ref': '#/$defs/'+entry['definition'], '$defs': _thaw(bundle['$defs'])}


def validate(schema_id: str, value: dict[str, Any]) -> ValidatedRecord:
    # No data-result cache: even warmed validators check domain/size, every field,
    # then create the same deeply immutable payload/digest as the original API.
    private, raw = _checked_snapshot_bytes(value, max_bytes=_byte_limit(schema_id))
    _check_owned_record(schema_id, private)
    return ValidatedRecord(schema_id, _freeze(private), sha256_bytes(raw))


def _check_owned_record(schema_id, private):
    """The caller owns closed-domain JSON; this still checks the full schema."""
    if type(private) is not dict:
        fail(E.SCHEMA_INVALID, '$', 'record must be an object')
    if 'protocol_version' in private and private['protocol_version'] != PROTOCOL_VERSION:
        fail(E.VERSION_UNSUPPORTED, '$.protocol_version', 'unsupported protocol')
    _, _, validators = _registry()
    validator = validators.get(schema_id)
    if validator is None:
        fail(E.VERSION_UNSUPPORTED, '$schema', 'schema not registered')
    validator(private, '$')


def _encode_checked_record(schema_id, value):
    private, raw = _checked_snapshot_bytes(value, max_bytes=_byte_limit(schema_id))
    _check_owned_record(schema_id, private)
    return private, raw


def _decode_owned_record(schema_id, data, *, max_bytes=MAX_CONTROL_BYTES):
    # loads_canonical already checks depth/domain/size and exact canonical bytes.
    # Its newly parsed dict has no caller alias, so do not copy/encode it again.
    private = loads_canonical(data, max_bytes=min(max_bytes, _byte_limit(schema_id)))
    _check_owned_record(schema_id, private)
    return private


def _byte_limit(schema_id: str) -> int:
    return MAX_MANIFEST_BYTES if schema_id in (
        'se.analysis_manifest/1', 'se.source_inventory/1', 'se.directory_index/1',
        'se.coverage/1', 'se.result_envelope/1', 'se.checkpoint/1',
    ) else MAX_CONTROL_BYTES


def decode(schema_id: str, data: bytes, *, max_bytes: int = MAX_CONTROL_BYTES) -> ValidatedRecord:
    private = _decode_owned_record(schema_id, data, max_bytes=max_bytes)
    return ValidatedRecord(schema_id, _freeze(private), sha256_bytes(data))
