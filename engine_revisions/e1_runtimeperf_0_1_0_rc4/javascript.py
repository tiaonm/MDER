"""Pinned Tree-sitter frontend; no regex/parser fallback or JavaScript execution."""

import engine_protocol as ep

from .base import Options, require_python_runtime
from ..versions import (
    JAVASCRIPT_FRONTEND_ID, FRONTEND_VERSION, TREE_SITTER_VERSION,
    JAVASCRIPT_VERSION, TREE_SITTER_MIN_ABI, TREE_SITTER_MAX_ABI, JAVASCRIPT_ABI,
)
from ..ir.syntax import Builder, Import, Export, Issue
from ..limits import Interrupted


def load_language():
    """Explicit native load. Actual wheel/SBOM attestation remains M's preflight."""
    require_python_runtime()
    from importlib import import_module, metadata
    try:
        if metadata.version("tree-sitter") != TREE_SITTER_VERSION or metadata.version("tree-sitter-javascript") != JAVASCRIPT_VERSION:
            raise ep.ProtocolError(ep.ErrorCode.VERSION_UNSUPPORTED, "$javascript.dependencies", "dependency version differs")
        ts = import_module("tree_sitter")
        grammar = import_module("tree_sitter_javascript")
        if (ts.MIN_COMPATIBLE_LANGUAGE_VERSION, ts.LANGUAGE_VERSION) != (TREE_SITTER_MIN_ABI, TREE_SITTER_MAX_ABI):
            raise ep.ProtocolError(ep.ErrorCode.VERSION_UNSUPPORTED, "$javascript.abi", "binding ABI differs")
        language = ts.Language(grammar.language())
        if language.abi_version != JAVASCRIPT_ABI:
            raise ep.ProtocolError(ep.ErrorCode.VERSION_UNSUPPORTED, "$javascript.abi", "grammar ABI differs")
        return ts, language
    except (ImportError, OSError, metadata.PackageNotFoundError) as error:
        raise ep.ProtocolError(ep.ErrorCode.INPUT_UNAVAILABLE, "$javascript.dependencies", "exact native dependency unavailable") from error


def parse_with_slices(parser, read, budget, stopped):
    """Resume one parser after a real native timeout, with bounded cancellation polls.

    This uses the pinned native timeout API, not a replacement parser or a new
    test attempt. Unexpected/early ValueError and all other failures propagate.
    """
    slice_us = min(25_000, budget.limits.cancel_poll_ms * 1000,
                   budget.limits.parse_time_ms * 1000)
    parser.timeout_micros = slice_us
    maximum = (budget.limits.parse_time_ms * 1000 + slice_us - 1) // slice_us + 2
    for _ in range(maximum):
        budget.poll(force=True)
        begin = budget.clock()
        try:
            return parser.parse(read, encoding="utf8")
        except ValueError as error:
            if stopped:
                raise stopped[0]
            budget.poll(force=True)
            elapsed_us = (budget.clock() - begin) * 1_000_000
            if error.args != ("Parsing failed",) or elapsed_us < slice_us * 0.8:
                raise
            # ts_parser_parse() retains continuation state after its own timeout.
            # Do not reset/recreate the parser or hide a different parse failure.
    raise Interrupted("file_deadline")


_FUNCTIONS = frozenset(("function_declaration", "generator_function_declaration",
                       "function_expression", "generator_function", "arrow_function", "method_definition"))


class JavaScriptFrontend:
    def parse(self, source, budget, options: Options):
        if source.language != "javascript" or not source.path.endswith((".js", ".mjs", ".cjs", ".jsx")):
            raise ep.ProtocolError(ep.ErrorCode.VERSION_UNSUPPORTED, "$javascript", "TS/other input kind not supported")
        ts, language = load_language()
        b = Builder(source, budget, JAVASCRIPT_FRONTEND_ID, FRONTEND_VERSION, "javascript-esm-commonjs-jsx")
        budget.begin_file()
        stopped = []
        parser = ts.Parser(language)
        tree = None

        def read(offset, _point):
            try:
                budget.poll()
                return source.data[offset:offset + 4096]
            except Interrupted as error:
                if not stopped:
                    stopped.append(error)
                return b""

        try:
            # The pinned 0.25.2 progress trampoline is unsafe with CPython3.12.
            # Keep the native read API, bounded native slices and forced M polls.
            tree = parse_with_slices(parser, read, budget, stopped)
            if stopped:
                raise stopped[0]
            budget.poll(force=True)
            if tree is None:
                b.issues.append(Issue("PARSE_ERROR", "parse", "Native parser produced no tree", severity="error"))
                return b.finish(state="failed")
            if tree.root_node.has_error:
                self._errors(tree.root_node, b)
                return b.finish(state="failed")
            self._map(tree.root_node, b)
            budget.poll(force=True)
            return b.finish()
        except Interrupted as error:
            if error.reason not in ("walk_depth", "file_deadline"):
                raise
            b.issues.append(Issue("BUDGET_LIMIT", "parse", "JavaScript frontend mapping limit reached"))
            return b.finish(state="partial")
        finally:
            # Never retain native nodes/trees in a SyntaxUnit or a reusable cache.
            tree = None
            parser = None
            budget.file_started = None

    def _errors(self, root, b):
        pending = [(root, 0)]
        while pending:
            node, depth = pending.pop()
            b.budget.poll(depth=depth)
            if node.is_error or node.is_missing:
                if len(b.issues) >= 10_000:
                    raise Interrupted("diagnostics")
                if node.start_byte == node.end_byte:
                    b.issues.append(Issue("PARSE_MISSING", "parse", "Missing JavaScript syntax token",
                                          anchor=node.start_byte, severity="error"))
                else:
                    b.issues.append(Issue("PARSE_ERROR", "parse", "JavaScript ERROR syntax node",
                                          node.start_byte, node.end_byte, severity="error"))
            pending.extend((child, depth + 1) for child in reversed(node.children))

    def _map(self, root, b):
        data = b.source.data
        pending = [(root, b.root, 0, False)]
        function_bindings = {}

        def field(node, name):
            return node.child_by_field_name(name)

        def text(node):
            return data[node.start_byte:node.end_byte].decode("utf-8") if node is not None else ""

        def name(node):
            value = text(node)
            if "\\" in value:
                b.issues.append(Issue("ESCAPED_IDENTIFIER", "index", "Escaped identifier spelling is unresolved",
                                      node.start_byte, node.end_byte))
                return None
            return value or None

        def string(node):
            if node is None or node.type != "string":
                return None
            raw = text(node)
            if len(raw) < 2 or raw[0] not in ("'", '"') or raw[-1] != raw[0] or "\\" in raw:
                return None
            return raw[1:-1]

        def callee(node):
            parts = []
            while node is not None and node.type == "member_expression":
                if field(node, "optional_chain") is not None:
                    return None
                prop = field(node, "property")
                if prop is None or prop.type != "property_identifier":
                    return None
                val = name(prop)
                if val is None:
                    return None
                parts.append(val)
                node = field(node, "object")
            if node is not None and node.type == "identifier":
                head = name(node)
                return (head, *reversed(parts)) if head else None
            return None

        def patterns(node):
            todo = [node] if node is not None else []
            while todo:
                item = todo.pop()
                b.budget.poll()
                if item.type in ("identifier", "shorthand_property_identifier_pattern"):
                    yield item
                elif item.type in ("assignment_pattern", "object_assignment_pattern"):
                    left = field(item, "left")
                    if left is not None:
                        todo.append(left)
                elif item.type == "pair_pattern":
                    value = field(item, "value")
                    if value is not None:
                        todo.append(value)
                elif item.type in ("formal_parameters", "array_pattern", "object_pattern", "rest_pattern"):
                    todo.extend(reversed(item.named_children))

        def bind_pattern(node, scope, role, *, uncertain=False, target_scope=None):
            for ident in patterns(node):
                nm = name(ident)
                if nm:
                    b.bind(nm, scope, role, ident.start_byte, ident.end_byte,
                           uncertain=uncertain, target_scope=target_scope, parameter=role == "parameter")

        def nearest_function(scope):
            while b.scopes[scope].kind not in ("function", "module") and b.scopes[scope].parent is not None:
                scope = b.scopes[scope].parent
            return scope

        def schedule(nodes, scope, depth, guarded=False):
            pending.extend((child, scope, depth, guarded) for child in reversed(list(nodes)) if child is not None)

        def import_statement(node, scope, guarded):
            module = string(field(node, "source"))
            clause = next((x for x in node.named_children if x.type == "import_clause"), None)
            if clause is None:
                sym = b.item("Symbol", module or "<dynamic-import>", scope, node.start_byte, node.end_byte, "import")
                b.imports.append(Import(sym, scope, module, None, None, namespace=True,
                                        dynamic=module is None, source_kind="esm"))
                return
            for child in clause.named_children:
                if child.type == "identifier":
                    imported = "default"
                    ident = child
                    namespace = False
                    pairs = [(ident, imported, namespace)]
                elif child.type == "namespace_import":
                    pairs = [(x, None, True) for x in child.named_children if x.type == "identifier"]
                else:
                    pairs = [(field(x, "alias") or field(x, "name"), text(field(x, "name")), False)
                             for x in child.named_children if x.type == "import_specifier"]
                for ident, imported, namespace in pairs:
                    nm = name(ident) if ident else None
                    if nm:
                        sym = b.bind(nm, scope, "import", ident.start_byte, ident.end_byte, uncertain=guarded)
                        b.imports.append(Import(sym, scope, module, imported, nm, namespace=namespace,
                                                dynamic=module is None, source_kind="esm"))

        def exports(node, guarded):
            src = string(field(node, "source"))
            if src is not None:
                site = b.item("Symbol", src, b.root, node.start_byte, node.end_byte, "reexport")
                b.imports.append(Import(site, b.root, src, None, None, namespace=True, source_kind="esm"))
            decl = field(node, "declaration")
            default = any(c.type == "default" for c in node.children)
            if decl is not None:
                nm = field(decl, "name")
                if nm is not None and nm.type == "identifier":
                    local = name(nm)
                    if local:
                        b.exports.append(Export("default" if default else local, local, uncertain=guarded))
                elif decl.type in ("lexical_declaration", "variable_declaration"):
                    for dec in decl.named_children:
                        for ident in patterns(field(dec, "name")):
                            nm = name(ident)
                            if nm:
                                b.exports.append(Export(nm, nm, uncertain=guarded))
            for child in node.named_children:
                if child.type == "export_clause":
                    for item in child.named_children:
                        nm = text(field(item, "name"))
                        alias = text(field(item, "alias")) or nm
                        if nm:
                            b.exports.append(Export(alias, nm if src is None else None, src,
                                                    nm if src else None, guarded))
            value = field(node, "value")
            if default and value is not None and value.type == "identifier":
                b.exports.append(Export("default", name(value), uncertain=guarded))
            elif default and value is not None:
                b.exports.append(Export("default", None, uncertain=True))
            if src is not None and not any(c.type == "export_clause" for c in node.named_children):
                b.exports.append(Export("*", None, src, "*", True))

        def commonjs_export(left, value, guarded):
            parts = callee(left)
            exported = None
            if parts and len(parts) == 2 and parts[0] == "exports":
                exported = parts[1]
            elif parts and parts[:2] == ("module", "exports"):
                exported = "default" if len(parts) == 2 else (parts[2] if len(parts) == 3 else None)
            if exported is None:
                return
            if value is not None and value.type == "identifier":
                b.exports.append(Export(exported, name(value), uncertain=guarded))
            elif value is not None and value.type == "object" and exported == "default":
                for prop in value.named_children:
                    if prop.type == "shorthand_property_identifier":
                        nm = name(prop)
                        b.exports.append(Export(nm or "*", nm, uncertain=guarded))
                    elif prop.type == "pair" and field(prop, "value").type == "identifier":
                        key = field(prop, "key")
                        nm = string(key) if key.type == "string" else name(key)
                        b.exports.append(Export(nm or "*", name(field(prop, "value")), uncertain=guarded))
                    else:
                        b.exports.append(Export("*", None, uncertain=True))
            else:
                b.exports.append(Export(exported, None, uncertain=True))

        while pending:
            node, scope, depth, guarded = pending.pop()
            b.budget.poll(depth=depth)
            kind = node.type
            if kind in _FUNCTIONS:
                inner = b.scope(scope, "function", node.start_byte, node.end_byte)
                nm_node = field(node, "name")
                nm = name(nm_node) if nm_node is not None and nm_node.type in ("identifier", "property_identifier") else None
                if nm:
                    where = scope if kind.endswith("_declaration") or kind == "method_definition" else inner
                    b.bind(nm, where, "method" if kind == "method_definition" else "function",
                           nm_node.start_byte, nm_node.end_byte, target_scope=inner,
                           uncertain=guarded or kind == "method_definition")
                for ident, target_scope, uncertain in function_bindings.get(node.id, ()):
                    bind_pattern(ident, target_scope, "function", target_scope=inner, uncertain=uncertain)
                params = field(node, "parameters") or field(node, "parameter")
                bind_pattern(params, inner, "parameter")
                body = field(node, "body")
                schedule(body.named_children if body is not None and body.type == "statement_block" else [body],
                         inner, depth + 1)
                schedule([params], inner, depth + 1)
                continue
            if kind in ("class_declaration", "class"):
                inner = b.scope(scope, "class", node.start_byte, node.end_byte)
                nm_node = field(node, "name")
                if nm_node is not None:
                    nm = name(nm_node)
                    if nm:
                        b.bind(nm, scope if kind == "class_declaration" else inner, "class",
                               nm_node.start_byte, nm_node.end_byte, target_scope=inner, uncertain=guarded)
                body = field(node, "body")
                schedule(body.named_children if body else [], inner, depth + 1, guarded)
                schedule([c for c in node.named_children if c != body and c != nm_node], scope, depth + 1, guarded)
                continue
            if kind in ("statement_block", "object", "for_statement", "for_in_statement", "catch_clause", "with_statement"):
                inner = b.scope(scope, "object" if kind == "object" else "block", node.start_byte, node.end_byte)
                if kind == "with_statement":
                    b.taint(scope)
                    b.issues.append(Issue("DYNAMIC_SCOPE", "index", "With-scope names are unresolved", node.start_byte, node.end_byte))
                if kind == "catch_clause":
                    bind_pattern(field(node, "parameter"), inner, "exception", uncertain=True)
                schedule(node.named_children, inner, depth + 1, guarded or kind in ("for_statement", "for_in_statement", "with_statement"))
                continue
            if kind == "import_statement":
                import_statement(node, scope, guarded)
                continue
            if kind == "export_statement":
                exports(node, guarded)
            if kind == "variable_declarator":
                target, value = field(node, "name"), field(node, "value")
                parent_kind = node.parent.type if node.parent is not None else ""
                target_scope = nearest_function(scope) if parent_kind == "variable_declaration" else scope
                is_require = value is not None and value.type == "call_expression" and callee(field(value, "function")) == ("require",)
                if value is not None and value.type in _FUNCTIONS and target is not None and target.type == "identifier":
                    function_bindings[value.id] = [(target, target_scope, guarded)]
                elif not (is_require and target is not None and target.type == "identifier"):
                    bind_pattern(target, target_scope, "variable", uncertain=True)
                if is_require:
                    args = field(value, "arguments")
                    arguments = args.named_children if args else []
                    module = string(arguments[0]) if len(arguments) == 1 else None
                    if target is not None and target.type == "identifier":
                        nm = name(target)
                        if nm:
                            sym = b.bind(nm, target_scope, "import", target.start_byte, target.end_byte, uncertain=guarded)
                            b.imports.append(Import(sym, target_scope, module, None, nm, namespace=True,
                                                    dynamic=module is None, source_kind="require"))
                schedule([value], scope, depth + 1, guarded)
                continue
            if kind in ("assignment_expression", "augmented_assignment_expression"):
                left, value = field(node, "left"), field(node, "right")
                if left is not None and left.type in ("identifier", "array_pattern", "object_pattern"):
                    bind_pattern(left, scope, "write", uncertain=True)
                commonjs_export(left, value, guarded)
            if kind == "update_expression":
                bind_pattern(field(node, "argument"), scope, "write", uncertain=True)
            if kind in ("call_expression", "new_expression"):
                func = field(node, "function") if kind == "call_expression" else field(node, "constructor")
                target = callee(func)
                sym = b.call(scope, node.start_byte, node.end_byte, target)
                if target == ("eval",):
                    b.taint(scope)
                if func is not None and func.type == "import":
                    args = field(node, "arguments")
                    arguments = args.named_children if args else []
                    module = string(arguments[0]) if len(arguments) == 1 else None
                    b.imports.append(Import(sym, scope, module, None, None, dynamic=True, source_kind="dynamic"))
                if target == ("require",) and not (node.parent is not None and node.parent.type == "variable_declarator"):
                    args = field(node, "arguments")
                    arguments = args.named_children if args else []
                    module = string(arguments[0]) if len(arguments) == 1 else None
                    b.imports.append(Import(sym, scope, module, None, None, namespace=True,
                                            dynamic=module is None, source_kind="require"))
            if kind == "return_statement":
                b.item("Return", None, scope, node.start_byte, node.end_byte, "return")
            if kind in ("string", "number", "true", "false", "null", "regex", "template_string"):
                b.item("Literal", None, scope, node.start_byte, node.end_byte, "literal")
            conditional = guarded or kind in ("if_statement", "switch_case", "while_statement", "do_statement", "ternary_expression", "try_statement")
            schedule(node.named_children, scope, depth + 1, conditional)
