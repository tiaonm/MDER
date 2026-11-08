# 固定Tree-sitter CST到私有语义IR，不执行JS、不回退正则；具名原生超时切片修订单独保存，不改旧入口。
"""Pinned Tree-sitter CST -> private IR. No JS interpreter, regex or fake-tree path."""

from .common import Builder, require_source
from ..ir import Function, Parameter, Handler, ImportSpec, ExportSpec, SemanticError
from ..limits import BudgetStop


NATIVE_REPAIR_VERSION = "semantic-js-native/0.1.0-rc1"


# 同一原生parser按短超时切片继续，不重置文件时钟或源账；仅确切超时形态允许续接，其他错误上抛。
def parse_native_with_slices(parser, read, budget, interrupted):
    """Resume one native parser, retaining the original cancellation/file budget.

    The pinned 0.25.2 progress trampoline can crash this CPython3.12 runtime.
    Native timeout slices return control to a forced Python budget poll without
    that callback; they do not restart the parser, file clock or source account.
    """
    slice_us = min(25_000, budget.bounds.poll_ms * 1000, budget.bounds.file_ms * 1000)
    parser.timeout_micros = slice_us
    maximum = (budget.bounds.file_ms * 1000 + slice_us - 1) // slice_us + 2
    for _ in range(maximum):
        budget.poll(force=True)
        if interrupted:
            raise interrupted[0]
        begin = budget.clock()
        try:
            tree = parser.parse(read, encoding="utf8")
        except ValueError as error:
            if interrupted:
                raise interrupted[0]
            budget.poll(force=True)
            elapsed_us = (budget.clock() - begin) * 1_000_000
            if error.args != ("Parsing failed",) or elapsed_us < slice_us * 0.8:
                raise
            continue  # The same native parser retains its continuation state.
        if interrupted:
            raise interrupted[0]
        budget.poll(force=True)
        return tree
    raise BudgetStop("parse_lower_deadline")

FUNCTIONS = frozenset(("function_declaration", "function_expression", "generator_function_declaration",
                       "generator_function", "arrow_function", "method_definition"))


# 只解有限明确的字面转义；未知转义、代理字符或畸形文本返回None，不调用eval。
def decoded_string(raw):
    """Finite literal decoder, not eval. Unknown escapes do not become exact values."""
    if len(raw) < 2 or raw[0] not in ("'", '"') or raw[-1] != raw[0]:
        return None
    result, i = [], 1
    escapes = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v",
               "\\": "\\", "'": "'", '"': '"', "0": "\0"}
    while i < len(raw) - 1:
        char = raw[i]
        i += 1
        if char != "\\":
            result.append(char)
            continue
        if i >= len(raw) - 1:
            return None
        char, i = raw[i], i + 1
        if char in escapes:
            result.append(escapes[char])
        elif char in ("u", "x"):
            n = 4 if char == "u" else 2
            piece = raw[i:i + n]
            if len(piece) != n or any(c not in "0123456789abcdefABCDEF" for c in piece):
                return None
            value = int(piece, 16)
            if 0xD800 <= value <= 0xDFFF:
                return None
            result.append(chr(value))
            i += n
        elif char == "\n":
            continue
        else:
            return None
    return "".join(result)


class JavaScriptLowerer:
    def __init__(self, builder):
        self.b = builder

    @staticmethod
    def field(node, name):
        return node.child_by_field_name(name) if node is not None else None

    def text(self, node):
        return self.b.source.data[node.start_byte:node.end_byte].decode("utf-8") if node is not None else ""

    def loc(self, node):
        return self.b.origin(node.start_byte, node.end_byte) if node is not None else self.b.origin()

    # 标识符转义或长度超限留未解决名称及诊断，不把未知拼写规范化成确定绑定。
    def ident(self, node):
        name = self.text(node)
        if not name or "\\" in name or len(name) > 512:
            self.b.issue("identifier_spelling_unknown", self.loc(node))
            return "<unresolved>"
        return name

    # 按真实CST建立调用／可选链／赋值／容器等语义；复杂对象、模板转换和挂起保留缺口。
    def expr(self, node, depth=0):
        b, f = self.b, self.field
        b.budget.poll(depth=depth)
        if node is None:
            return b.expr("literal", b.origin(), atom=("undefined", None))
        kind, o = node.type, self.loc(node)
        sub = lambda x: self.expr(x, depth + 1)
        if kind in ("identifier", "shorthand_property_identifier", "shorthand_property_identifier_pattern"):
            return b.expr("name", o, name=self.ident(node))
        if kind in ("true", "false", "null", "undefined"):
            atom = ("bool", kind == "true") if kind in ("true", "false") else (kind, None)
            return b.expr("literal", o, atom=atom)
        if kind == "number":
            raw = self.text(node).replace("_", "")
            try:
                value = int(raw, 0) if raw.startswith(("0x", "0X", "0b", "0B", "0o", "0O")) else (
                    float(raw) if any(x in raw for x in ".eE") else int(raw, 10))
                if (raw.endswith("n") or len(raw) > 256 or value != value or
                        value in (float("inf"), -float("inf")) or abs(value) > 9007199254740991):
                    raise ValueError()
                return b.expr("literal", o, atom=("int" if type(value) is int else "float", value))
            except (ValueError, OverflowError):
                b.issue("numeric_literal_unknown", o)
                return b.expr("unknown", o, name="numeric_literal_unknown")
        if kind == "string":
            value = decoded_string(self.text(node))
            if value is not None and len(value) <= 4096:
                return b.expr("literal", o, atom=("str", value))
            b.issue("string_literal_unknown", o)
            return b.expr("unknown", o, name="string_literal_unknown")
        if kind == "parenthesized_expression":
            return sub(node.named_children[0]) if len(node.named_children) == 1 else b.expr("opaque", o, name=kind)
        if kind in ("member_expression", "subscript_expression"):
            obj = f(node, "object")
            prop = f(node, "property") if kind == "member_expression" else f(node, "index")
            optional = f(node, "optional_chain") is not None
            name = self.ident(prop) if prop is not None and prop.type == "property_identifier" else ""
            return b.expr("optional_field" if optional else "field", o,
                          (sub(obj),) if name else (sub(obj), sub(prop)), name=name)
        if kind in ("call_expression", "new_expression"):
            callee = f(node, "function") if kind == "call_expression" else f(node, "constructor")
            args = f(node, "arguments")
            values, labels = [sub(callee)], []
            for arg in args.named_children if args is not None else ():
                labels.append("*" if arg.type == "spread_element" else "")
                values.append(sub(arg.named_children[0] if arg.type == "spread_element" else arg))
            optional = f(node, "optional_chain") is not None or (callee is not None and f(callee, "optional_chain") is not None)
            return b.expr("construct" if kind == "new_expression" else "optional_call" if optional else "call",
                          o, values, labels=labels)
        if kind == "binary_expression":
            left, right = f(node, "left"), f(node, "right")
            op = self.text(f(node, "operator"))
            if not op and left is not None and right is not None:
                op = b.source.data[left.end_byte:right.start_byte].decode("utf-8").strip()
            return b.expr("logical" if op in ("&&", "||", "??") else "binary", o,
                          (sub(left), sub(right)), name=op)
        if kind in ("unary_expression", "update_expression"):
            arg = f(node, "argument")
            op = self.text(f(node, "operator"))
            if not op and arg is not None:
                op = (self.text(node)[:arg.start_byte - node.start_byte] or
                      self.text(node)[arg.end_byte - node.start_byte:]).strip()
            postfix = arg is not None and node.start_byte == arg.start_byte
            return b.expr("update" if kind == "update_expression" else "unary", o, (sub(arg),),
                          name=op, labels=("postfix",) if kind == "update_expression" and postfix else ())
        if kind == "ternary_expression":
            return b.expr("conditional", o, (sub(f(node, "condition")), sub(f(node, "consequence")), sub(f(node, "alternative"))))
        if kind in ("assignment_expression", "augmented_assignment_expression"):
            left, right = f(node, "left"), f(node, "right")
            op = self.text(f(node, "operator"))
            return b.expr("assign_expr" if kind == "assignment_expression" else "augment_expr", o,
                          (sub(left), sub(right)), name=op)
        if kind in ("array", "array_pattern", "formal_parameters"):
            return b.expr("array", o, tuple(sub(c) for c in node.named_children))
        if kind in ("object", "object_pattern"):
            values, labels = [], []
            for child in node.named_children:
                if child.type in ("pair", "pair_pattern"):
                    key, val = f(child, "key"), f(child, "value")
                    if key is not None and key.type in ("property_identifier", "identifier"):
                        key_expr = b.expr("literal", self.loc(key), atom=("str", self.text(key)))
                    else:
                        key_expr = sub(key)
                    values.extend((key_expr, sub(val)))
                    labels.append("pair")
                elif child.type in ("shorthand_property_identifier", "shorthand_property_identifier_pattern"):
                    values.extend((b.expr("literal", self.loc(child), atom=("str", self.ident(child))), sub(child)))
                    labels.append("pair")
                else:
                    b.issue("object_accessor_or_spread_unknown", self.loc(child))
                    values.extend((b.expr("unknown", self.loc(child), name="dynamic_field"), sub(child)))
                    labels.append("opaque")
            return b.expr("object", o, values, labels=labels)
        if kind in ("assignment_pattern", "object_assignment_pattern"):
            return b.expr("default_pattern", o, (sub(f(node, "left")), sub(f(node, "right"))))
        if kind in FUNCTIONS:
            return b.expr("function", o, name=self.function(node, depth + 1))
        if kind in ("await_expression", "yield_expression"):
            b.issue("suspension_semantics_partial", o)
            return b.expr("await" if kind == "await_expression" else "yield", o,
                          tuple(sub(c) for c in node.named_children))
        if kind == "template_string":
            b.issue("template_conversion_unknown", o)
            return b.expr("format", o, tuple(sub(c.named_children[0]) for c in node.named_children
                                            if c.type == "template_substitution" and c.named_children))
        if kind in ("sequence_expression",):
            return b.expr("sequence", o, tuple(sub(c) for c in node.named_children))
        if kind in ("rest_pattern", "spread_element"):
            return b.expr("spread", o, tuple(sub(c) for c in node.named_children))
        b.issue("expression_unsupported", o, kind)
        return b.expr("opaque", o, tuple(sub(c) for c in node.named_children), name=kind)

    # 只接受支持的形参形态，复杂模式保留占位诊断；单表达式箭头体显式转return。
    def function(self, node, depth):
        b, f = self.b, self.field
        parent, o = b.current, self.loc(node)
        name = self.text(f(node, "name")) or "<anonymous>"
        fid = b.function_id(name, o)
        params_node = f(node, "parameters") or f(node, "parameter")
        params = []
        nodes = params_node.named_children if params_node is not None and params_node.type == "formal_parameters" else (
            (params_node,) if params_node is not None else ())
        for arg in nodes:
            value = self.expr(arg, depth + 1)
            if value.kind == "name":
                params.append(Parameter(value.name, "positional", value.origin))
            elif value.kind == "default_pattern" and value.args[0].kind == "name":
                params.append(Parameter(value.args[0].name, "positional", value.origin, value.args[1]))
            elif value.kind == "spread" and value.args and value.args[0].kind == "name":
                params.append(Parameter(value.args[0].name, "rest", value.origin))
            else:
                b.issue("parameter_pattern_unknown", self.loc(arg))
                params.append(Parameter("<pattern-" + str(len(params)) + ">", "pattern", self.loc(arg)))
        b.current = fid
        try:
            suite = f(node, "body")
            if suite is None:
                body = ()
            elif suite.type == "statement_block":
                body = self.body(suite.named_children, depth + 1)
            else:
                body = (b.stmt("return", self.loc(suite), (self.expr(suite, depth + 1),)),)
            async_ = any(c.type == "async" for c in node.children)
            generator = "generator" in node.type or any(c.type == "*" for c in node.children)
            kind = "async_generator" if async_ and generator else "async" if async_ else "generator" if generator else "function"
            b.functions.append(Function(fid, b.source.path, name, "javascript", parent, o, tuple(params), body, kind))
        finally:
            b.current = parent
        return fid

    def body(self, nodes, depth=0):
        result = []
        for node in nodes:
            result.extend(self.stmt(node, depth + 1))
        return tuple(result)

    # 保留var/let/const、标签、switch贯穿及try/finally结构；副作用导入、动态with与类创建不当纯操作。
    def stmt(self, node, depth=0):
        b, f = self.b, self.field
        b.budget.poll(depth=depth)
        kind, o = node.type, self.loc(node)
        expr = lambda n: self.expr(n, depth + 1)
        suite = lambda n: (b.stmt("block", self.loc(n), body=self.body(n.named_children, depth + 1)),) if n is not None and n.type == "statement_block" else (
            self.stmt(n, depth + 1) if n is not None else ())
        if kind in ("comment", "empty_statement"):
            return ()
        if kind == "program":
            return self.body(node.named_children, depth + 1)
        if kind == "statement_block":
            return (b.stmt("block", o, body=self.body(node.named_children, depth + 1)),)
        if kind in ("function_declaration", "generator_function_declaration"):
            fid = self.function(node, depth + 1)
            name = self.ident(f(node, "name"))
            return (b.stmt("function", o, targets=(b.expr("name", self.loc(f(node, "name")), name=name),), name=fid,
                           labels=("hoisted",)),)
        if kind in ("lexical_declaration", "variable_declaration"):
            declaration = self.text(f(node, "kind")) or ("var" if kind == "variable_declaration" else self.text(node).split()[0])
            rows = []
            for dec in node.named_children:
                if dec.type != "variable_declarator":
                    continue
                target, value = f(dec, "name"), f(dec, "value")
                ex = expr(value) if value is not None else b.expr("literal", self.loc(dec), atom=("undefined", None))
                rows.append(b.stmt("declare", self.loc(dec), (ex,), (expr(target),), labels=(declaration,)))
                if value is not None and value.type == "call_expression" and self.text(f(value, "function")) == "require":
                    args = f(value, "arguments")
                    mod = decoded_string(self.text(args.named_children[0])) if args is not None and len(args.named_children) == 1 else None
                    if target is not None and target.type == "identifier":
                        b.imports.append(ImportSpec(self.ident(target), mod, None, True, 0, o))
            return tuple(rows)
        if kind == "expression_statement":
            return (b.stmt("eval", o, tuple(expr(c) for c in node.named_children)),)
        if kind in ("return_statement", "throw_statement"):
            args = tuple(expr(c) for c in node.named_children)
            if not args:
                args = (b.expr("literal", o, atom=("undefined", None)),)
            return (b.stmt("return" if kind == "return_statement" else "throw", o, args),)
        if kind == "if_statement":
            return (b.stmt("if", o, (expr(f(node, "condition")),), body=suite(f(node, "consequence")),
                           alternate=suite(f(node, "alternative"))),)
        if kind in ("while_statement", "do_statement"):
            return (b.stmt("do" if kind == "do_statement" else "while", o,
                           (expr(f(node, "condition")),), body=suite(f(node, "body"))),)
        if kind == "for_statement":
            init, condition, update = f(node, "initializer"), f(node, "condition"), f(node, "increment")
            prefix = self.stmt(init, depth + 1) if init is not None and init.type in ("lexical_declaration", "variable_declaration") else (
                (b.stmt("eval", self.loc(init), (expr(init),)),) if init is not None else ())
            cond = expr(condition) if condition is not None else b.expr("literal", o, atom=("bool", True))
            step = expr(update) if update is not None else b.expr("literal", o, atom=("undefined", None))
            return (b.stmt("for", o, (cond, step), body=suite(f(node, "body")), alternate=prefix),)
        if kind == "for_in_statement":
            target = f(node, "left")
            if target is not None and target.type in ("lexical_declaration", "variable_declaration"):
                dec = next((x for x in target.named_children if x.type == "variable_declarator"), None)
                target = f(dec, "name")
            b.issue("iteration_protocol_unknown", o)
            return (b.stmt("for_each", o, (expr(f(node, "right")),), (expr(target),), suite(f(node, "body")),
                           labels=("javascript_iteration",)),)
        if kind in ("break_statement", "continue_statement"):
            label = f(node, "label")
            return (b.stmt("break" if kind == "break_statement" else "continue", o,
                           name=self.text(label)),)
        if kind == "labeled_statement":
            return (b.stmt("label", o, body=suite(f(node, "body")), name=self.text(f(node, "label"))),)
        if kind == "switch_statement":
            clauses = f(node, "body")
            handlers = []
            for case in clauses.named_children if clauses is not None else ():
                val = f(case, "value")
                children = [c for c in case.named_children if c != val]
                handlers.append(Handler(self.loc(case), self.body(children, depth + 1),
                                        test=expr(val) if val is not None else None, catch_all=case.type == "switch_default"))
            return (b.stmt("switch", o, (expr(f(node, "value")),), handlers=handlers),)
        if kind == "try_statement":
            handler, final = f(node, "handler"), f(node, "finalizer")
            handlers = ()
            if handler is not None:
                param = f(handler, "parameter")
                name = self.ident(param) if param is not None and param.type == "identifier" else ""
                if param is not None and not name:
                    b.issue("catch_pattern_unknown", self.loc(param))
                handlers = (Handler(self.loc(handler), suite(f(handler, "body")), name, catch_all=True),)
            return (b.stmt("try", o, body=suite(f(node, "body")),
                           cleanup=suite(f(final, "body")) if final is not None else (), handlers=handlers),)
        if kind == "with_statement":
            b.issue("dynamic_scope_unknown", o)
            return (b.stmt("with", o, (expr(f(node, "object")),), body=suite(f(node, "body"))),)
        if kind == "import_statement":
            module = decoded_string(self.text(f(node, "source")))
            clause = next((c for c in node.named_children if c.type == "import_clause"), None)
            result = []
            if clause is not None:
                for child in clause.named_children:
                    pairs = []
                    if child.type == "identifier":
                        pairs = [(child, "default", False)]
                    elif child.type == "namespace_import":
                        pairs = [(n, None, True) for n in child.named_children if n.type == "identifier"]
                    else:
                        pairs = [(f(n, "alias") or f(n, "name"), self.text(f(n, "name")), False)
                                 for n in child.named_children if n.type == "import_specifier"]
                    for ident, imported, namespace in pairs:
                        local = self.ident(ident)
                        b.imports.append(ImportSpec(local, module, imported, namespace, 0, o))
                        result.append(b.stmt("import", o, name=local, labels=(str(len(b.imports) - 1),)))
            else:
                b.issue("module_initialization_unknown", o)
                result.append(b.stmt("opaque", o, name="side_effect_import"))
            return tuple(result)
        if kind == "export_statement":
            decl, value, src = f(node, "declaration"), f(node, "value"), f(node, "source")
            default = any(c.type == "default" for c in node.children)
            module = decoded_string(self.text(src)) if src is not None else None
            result = self.stmt(decl, depth + 1) if decl is not None else ()
            if decl is not None:
                for row in result:
                    for target in row.targets:
                        if target.kind == "name":
                            b.exports.append(ExportSpec("default" if default else target.name, target.name))
            for clause in node.named_children:
                if clause.type == "export_clause":
                    for spec in clause.named_children:
                        nm, alias = self.text(f(spec, "name")), self.text(f(spec, "alias"))
                        b.exports.append(ExportSpec(alias or nm, nm, module))
            if value is not None:
                if value.type == "identifier":
                    b.exports.append(ExportSpec("default", self.ident(value)))
                return (*result, b.stmt("eval", o, (expr(value),)))
            return result
        if kind in ("class_declaration", "class"):
            b.issue("class_creation_unknown", o)
            name_node = f(node, "name")
            body_node = f(node, "body")
            # Preserve method bodies as separately identified partial functions.
            for child in body_node.named_children if body_node is not None else ():
                if child.type == "method_definition":
                    self.function(child, depth + 1)
            return (b.stmt("class", o, targets=(expr(name_node),) if name_node is not None else (), name="class"),)
        if kind == "debugger_statement":
            return (b.stmt("pass", o),)
        b.issue("statement_unsupported", o, kind)
        return (b.stmt("opaque", o, tuple(expr(c) for c in node.named_children), name=kind),)


# 核当前许可和固定解析器后降级；语法错误记failed，局部预算／内存故障记partial，全局停止上抛。
def lower(source, permit, budget):
    require_source(source, permit, "javascript")
    if not source.path.endswith((".js", ".mjs", ".cjs", ".jsx")):
        raise SemanticError("source_kind_unsupported")
    from ...frontends.javascript import load_language
    ts, language = load_language()
    b = Builder(source, budget, "javascript-esm-commonjs-jsx")
    budget.begin_parse(source)
    tree = None
    parser = ts.Parser(language)
    interrupted = []

    def read(offset, _point):
        try:
            budget.poll()
            return source.data[offset:offset + 4096]
        except BudgetStop as error:
            interrupted.append(error)
            return b""

    try:
        tree = parse_native_with_slices(parser, read, budget, interrupted)
        if interrupted:
            raise interrupted[0]
        budget.poll(force=True)
        if tree is None:
            b.issue("javascript_tree_missing", b.origin())
            return b.finish((), "failed")
        if tree.root_node.has_error:
            pending = [(tree.root_node, 0)]
            while pending:
                node, depth = pending.pop()
                budget.poll(depth=depth)
                if node.is_error or node.is_missing:
                    b.issue("javascript_missing" if node.is_missing else "javascript_parse_error",
                            b.origin(node.start_byte, node.end_byte))
                pending.extend((c, depth + 1) for c in reversed(node.children))
            return b.finish((), "failed")
        return b.finish(JavaScriptLowerer(b).body(tree.root_node.named_children))
    except BudgetStop as error:
        if error.reason in ("cancelled", "job_deadline"):
            raise
        budget.file_started = None
        b.issue(error.reason, b.origin())
        return b.finish((), "partial")
    except (MemoryError, RecursionError):
        budget.file_started = None
        b.issue("parser_or_lowering_resource", b.origin())
        return b.finish((), "partial")
    finally:
        tree = None
        parser = None
        budget.file_started = None
