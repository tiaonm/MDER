"""使用真实源码准备器和私有IR构造轻量用例；不替代解析器/原生/公共准入。"""
from dataclasses import replace
from hashlib import sha256
from uuid import UUID, NAMESPACE_URL, uuid5

from security_engine.source import prepare_owned
from security_engine.semantics.ir import (
    Expr, Statement, Function, Parameter, SemanticUnit, Program, Origin, ImportSpec, ExportSpec,
)
from security_engine.semantics.limits import Budget
from security_engine.rules.catalog import Catalogue
from security_engine.rules.bindings import ModelBindings


class Unit:
    def __init__(self, path, language="python"):
        self.path, self.language, self.serial = path, language, 0
        raw = ("# original development IR material: " + path + "\n").encode()
        binding = {k: str(UUID(int=i + 1)) for i, k in enumerate(("workspace_id", "project_id", "snapshot_id"))}
        ref = {"schema": "se.content_ref/1", "protocol_version": "1.0.0-rc1", **binding,
               "content_id": str(uuid5(NAMESPACE_URL, path)), "bytes": len(raw), "sha256": sha256(raw).hexdigest()}
        self.source = prepare_owned({**binding, "files": [{"path": path, "language_hint": language, "content_ref": ref}]}, path, raw)
        self.origin = Origin("file", path, self.source.sha256)
        self.module = path + ":module"
        self.body, self.functions, self.imports, self.exports = [], [], [], []

    def identity(self, kind):
        self.serial += 1
        return self.path + ":" + kind + ":" + str(self.serial)

    def x(self, kind, *args, name="", atom=None, labels=()):
        return Expr(self.identity("x"), kind, self.origin, tuple(args), name, atom, tuple(labels))

    def name(self, name): return self.x("name", name=name)
    def literal(self, value): return self.x("literal", atom=("str", value))
    def member(self, owner, name): return self.x("field", owner, name=name)
    def call(self, callee, *args, labels=()): return self.x("call", callee, *args, labels=labels or ("",) * len(args))
    def obj(self, **values): return self.x("object", *(p for k, v in values.items() for p in (self.literal(k), v)))

    def stmt(self, kind, exprs=(), targets=(), **kwargs):
        return Statement(self.identity("s"), kind, self.origin, tuple(exprs), tuple(targets), **kwargs)

    def define(self, name, parameters=(), body=(), *, defaults=None):
        fid = self.path + ":function:" + name
        params = tuple(Parameter(p, "positional", self.origin, (defaults or {}).get(p)) for p in parameters)
        fn = Function(fid, self.path, name, self.language, self.module, self.origin, params, tuple(body))
        self.functions.append(fn)
        self.body.append(self.stmt("function", targets=(self.name(name),), name=fid))
        return fn

    def assign(self, name, value):
        row = self.stmt("declare" if self.language == "javascript" else "assign", (value,), (self.name(name),), labels=("const",) if self.language == "javascript" else ())
        self.body.append(row)
        return row

    def write(self, target, value):
        row = self.stmt("eval", (self.x("assign_expr", target, value),))
        self.body.append(row)
        return row

    def import_(self, local, module, imported=None, *, namespace=False, level=0):
        self.imports.append(ImportSpec(local, module, imported, namespace, level, self.origin))
        self.body.append(self.stmt("import", name=local, labels=(str(len(self.imports) - 1),)))

    def finish(self, state="complete"):
        module = Function(self.module, self.path, "<module>", self.language, None, self.origin, (), tuple(self.body), "module")
        return SemanticUnit(self.source, self.module, (module, *self.functions), tuple(self.imports), tuple(self.exports), (), state, "development-private-ir/1")


def program(*units): return Program(tuple(u.finish() if isinstance(u, Unit) else u for u in units))
def bindings(*units, catalogue=None):
    return ModelBindings(program(*units), catalogue or Catalogue((), (), "a" * 64, "b" * 64), Budget())
