"""Future test-only author fixtures. No import-time I/O, parsing or authority."""

from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path

import engine_protocol as ep
from security_engine.source import prepare_owned
from security_engine.semantics.ir import Program, SourcePermit
from security_engine.semantics.limits import Budget
from security_engine.semantics.bindings import Resolver
from security_engine.semantics.cfg import build
from security_engine.semantics.summaries import Engine
from security_engine.semantics.models import Registry


def material(name):
    # Explicit future test invocation only; these are approved local benign fixtures.
    root = Path(__file__).parent / "fixtures"
    index = json.loads((root / "semantic_fixture_index.json").read_bytes())
    row = next(x for x in index["files"] if x["path"] == name)
    raw = (root / name).read_bytes()
    if len(raw) != row["bytes"] or sha256(raw).hexdigest() != row["sha256"]:
        raise AssertionError("authored material byte identity differs")
    return json.loads(raw)


def cases(scenario):
    return tuple(c for c in material("semantic_cases.json")["cases"] if c["scenario"] == scenario)


def expected(scenario):
    return material("semantic_expectations.json")["expectations"][scenario]


def source_units(case, *, workspace="w.semantic.fixture", snapshot="s.semantic.fixture"):
    """Synthetic in-memory M-admitted bytes, not an index Job or real authorization."""
    binding = {"workspace_id": workspace, "project_id": "p.semantic.fixture", "snapshot_id": snapshot}
    files, raw_files = [], {}
    for i, item in enumerate(case["files"]):
        raw = item["text"].encode("utf-8")
        ref = {"schema": "se.content_ref/1", "protocol_version": "1.0.0-rc1", **binding,
               "content_id": "c.semantic." + str(i), "bytes": len(raw), "sha256": sha256(raw).hexdigest()}
        files.append({"path": item["path"], "language_hint": case["language"], "content_ref": ref})
        raw_files[item["path"]] = raw
    # This narrow record is only an argument to B1 source_bytes/prepare_source;
    # it is NOT presented as a valid AnalysisManifest, Job, grant or result.
    source_table = {**binding, "files": files}
    units = tuple(prepare_owned(source_table, p, raw) for p, raw in sorted(raw_files.items()))
    permit = SourcePermit(tuple(sorted(binding.items())),
                          frozenset((s.path, s.sha256, s.language) for s in units), "test-only-m-memory/1")
    return units, permit


@dataclass
class Session:
    program: Program
    permit: SourcePermit
    budget: Budget
    resolver: Resolver

    def function(self, name="chosen"):
        matches = [f for f in self.program.functions if f.name == name]
        if len(matches) != 1:
            raise AssertionError("fixture function must be unique: " + name)
        return matches[0]

    def cfg(self, name="chosen"):
        return build(self.function(name), self.resolver, self.budget)

    def engine(self, registry=None):
        return Engine(self.program, self.permit, self.budget, registry or Registry())


def lower_case(case, *, budget=None, workspace="w.semantic.fixture", snapshot="s.semantic.fixture"):
    from security_engine.semantics.lowering.python import lower as python_lower
    from security_engine.semantics.lowering.javascript import lower as js_lower
    sources, permit = source_units(case, workspace=workspace, snapshot=snapshot)
    budget = budget or Budget()
    lower = python_lower if case["language"] == "python" else js_lower
    program = Program(tuple(lower(s, permit, budget) for s in sources))
    return Session(program, permit, budget, Resolver(program, budget))


def selected(scenario, suffix=None):
    return tuple(c for c in cases(scenario) if suffix is None or c["id"].endswith(suffix))


def analyze_case(case):
    session = lower_case(case)
    engine = session.engine()
    result = engine.run()
    return session, engine, result


def root_result(session, engine, name="chosen"):
    fid = session.function(name).id
    matches = [r for (f, key), r in engine.results.items() if f == fid and len(key) == 1]
    if len(matches) != 1:
        raise AssertionError("expected exactly one open-entry function context")
    return matches[0]


def constants(value):
    return None if value.constants is None else {atom.value for atom in value.constants}


def sources(value):
    # Display source identities only; this helper does not compute an oracle.
    return {s.rsplit(":", 1)[-1] if s.startswith("param:") else s for s in value.sources}


def statements(function):
    pending = list(reversed(function.body))
    while pending:
        stmt = pending.pop()
        yield stmt
        pending.extend(reversed((*stmt.body, *stmt.alternate, *stmt.cleanup,
                                 *(x for h in stmt.handlers for x in h.body))))


def expressions(function):
    pending = [x for s in statements(function) for x in (*s.expressions, *s.targets)]
    while pending:
        expr = pending.pop()
        yield expr
        pending.extend(reversed(expr.args))
