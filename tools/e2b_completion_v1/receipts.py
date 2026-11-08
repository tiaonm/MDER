"""M-owned materialization, byte identities and staging verification. No implicit I/O."""

from dataclasses import dataclass, replace
from datetime import datetime, timezone, timedelta
from pathlib import Path
from types import MappingProxyType
import hashlib
import json
import os
import time

from .policy import Denied, inside, sha256


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def write_json(path, value):
    path = Path(path)
    with path.open("x", encoding="utf-8", newline="\n") as f:
        json.dump(value, f, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False)
        f.write("\n"); f.flush(); os.fsync(f.fileno())


def _pairs(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise Denied("duplicate metadata field")
        result[k] = v
    return result


def read_json(path, maximum=1048576):
    with Path(path).open("rb") as f:
        raw = f.read(maximum + 1)
    if len(raw) > maximum or raw.startswith(b"\xef\xbb\xbf"):
        raise Denied("metadata bytes outside bound/UTF8 contract")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs,
                      parse_constant=lambda x: (_ for _ in ()).throw(Denied("nonfinite metadata")))


def identity(root, relative):
    path = inside(Path(root) / relative, root)
    raw = path.read_bytes()
    return {"path": path.relative_to(Path(root).resolve()).as_posix(),
            "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def read_ref(root, ref, *, maximum=1048576):
    if type(ref) is not dict or set(ref) != {"path", "bytes", "sha256"}:
        raise Denied("exact nonwire file reference required")
    sha256(ref["sha256"])
    if type(ref["bytes"]) is not int or not 0 <= ref["bytes"] <= maximum:
        raise Denied("file reference exceeds explicit bound")
    path = inside(Path(root) / ref["path"], root)
    with path.open("rb") as f:
        raw = f.read(ref["bytes"] + 1)
    if len(raw) != ref["bytes"] or hashlib.sha256(raw).hexdigest() != ref["sha256"]:
        raise Denied("original file identity differs: " + ref["path"])
    return raw


def compare_members(root, members):
    if len({x["path"] for x in members}) != len(members):
        raise Denied("duplicate input path")
    changed = []
    for row in members:
        try:
            now = identity(root, row["path"])
        except OSError:
            now = None
        if now != row:
            changed.append({"before": row, "after": now})
    return changed


def read_executable_ref(ref, expected_name):
    """Separate approved host executable, never a worker-provided source path."""
    if type(ref) is not dict or set(ref) != {"path", "bytes", "sha256"}:
        raise Denied("exact host executable reference required")
    path = Path(ref["path"])
    if not path.is_absolute() or path.name.casefold() != expected_name.casefold():
        raise Denied("approved absolute executable name required")
    sha256(ref["sha256"])
    if type(ref["bytes"]) is not int or not 1 <= ref["bytes"] <= 134217728:
        raise Denied("executable size bound")
    with path.open("rb") as f:
        raw = f.read(ref["bytes"] + 1)
    if len(raw) != ref["bytes"] or hashlib.sha256(raw).hexdigest() != ref["sha256"]:
        raise Denied("approved host executable identity differs")
    return path.resolve()


def identity_probe_commands(root, executable, specs, templates):
    """Two exact file-entry vectors, frozen source bytes, no arbitrary CLI."""
    if len(specs) != 2 or len(templates) != 2 or len({x["id"] for x in specs}) != 2:
        raise Denied("exact two identity probe specs required")
    expected = {x["id"]: x for x in templates}
    commands = []
    for spec in specs:
        if type(spec) is not dict or set(spec) != {"schema", "id", "source_ref", "argv_template"}:
            raise Denied("closed identity-probe spec required")
        if spec["schema"] != "e2b.identity-probe/1" or spec != expected.get(spec["id"]):
            raise Denied("probe differs from actual frozen inventory")
        read_ref(root, spec["source_ref"], maximum=1048576)
        command = []
        for part in spec["argv_template"]:
            if part == "@python":
                command.append(str(executable))
            elif part == "@source":
                command.append(str(inside(Path(root) / spec["source_ref"]["path"], root)))
            else:
                if type(part) is not str or part.startswith("@"):
                    raise Denied("unknown command template atom")
                command.append(part)
        commands.append(tuple(command))
    return tuple(commands)


@dataclass(frozen=True)
class RunContext:
    root: Path
    run: Path
    phase: str
    spec: MappingProxyType
    budget: MappingProxyType


def load_run(run_path, expected_phase=None):
    run = Path(run_path).resolve()
    plan = read_json(run / "plan.json")
    required = {"schema", "component", "composition", "runtime_authorized", "phase", "root", "run_root",
                "approval", "inputs", "budget_ref", "case_inventory_ref", "profile_ref", "python_executable",
                "tool_binding_sha256", "engine_binding_sha256", "probes", "native", "cases", "source_scope_ref"}
    if type(plan) is not dict or set(plan) != required:
        raise Denied("closed runtime plan required, not author profile")
    if (plan["schema"] != "e2b.acceptance.run/2" or plan["component"] != "e2b-acceptance/0.2.0-rc1"
            or plan["composition"] != "E2B-D75/1" or plan["runtime_authorized"] is not True
            or plan["phase"] not in ("R1", "R2") or expected_phase not in (None, plan["phase"])):
        raise Denied("exact new runtime approval required")
    root = Path(plan["root"]).resolve()
    inside(run, root / "runtime")
    if Path(plan["run_root"]).resolve() != run:
        raise Denied("run root differs")
    for name in ("tool_binding_sha256", "engine_binding_sha256"):
        sha256(plan[name])
    approval = json.loads(read_ref(root, plan["approval"]))
    for name in ("phase", "tool_binding_sha256", "engine_binding_sha256"):
        if approval.get(name) != plan[name]:
            raise Denied("approval binding differs: " + name)
    if (approval.get("schema") != "e2b.acceptance.approval/1"
            or approval.get("decision") != "approve_once" or not approval.get("user_request_text")
            or approval.get("budget_sha256") != plan["budget_ref"]["sha256"]):
        raise Denied("user original/scope missing")
    budget_raw = read_ref(root, plan["budget_ref"])
    if hashlib.sha256(budget_raw).hexdigest() != "675c5c98458378182f7ea7b3240da29270e2dbe049bb45d4830e295546844c87":
        raise Denied("D73 budget revision requires refreeze")
    budget = json.loads(budget_raw)[plan["phase"]]
    read_ref(root, plan["case_inventory_ref"])
    profile = json.loads(read_ref(root, plan["profile_ref"]))
    if profile.get("component") != "e2b-acceptance/0.2.0-rc1" or profile.get("composition") != "E2B-D75/1":
        raise Denied("profile component differs")
    for key, expected in (("wall_seconds", 180), ("memory_bytes", 536870912), ("active_processes", 4),
                          ("native_cumulative_total", 20), ("identity_probes", 2), ("stages", 3)):
        if profile.get("R1", {}).get(key) != expected:
            raise Denied("R1 profile limit differs from D73: " + key)
    read_ref(root, plan["python_executable"], maximum=1048576)
    scope_raw = read_ref(root, plan["source_scope_ref"])
    if approval.get("source_scope_sha256") != plan["source_scope_ref"]["sha256"]:
        raise Denied("approved composition scope differs")
    scopes = json.loads(scope_raw)
    if scopes.get("schema") != "d75-runtime-source-scope/1" or scopes.get("composition") != "E2B-D75/1":
        raise Denied("exact D75 composition scope required")
    required_paths = {x["path"] for x in scopes["fixed_components"] + scopes["files"]}
    if not required_paths.issubset({x["path"] for x in plan["inputs"]}):
        raise Denied("actual E/M/fixed members missing")
    changed = compare_members(root, plan["inputs"])
    if changed:
        raise Denied("frozen runtime input drift: " + repr([x["before"]["path"] for x in changed]))
    by_path = {x["path"]: x for x in plan["inputs"]}
    for owner, field in (("M", "tool_binding_sha256"), ("E", "engine_binding_sha256")):
        rows = sorted((by_path[x["path"]] for x in scopes["files"] if x["owner"] == owner), key=lambda x: x["path"])
        raw = json.dumps(rows, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if hashlib.sha256(raw).hexdigest() != plan[field]:
            raise Denied("actual owner-member binding differs: " + owner)
    if plan["phase"] == "R1":
        if len(plan["probes"]) != 2 or plan["native"] is not None:
            raise Denied("R1 must have exactly two frozen probes and no native environment")
        for probe in plan["probes"]:
            read_ref(root, probe, maximum=65536)
    else:
        native = plan["native"]
        if type(native) is not dict or set(native) != {"docker_ref", "image", "owner", "environment_receipt", "r1_receipt"}:
            raise Denied("actual native receipt/image required")
        if native["r1_receipt"] not in plan["inputs"]:
            raise Denied("R1 original receipt must be in the newly approved input set")
        r1 = json.loads(read_ref(root, native["r1_receipt"], maximum=16777216))
        if (r1.get("phase") != "R1" or r1.get("status") != "passed"
                or r1.get("old_inputs_unchanged") is not True
                or r1.get("composition") != plan["composition"]
                or r1.get("tool_binding_sha256") != plan["tool_binding_sha256"]
                or r1.get("engine_binding_sha256") != plan["engine_binding_sha256"]
                or [x.get("stage") for x in r1.get("stages", ())] != ["R1-I", "R1-E", "R1-M"]
                or not all(x.get("passed") is True for x in r1["stages"])):
            raise Denied("same actual E/M composition R1 has not passed")
        read_executable_ref(native["docker_ref"], "docker.exe")
        sha256(native["image"].removeprefix("sha256:"))
        if profile.get("runtime_ready") is not True or profile.get("native_image_digest") != native["image"]:
            raise Denied("native runtime profile not materialized/accepted; author template is insufficient")
        for key, value in (("user", "10001:10001"), ("network", "none"), ("memory_bytes", 1073741824),
                           ("memory_swap_bytes", 1073741824), ("cpu_cores", 2), ("pids", 64), ("active_containers_max", 1)):
            if profile.get("container", {}).get(key) != value:
                raise Denied("native profile differs from fixed implementation: " + key)
        env = json.loads(read_ref(root, native["environment_receipt"]))
        if (env.get("schema") != "e2b.native-environment/1" or env.get("status") != "passed"
                or env.get("actual_image_digest") != native["image"]
                or env.get("docker_executable_ref") != native["docker_ref"]):
            raise Denied("native environment not accepted")
        # Every referenced prerequisite must itself be frozen in this new approval.
        for gate in ("D66_Adapter32", "D66_H8_S2_ABI", "native_B1_100", "native_E1_80", "SBOM", "notices"):
            ref = env.get(gate)
            if type(ref) is not dict or ref not in plan["inputs"]:
                raise Denied("missing exact native prerequisite: " + gate)
            read_ref(root, ref, maximum=16777216)
        if plan["probes"]:
            raise Denied("R2 probe calls are inside the named Linux method, not host probes")
    return RunContext(root, run, plan["phase"], MappingProxyType(plan), MappingProxyType(budget))


def save_before(ctx):
    write_json(ctx.run / "before-inputs.json", {"members": ctx.spec["inputs"], "at": utc()})


def save_after(ctx):
    changes = compare_members(ctx.root, ctx.spec["inputs"])
    if ctx.phase == "R2":
        try:
            read_executable_ref(ctx.spec["native"]["docker_ref"], "docker.exe")
        except (OSError, Denied) as error:
            changes.append({"host_executable_changed_or_unavailable": str(error)})
    write_json(ctx.run / "after-inputs.json", {"changed": changes, "at": utc()})
    return not changes


class OwnedArtifacts:
    def __init__(self, root, binding=None, producer=None):
        self.root = Path(root).resolve()
        self.members = {}
        self.references = {}
        self.total = 0
        self.binding, self.producer = binding, producer

    def create(self, reference, raw):
        import engine_protocol.semantic_revision2 as ep
        if type(reference) is not ep.SemanticRecord:
            raise Denied("typed artifact reference required")
        rec = ep.validate("se.semantic_artifact_ref/1", reference.as_dict())
        body = rec.as_dict()
        if self.binding is None or body["binding"] != self.binding or body["producer"] != self.producer:
            raise Denied("artifact scope/producer differs from M launch")
        ep.verify_ref_bytes(ep.wrap_ref(rec), raw)
        self.write(body["relative_path"], raw)
        self.references[body["relative_path"]] = rec

    def write(self, relative, data):
        if type(relative) is not str or type(data) is not bytes:
            raise Denied("artifact path/bytes required")
        import engine_protocol as b1
        b1.validate_path(relative)
        path = inside(self.root / relative, self.root)
        if relative in self.members or self.total + len(data) > 536870912 or len(self.members) >= 4096:
            raise Denied("artifact reservation exceeds bound/duplicate")
        # Reserve before any write, never refund after a partial write.
        self.total += len(data)
        self.members[relative] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as f:
            f.write(data); f.flush(); os.fsync(f.fileno())
        return relative

    __call__ = write


def _record(root, ref, schema=None):
    import engine_protocol.semantic_revision2 as ep
    raw = read_ref(root, ref)
    value = json.loads(raw)
    return ep.decode(schema or value["schema"], raw)


def make_bridge_inputs(bootstrap, approved_root, output, *, case):
    """Only a bootstrap SHA approved by the host may reach this explicit factory."""
    import engine_protocol as b1
    import engine_protocol.semantic_revision2 as ep
    from security_engine.semantics.bridge_types import BridgeInputs, AdmissionMaterial
    from dataclasses import fields
    expected = {"material", "source_entries", "reader", "context_provider", "expected_implementation_sha256",
                "producer", "sink", "event_sink", "cancel_reader", "now_utc", "monotonic", "stream_id"}
    if {f.name for f in fields(BridgeInputs)} != expected:
        raise Denied("M/E BridgeInputs signature differs; no guessing/fallback")
    if bootstrap["schema"] != "e2b.worker-bootstrap/1" or bootstrap["case"] != case:
        raise Denied("bootstrap scope differs")
    # Real worker material must bind the actual mounted implementation. The E
    # helper's synthetic source-set/wheel declarations are never promoted here.
    source_set_raw = read_ref(approved_root, bootstrap["source_set_manifest"])
    source_set = json.loads(source_set_raw)
    if source_set.get("schema") != "e2b.implementation-source-set/1" or source_set.get("composition") != "E2B-D75/1":
        raise Denied("actual implementation source set missing")
    inventory_meta = read_json(Path(__file__).with_name("case_inventory.json"))
    if not set(inventory_meta["required_code_paths"]).issubset({x["path"] for x in source_set["members"]}):
        raise Denied("actual implementation source set incomplete")
    project = Path(__file__).resolve().parents[2]
    if compare_members(project, source_set["members"]):
        raise Denied("mounted implementation source differs from approved source set")
    admission, authority = bootstrap["admission"], bootstrap["authority"]
    singles = ("manifest", "plan", "policy", "budget", "release", "implementation", "model_bundle")
    values = {k: _record(approved_root, admission[k]) for k in singles}
    impl_source_ref = values["implementation"].as_dict()["source_set_ref"]
    ep.verify_ref_bytes(impl_source_ref, source_set_raw)
    for key in ("expectation_sources", "frontends", "grants"):
        values[key] = tuple(_record(approved_root, x) for x in admission[key])
    inventory = b1.validate("se.source_inventory/1", b1.loads_canonical(read_ref(approved_root, admission["source_inventory"])))
    context = ep.TrustedAdmissionContext(utc(), bootstrap["binding"], **{
        k: frozenset(v) for k, v in authority.items() if k != "allowed_ancestor_snapshots"},
        allowed_ancestor_snapshots=frozenset(tuple(x) for x in authority["allowed_ancestor_snapshots"]))
    sources, source_map, readers = [], {}, {}
    for row in bootstrap["sources"]:
        raw = read_ref(approved_root, row["file"], maximum=2097152)
        entry = ep.SourceEntry(row["path"], row["language"], row["inventory_entry_ref"], row["content_ref"], raw)
        ep.require_read(row["content_ref"], grants=values["grants"], context=context)
        ep.verify_ref_bytes(row["content_ref"], raw)
        sources.append(entry); source_map[row["path"]] = raw
        readers[ep.ref_key(row["content_ref"])] = raw
    for row in bootstrap["objects"]:
        raw = read_ref(approved_root, row["file"], maximum=16777216)
        ep.require_read(row["ref"], grants=values["grants"], context=context)
        ep.verify_ref_bytes(row["ref"], raw)
        readers[ep.ref_key(row["ref"])] = raw
    def reader(ref, max_bytes):
        ep.require_read(ref, grants=values["grants"], context=context)
        key = ep.ref_key(ref)
        if key not in readers or len(readers[key]) > max_bytes:
            raise Denied("unavailable exact bounded material")
        return readers[key]
    first = True
    def cancel_reader():
        nonlocal first
        import sys
        frame = sys._getframe(1)
        actual_poll = False
        for _ in range(32):
            if frame is None:
                break
            if frame.f_code.co_name == "poll" and Path(frame.f_code.co_filename).as_posix().endswith("/security_engine/semantics/limits.py"):
                actual_poll = True
                break
            frame = frame.f_back
        if case == "BM010" and first and actual_poll:
            first = False
            write_json(Path(output) / "first-processing-poll.json", {"at": utc(), "case": case, "site": "actual_private_Budget.poll"})
            deadline = time.monotonic() + 5
            while not (Path(output) / "cancel.request").exists() and time.monotonic() < deadline:
                time.sleep(.02)
        path = Path(output) / "cancel.request"
        if path.exists():
            raw = path.read_bytes()
            if len(raw) > 65536:
                raise Denied("cancel request exceeds bound")
            return ep.decode("se.semantic_cancel_request/1", raw)
        return None
    external = []
    for row in bootstrap.get("external_factsets", ()):
        external.append(ep.ExternalFactsetMaterial(row["header_ref"],
            read_ref(approved_root, row["header_file"]), read_ref(approved_root, row["directory_file"]),
            tuple((x["ref"], read_ref(approved_root, x["file"])) for x in row["members"])))
    legacy = tuple(ep.LegacyFactsetMaterial(row["header_ref"], read_ref(approved_root, row["header_file"]),
        tuple((x["ref"], read_ref(approved_root, x["file"])) for x in row["artifacts"])) for row in admission["e1_inputs"])
    models = ep.ModelInputs(tuple(_record(approved_root, x) for x in admission["model_descriptors"]),
                            tuple(_record(approved_root, x) for x in admission["model_effects"]))
    material = AdmissionMaterial(job=_record(approved_root, bootstrap["job"], "se.engine_job_semantic/1"),
        source_inventory=inventory, models=models, e1_inputs=legacy, external_materials=tuple(external),
        external_source_entries=(), **values)
    stream = ep.SemanticEventStream(binding=bootstrap["binding"], stream_id=bootstrap["stream_id"])
    event_bytes = 0
    def event_sink(raw):
        nonlocal event_bytes
        if type(raw) is not bytes or event_bytes + len(raw) > 8388608:
            raise Denied("control stream byte limit")
        stream.feed(raw)
        event_bytes += len(raw)
        with (Path(output) / "control.jsonl").open("ab") as f:
            f.write(raw); f.flush()
    return BridgeInputs(material=material, source_entries=tuple(sources), reader=reader,
        context_provider=lambda: replace(context, now_utc=utc()),
        expected_implementation_sha256=sha256(bootstrap["expected_implementation_sha256"]),
        producer=bootstrap["producer"], sink=OwnedArtifacts(output, bootstrap["binding"], bootstrap["producer"]),
        event_sink=event_sink, cancel_reader=cancel_reader, now_utc=utc, monotonic=time.monotonic,
        stream_id=bootstrap["stream_id"])


def verify_result_files(output, bootstrap, approved_root, *, observation):
    """Host re-verifies exported public objects with original M authority/bytes."""
    import engine_protocol.semantic_revision2 as ep
    from dataclasses import asdict
    output = Path(output).resolve()
    export = read_json(output / "m-export.json")
    if export["schema"] != "e2b.host-export/1":
        raise Denied("missing closed E output export")
    stream = ep.SemanticEventStream(binding=bootstrap["binding"], stream_id=bootstrap["stream_id"])
    total = 0
    with (output / "control.jsonl").open("rb") as f:
        while True:
            raw = f.read(65536)
            if not raw:
                break
            total += len(raw)
            if total > 8388608:
                raise Denied("collected control stream limit")
            stream.feed(raw)
    stream.finish(actual_exit_code=observation.get("exit_code"))
    # Export is an index, never trust. Each path/body and public schema is checked.
    job = _record(approved_root, bootstrap["job"], "se.engine_job_semantic/1")
    inputs = make_bridge_inputs(bootstrap, approved_root, output / "verify-scratch", case=bootstrap["case"])
    result = _record(output, export["result"], "se.semantic_result_envelope/1")
    checkpoint = _record(output, export["checkpoint"], "se.semantic_checkpoint/1")
    coverage = _record(output, export["coverage"], "se.semantic_coverage/1")
    population = _record(output, export["population"], "se.semantic_population_revision/1")
    directory = _record(output, export["directory"], "se.semantic_directory_index/1")
    header = _record(output, export["header"], "se.semantic_factset_header/1")
    # These newly collected artifacts are placed in the owned immutable evidence
    # store, not the product database. Current-attempt M read grants are explicit.
    refs = []
    files = {}
    for row in export["artifact_files"] + export["object_files"]:
        raw = read_ref(output, row["file"], maximum=16777216)
        ep.verify_ref_bytes(row["ref"], raw)
        body = row["ref"]["object"]
        scope = body.get("binding", body.get("scope", {}).get("binding"))
        if scope != bootstrap["binding"]:
            raise Denied("new artifact scope differs")
        key = ep.ref_key(row["ref"])
        if key not in files:
            refs.append(row["ref"])
        elif files[key] != raw:
            raise Denied("same reference has conflicting original bytes")
        files[key] = raw
    from .policy import digest
    def dh(value):
        return hashlib.sha256(__import__("engine_protocol").canonical_bytes(value)).hexdigest()
    grant = ep.validate("se.semantic_read_grant/1", {
        "schema": "se.semantic_read_grant/1", "protocol_version": "1.1.0-rc1",
        "binding": bootstrap["binding"], "id": "grant.host-collected", "purpose": "engineering_evaluate",
        "allowed_refs": sorted(refs, key=lambda x: __import__("engine_protocol").canonical_bytes(x)),
        "allowed_record_kinds": sorted(["unit", "operation", "cfg_block", "control_edge", "dependency", "summary",
            "effect", "diagnostic", "witness_query", "witness_path", "precision_loss", "solve_group"]),
        "issued_at": utc(), "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(timespec="milliseconds").replace("+00:00", "Z")})
    original_context = inputs.context_provider()
    write_json(output / "host-collected-commit.json", {"at": utc(), "refs": refs,
               "scope": "owned evidence store only; not product database commit"})
    context = replace(original_context, now_utc=utc(),
        trusted_grant_digests=original_context.trusted_grant_digests | {grant.sha256},
        committed_artifact_digests=original_context.committed_artifact_digests | {ep.ref_key(x) for x in refs})
    grants = inputs.material.grants + (grant,)
    def reader(ref, maximum):
        ep.require_read(ref, grants=grants, context=context)
        key = ep.ref_key(ref)
        if key in files:
            if len(files[key]) > maximum:
                raise Denied("host output reader bound")
            return files[key]
        return inputs.reader(ref, maximum)
    units = tuple(ep.PopulationUnit(**x) for x in export["population_units"])
    previous = tuple(_record(output, x, "se.semantic_population_revision/1") for x in export["previous_populations"])
    material = ep.PopulationMaterial(population, inputs.material.source_inventory.as_dict(), units,
        source_entries=inputs.source_entries, source_bytes=tuple((x.path, x.raw_bytes) for x in inputs.source_entries),
        previous_documents=previous, external_records=inputs.material.external_materials + inputs.material.e1_inputs,
        external_source_entries=inputs.material.external_source_entries, expected_producer=dict(inputs.producer))
    ep.verify_semantic_bundle(header, directory=directory, reader=reader, manifest=inputs.material.manifest,
        populations=material, coverage=coverage, context=context, grants=grants)
    write_json(output / "host-verified.json", {"at": utc(), "header_sha256": header.sha256,
               "result_sha256": result.sha256, "commit_authorized": False})
    # Cleanup evidence is a real host-produced current-attempt artifact, not a
    # worker claim or reuse of an unrelated job reference.
    raw = json.dumps(observation, sort_keys=True, separators=(",", ":")).encode("utf-8")
    path = output / "host-cleanup.json"
    with path.open("xb") as f:
        f.write(raw)
    cleanup = ep.make_artifact_ref(binding=bootstrap["binding"], kind="log", relative_path="host-cleanup.json",
        data=raw, artifact_schema="m.owned_cleanup/1", producer={"id": "m.e2b.supervisor", "version": "0.2.0-rc1", "protocol_version": "1.1.0-rc1"})
    jobref = ep.make_object_ref(job, scope={"kind": "attempt", "binding": bootstrap["binding"]}, producer=bootstrap["producer"])
    fctx = ep.FinalizationContext(ep.wrap_ref(jobref), checkpoint.as_dict()["cancel_observed"],
        checkpoint.as_dict()["deadline_observed"], observation.get("exit_code"), observation.get("exit_observed"),
        True, (ep.wrap_ref(cleanup),) if observation.get("removed") else (), bootstrap["binding"])
    decision = ep.finalization_decision(result, checkpoint=checkpoint, context=fctx)
    write_json(output / "staging-decision.json", asdict(decision))
    return decision
