"""M-issued engineering inputs from actual bytes, never the E synthetic factory."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
import json

from .common import raw, write, ref, require


def make_case(directory, case, fault, source_set, wheels, scope):
    import engine_protocol as b1
    import engine_protocol.semantic_revision1 as ep
    from engine_protocol.semantic.records import digest
    from engine_protocol.semantic.versions import ALGORITHMCAPS, TRANSPORTCAPS, OSCAPS, RECORD_SCHEMAS
    require({sha256(Path(p).read_bytes()).hexdigest() for p in wheels} == {
        'b43a9e4c89d4d0839de27cd4d6902d33396de700e9ff4c5ab7631f277a85ead9',
        '9dc04ba91fc8583344e57c1f1ed5b2c97ecaaf47480011b92fbeab8dda96db75'},
        'Only the two accepted parser wheels may be bound')
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=False)
    snap = {'workspace_id': 'w.d103', 'project_id': 'p.semantic.engineering', 'snapshot_id': 's.' + case.lower()}
    producer = {'id': 'security-engine-semantic-bridge', 'version': '0.1.0-rc2', 'protocol_version': '1.1.0-rc1'}
    byte_map = {}

    def wire(schema, **fields):
        return {'schema': schema, 'protocol_version': '1.1.0-rc1', **fields}

    def content(data, key):
        path = directory / ('content-' + key + '.bin')
        with path.open('xb') as stream:
            stream.write(data)
        value = {'family': 'b1_content', 'object': {'schema': 'se.content_ref/1',
                 'protocol_version': '1.0.0-rc1', **snap, 'content_id': key,
                 'bytes': len(data), 'sha256': sha256(data).hexdigest()}}
        byte_map[ep.ref_key(value)] = (value, ref(path, directory))
        return value

    def object_ref(row):
        placement = {'kind': 'attempt', 'binding': row['binding']} if 'binding' in row else {'kind': 'snapshot', 'snapshot': row['snapshot']}
        return {'family': 'b2_object', 'object': wire('se.semantic_object_ref/1', scope=placement,
                object_kind=row['schema'].split('/')[0].removeprefix('se.semantic_'),
                object_id=row.get('id', row.get('factset_id')), object_schema=row['schema'],
                bytes=len(raw(row)), sha256=sha256(raw(row)).hexdigest(), producer=producer)}

    def ordered(values):
        return sorted({raw(v): v for v in values}.values(), key=raw)

    def all_refs(value):
        if type(value) is dict:
            if set(value) == {'family', 'object'}:
                yield value
            else:
                for item in value.values():
                    yield from all_refs(item)
        elif type(value) is list:
            for item in value:
                yield from all_refs(item)

    samples = [('neutral.py', 'python', b'def identity(value):\n    return value\n'),
               ('neutral.js', 'javascript', b'function identity(value) { return value; }\n')]
    sources = [content(data, 'source.' + str(i)) for i, (_, _, data) in enumerate(samples)]
    source_set_ref = content(source_set, 'implementation-source-set')
    approval_ref = content(raw(scope), 'actual-M-engineering-scope')
    license_ref = content(raw({'schema': 'd103-engineering-license-scope/1',
        'sample_text': 'Original neutral M material, CC0-1.0; no customer source.',
        'parser_packages': 'Exact MIT distributions and notices in materialized receipt.',
        'authorization': 'Only current local engineering scope; no production capability approval.'}), 'license')
    wheel_refs = [content(Path(path).read_bytes(), 'wheel.' + str(i)) for i, path in enumerate(wheels)]
    inventory = {'schema': 'se.source_inventory/1', 'protocol_version': '1.0.0-rc1', **snap,
                 'id': 'inventory.' + case.lower(), 'legacy_source_manifest_ref': None,
                 'entries': sorted([{'path': name, 'bytes': len(data), 'sha256': sha256(data).hexdigest(),
                                     'disposition': 'included', 'reason_code': None}
                                    for name, _, data in samples], key=lambda x: x['path'].encode('utf8'))}
    inv_ref = {'family': 'b1_object', 'object': {'schema': 'se.object_ref/1', 'protocol_version': '1.0.0-rc1',
               **snap, 'object_kind': 'source_inventory', 'object_id': inventory['id'],
               'object_schema': inventory['schema'], 'bytes': len(raw(inventory)), 'sha256': sha256(raw(inventory)).hexdigest()}}
    (directory / 'source-inventory.json').write_bytes(raw(inventory))
    byte_map[ep.ref_key(inv_ref)] = (inv_ref, ref(directory / 'source-inventory.json', directory))
    cells = ['javascript.semantic', 'python.semantic']
    mode = 'cumulative_reservation_shared'
    implementation = wire('se.semantic_implementation_view/1', snapshot=snap, id='implementation.' + case.lower(),
        component_version='0.1.0-rc2', ir_version='e2-semantic/1', flow_version='e2-flow/1',
        graph_accounting=mode, source_set_ref=source_set_ref, dependency_refs=ordered(wheel_refs), license_refs=[license_ref])
    budget = wire('se.semantic_budget_view/1', snapshot=snap, id='budget.' + case.lower(), graph_accounting=mode,
        algorithm_caps=dict(ALGORITHMCAPS), transport_caps=dict(TRANSPORTCAPS), os_caps=dict(OSCAPS),
        cancel_closeout_ms=2000, hard_stop_ms=5000, exit_observe_ms=10000, deviation_ref=approval_ref)
    frontends = [wire('se.semantic_frontend_view/1', snapshot=snap, id='frontend.' + language,
        language=language, distribution_refs=ordered(wheel_refs), grammar_ref=wheel_refs[1],
        abi='15' if language == 'javascript' else 'cpython-312', declared_syntax_ref=source_set_ref,
        license_refs=[license_ref]) for language in ('javascript', 'python')]
    model = wire('se.semantic_model_bundle/1', snapshot=snap, id='models.' + case.lower(), revision='1',
                 descriptor_refs=[], license_refs=[], empty_reason='explicit_no_external_models')
    policy = wire('se.semantic_policy_view/1', snapshot=snap, id='policy.' + case.lower(), purpose='engineering',
        task_kind='analyze', stage='semantic', allowed_cells=cells, allowed_source_inventory_ref=inv_ref,
        allowed_model_refs=[], allowed_artifact_schemas=sorted(RECORD_SCHEMAS.values()), allow_constant_text=False,
        external_io='deny', holdout_access='deny', persistent_cache='deny', model_requests=0, network_requests=0)
    release = wire('se.semantic_capability_release/1', snapshot=snap, id='release.' + case.lower(), status='candidate',
        component_ref=object_ref(implementation), protocol='1.1.0-rc1', capability_cells=cells,
        accepted_engineering_refs=[], accepted_integration_refs=[], license_refs=[license_ref],
        dependency_refs=implementation['dependency_refs'], allowed_budget_accounting=[mode])
    expected = wire('se.semantic_expectation_source/1', snapshot=snap, id='expectation.' + case.lower(),
        category='authored_contract', content_ref=approval_ref, version='D103/1', license_refs=[license_ref],
        applicable_cells=cells, visibility='engineering_visible')
    manifest = wire('se.semantic_manifest/1', snapshot=snap, id='manifest.' + case.lower(),
        source_inventory_ref=inv_ref, policy_ref=object_ref(policy), budget_ref=object_ref(budget),
        implementation_ref=object_ref(implementation), model_bundle_ref=object_ref(model),
        frontend_refs=ordered([object_ref(x) for x in frontends]), e1_factset_refs=[], license_refs=[license_ref])
    plan = wire('se.semantic_plan/1', snapshot=snap, id='plan.' + case.lower(), purpose='engineering',
        source_manifest_ref=object_ref(manifest), expectation_source_refs=[object_ref(expected)],
        scope_source_refs=ordered(sources), capability_cells=cells, policy_ref=object_ref(policy),
        budget_ref=object_ref(budget), implementation_ref=object_ref(implementation), model_bundle_ref=object_ref(model),
        approval_evidence_ref=approval_ref, deviation_refs=[approval_ref])
    binding = {**snap, 'run_id': 'r.d103.' + case.lower(), 'job_id': 'j.' + case.lower(),
               'attempt_id': 'a.' + case.lower(), 'manifest_sha256': sha256(raw(manifest)).hexdigest()}
    job = wire('se.engine_job_semantic/1', binding=binding, id='j.' + case.lower(), task_kind='analyze',
        analysis_stage='semantic', manifest_ref=object_ref(manifest), plan_ref=object_ref(plan),
        expectation_source_refs=plan['expectation_source_refs'], source_inventory_ref=inv_ref,
        e1_factset_refs=[], e1_inputs=[], policy_ref=object_ref(policy), budget_ref=object_ref(budget),
        capability_release_ref=object_ref(release), implementation_ref=object_ref(implementation),
        frontend_refs=manifest['frontend_refs'], model_bundle_ref=object_ref(model), read_grants=[],
        cancel_channel={'kind': 'file', 'logical_root': 'cancel.' + case.lower(), 'relative_path': 'cancel/request.json',
                        'request_schema': 'se.semantic_cancel_request/1', 'poll_interval_ms': 100})
    docs = {'manifest': manifest, 'plan': plan, 'policy': policy, 'budget': budget,
            'release': release, 'implementation': implementation, 'model_bundle': model}
    refs = ordered(list(all_refs([job, *docs.values(), expected, *frontends])))
    now = datetime.now(timezone.utc)
    fmt = lambda t: t.isoformat(timespec='milliseconds').replace('+00:00', 'Z')
    grant = wire('se.semantic_read_grant/1', binding=binding, id='grant.' + case.lower(),
        issued_at=fmt(now - timedelta(seconds=5)), expires_at=fmt(now + timedelta(hours=2)),
        purpose='engineering_evaluate', allowed_refs=refs, allowed_record_kinds=sorted(RECORD_SCHEMAS))
    job['read_grants'] = [grant]
    documents = {**docs, 'job': job, 'expectation': expected, 'grant': grant,
                 **{'frontend.' + f['language']: f for f in frontends}}
    file_refs = {}
    for name, doc in documents.items():
        ep.validate(doc['schema'], doc)
        path = directory / (name + '.json')
        path.write_bytes(raw(doc))
        file_refs[name] = ref(path, directory)
        value = object_ref(doc)
        byte_map[ep.ref_key(value)] = (value, file_refs[name])
    b1.validate(inventory['schema'], inventory)
    cancel = wire('se.semantic_cancel_request/1', binding=binding, id='cancel.' + case.lower(),
        nonce='nonce.d103.' + case.lower(), reason='user_cancel', requested_at=fmt(now))
    ep.validate(cancel['schema'], cancel)
    (directory / 'approved-cancel.json').write_bytes(raw(cancel))
    authority = {'trusted_plan_digests': [digest(plan)], 'trusted_capability_digests': [digest(release)],
        'trusted_deviation_digests': [ep.ref_key(approval_ref)], 'trusted_license_digests': [ep.ref_key(license_ref)],
        'allowed_model_digests': [], 'trusted_grant_digests': [digest(grant)],
        'committed_artifact_digests': [ep.ref_key(x) for x in refs if x['family'] != 'b1_content'],
        'allowed_ancestor_snapshots': []}
    admission = {k: file_refs[k] for k in docs}
    admission.update(source_inventory=ref(directory / 'source-inventory.json', directory),
                     expectation_sources=[file_refs['expectation']],
                     frontends=[file_refs['frontend.' + x] for x in ('javascript', 'python')],
                     grants=[file_refs['grant']], model_descriptors=[], model_effects=[], e1_inputs=[])
    bootstrap = {'schema': 'e2b.worker-bootstrap/1', 'case': case, 'fault': fault,
        'binding': binding, 'producer': producer, 'stream_id': 'stream.d103.' + case.lower(),
        'source_set_manifest': byte_map[ep.ref_key(source_set_ref)][1],
        'expected_implementation_sha256': digest(implementation), 'admission': admission, 'authority': authority,
        'sources': [{'path': name, 'language': language, 'file': byte_map[ep.ref_key(sources[i])][1],
            'content_ref': sources[i], 'inventory_entry_ref': {'source_inventory_ref': inv_ref['object'],
            'path': name, 'bytes': len(data), 'sha256': sha256(data).hexdigest()}}
            for i, (name, language, data) in enumerate(samples)],
        'objects': [{'ref': value, 'file': file} for key, (value, file) in byte_map.items()
                    if key in {ep.ref_key(x) for x in refs}],
        'external_factsets': [], 'job': file_refs['job'],
        'cancel_request': ref(directory / 'approved-cancel.json', directory)}
    write(directory / 'bootstrap.json', bootstrap)
    return bootstrap
