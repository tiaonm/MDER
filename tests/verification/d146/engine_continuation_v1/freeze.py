"""E20验收冻结：旧绑定保留为叶、宿主按明确前像转换，唯一CMD备份后原地更新。"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[4]
sys.path[:0] = [str(ROOT), str(ROOT / 'src'), str(ROOT / 'tests')]
from verification.d146.engine_continuation_v1 import runner


def launcher_template(raw, prior):
    old = b'tests\\verification\\d146\\resource_resume_v1\\runner.py'
    new = b'tests\\verification\\d146\\engine_continuation_v1\\runner.py'
    slot = runner.PRIOR_RESOURCE[1].encode('ascii')
    runner.require(raw.count(slot) == 1 and raw.count(old) == 1, 'LAUNCHER_SLOT')
    masked = raw.replace(slot, b'0' * 64)
    runner.require(hashlib.sha256(masked).hexdigest() == prior['launcher_masked_sha256'], 'LAUNCHER_PARENT_CHANGED')
    return masked.replace(old, new)


def closed_inputs(root, seeds, inputs, resource):
    """仅递归本轮明确JSON引用；历史绑定/旧scope为叶，不把活动日志或自绑定塞进清单。"""
    queue, seen = list(seeds), {}
    while queue:
        for row in runner.refs(queue.pop()):
            if row['path'] in seen:
                runner.require(seen[row['path']] == row, 'MIXED_INPUT_IDENTITY'); continue
            seen[row['path']] = row
            path = resource.checked_ref(root, row)
            runner.require(row['path'] not in inputs or inputs[row['path']] == row, 'MIXED_INPUT_IDENTITY')
            inputs[row['path']] = row
            if row['path'].startswith(runner.STORE_REL + '/') and path.suffix == '.json':
                runner.require(row['bytes'] <= 4 * 1024**2, 'JSON_INPUT_LIMIT')
                queue.append(json.loads(path.read_bytes()))
    return inputs


def main(host_transition_ref, *, root=ROOT):
    root = Path(root).resolve(); resource = runner.resource_module(root)
    destination = root / runner.BINDING_REL
    runner.require(not destination.exists(), 'ALREADY_FROZEN')
    prior_ref = resource.reference(root, root / runner.PRIOR_RESOURCE[0])
    runner.require(prior_ref['sha256'] == runner.PRIOR_RESOURCE[1], 'PRIOR_RESOURCE_IDENTITY')
    prior = json.loads(resource.checked_ref(root, prior_ref).read_bytes())
    plan_ref = resource.reference(root, root / runner.PLAN_REL)
    plan = json.loads((root / runner.PLAN_REL).read_bytes())
    coordinator = runner.make_coordinator(root)
    runner.validate_plan(plan, coordinator)
    transition = json.loads(resource.checked_ref(root, host_transition_ref).read_bytes())
    runner.require(type(transition.get('changes')) is list, 'TRANSITION_SCHEMA')
    replacements = {row['path']: row['after_ref'] for row in transition['changes']}
    runner.require(len(replacements) == len(transition['changes']), 'TRANSITION_PATH')
    value = deepcopy(prior)
    for category in ('files', 'inputs'):
        value[category] = [replacements.get(row['path'], row) for row in value[category]]
    files = {row['path']: row for row in value['files']}
    for directory in ('tests/verification/d146/engine_continuation_v1', 'tools/native_i3_followup_v4'):
        for path in (root / directory).rglob('*'):
            if path.is_file() and path.suffix in ('.py', '.md', '.mjs'):
                row = resource.reference(root, path); files[row['path']] = row
    inputs = {row['path']: row for row in value['inputs']}
    # 全部旧当前成员仍逐字节核验；获准变更只会由上方明确的after替换，而非忽略。
    for row in [*files.values(), *inputs.values()]: resource.checked_ref(root, row)
    inputs[prior_ref['path']] = prior_ref
    contract_ref = plan['api_mapping_contract_ref']
    contract = json.loads(resource.checked_ref(root, contract_ref).read_bytes())
    snapshot_ref = transition['before_snapshot_ref']
    snapshot = json.loads(resource.checked_ref(root, snapshot_ref).read_bytes())
    approval_ref = plan['approved_increment_ref']
    approval = json.loads(resource.checked_ref(root, approval_ref).read_bytes())
    engine = json.loads(resource.checked_ref(root, plan['engine_manifest_ref']).read_bytes())
    runner.require(approval.get('manifest') == plan['engine_manifest_ref'] and approval.get('archive') == engine.get('archive'), 'APPROVAL_IDENTITY')
    seeds = [plan_ref, host_transition_ref, transition, snapshot, contract_ref, contract, approval_ref, approval, engine]
    closed_inputs(root, seeds, inputs, resource)
    for phase in plan['phases']:
        scope = coordinator.validate_scope(json.loads(resource.checked_ref(root, phase['scope_ref']).read_bytes()))
        install_ref = scope['method_ref']; install = json.loads(resource.checked_ref(root, install_ref).read_bytes())
        coordinator.parent_continuation.validate_installation(install, phase)
        directory = root / install['composition_path']
        manifest = directory / 'composition-manifest.json'; row = resource.reference(root, manifest)
        runner.require(row['sha256'] == install['composition_sha256'], 'COMPOSITION_CHANGED')
        inputs[row['path']] = row
        composition = json.loads(manifest.read_bytes())
        runner.composition_origin(composition, plan['engine_manifest_ref'], approval['archive'])
        for item in composition['files']:
            actual = resource.reference(root, directory / item['path'])
            runner.require((actual['bytes'], actual['sha256']) == (item['bytes'], item['sha256']), 'COMPOSITION_MEMBER_CHANGED')
            inputs[actual['path']] = actual
    value.update(schema=runner.BINDING_SCHEMA, version=runner.VERSION, revision=runner.REVISION,
        rule_pack=runner.PACK, phase_plan_ref=plan_ref, prior_binding_ref=prior_ref,
        api_mapping_contract_ref=contract_ref)
    value['engine_continuation'] = {'schema': 'd146-engine-continuation/1', 'tool_version': runner.TOOL_VERSION,
        'prior_resource_binding_ref': prior_ref, 'host_transition_ref': host_transition_ref,
        'mapper_ref': resource.reference(root, root / runner.MAPPING_PATH)}
    entry = root / 'Run-Semantic-Acceptance.cmd'; raw = entry.read_bytes()
    template = launcher_template(raw, prior)
    destination.parent.mkdir(parents=True, exist_ok=True)
    for name, content in (('launcher-before.bin', raw), ('launcher-template.bin', template)):
        path = destination.parent / name
        with path.open('xb') as stream: stream.write(content)
        row = resource.reference(root, path); inputs[row['path']] = row
    value['files'] = sorted(files.values(), key=lambda row: row['path'])
    value['inputs'] = sorted(inputs.values(), key=lambda row: row['path'])
    value['launcher_masked_sha256'] = hashlib.sha256(template).hexdigest()
    encoded = resource.encoded(value); digest = hashlib.sha256(encoded).hexdigest()
    with destination.open('xb') as stream: stream.write(encoded)
    runner.validate_engine_addon(root, digest, resource)
    entry.write_bytes(template.replace(b'0' * 64, digest.encode('ascii')))
    return {'binding_ref': resource.reference(root, destination), 'files': len(files), 'inputs': len(inputs),
        'tool_version': runner.TOOL_VERSION, 'Docker_calls': 0, 'native_calls': 0, 'launcher_path': 'Run-Semantic-Acceptance.cmd'}


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(); parser.add_argument('--host-transition-ref', required=True)
    args = parser.parse_args()
    print(json.dumps(main(json.loads(Path(args.host_transition_ref).read_bytes())), ensure_ascii=False))
