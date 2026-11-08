"""只冻结资源管理修订和唯一CMD；旧R3绑定、规则、源码资料与失败结果不回写。"""
import argparse
from copy import deepcopy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[4]


def runner_module(root):
    path = Path(root) / 'tests/verification/d146/resource_resume_v1/runner.py'
    spec = importlib.util.spec_from_file_location('_resource_freeze_runner', path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(path.read_bytes(), str(path), 'exec'), module.__dict__)
    return module


def launcher_template(raw, prior, tool):
    """原入口原地改一次脚本与绑定槽位；保留原交互及资源提示，不绕过实际mask验证。"""
    digest = tool.PRIOR_BINDING[1].encode('ascii')
    old = b'tests\\verification\\d146\\r3\\runner.py'
    new = b'tests\\verification\\d146\\resource_resume_v1\\runner.py'
    tool.require(raw.count(digest) == 1 and raw.count(old) == 1, 'LAUNCHER_PARENT_SLOT')
    masked = raw.replace(digest, b'0' * 64)
    tool.require(hashlib.sha256(masked).hexdigest() == prior['launcher_masked_sha256'], 'LAUNCHER_PARENT_CHANGED')
    return masked.replace(old, new)


def main(root=ROOT, resolution_ref=None):
    """输出必须由调用者在本函数返回后另存，避免活动stdout变成自绑定输入。"""
    root = Path(root).resolve(); tool = runner_module(root)
    binding_path = root / tool.BINDING_REL
    tool.require(not binding_path.exists(), 'ALREADY_FROZEN')
    old_path = root / tool.PRIOR_BINDING[0]; prior_ref = tool.reference(root, old_path)
    tool.require(prior_ref['sha256'] == tool.PRIOR_BINDING[1], 'PRIOR_BINDING_IDENTITY')
    prior = json.loads(old_path.read_bytes())
    # 仅准确既有列表加显式新依赖，不递归收集当前runtime或正在增长的日志。
    for row in tool.members(prior).values():
        tool.checked_ref(root, row)
    adapter_ref = tool.reference(root, root / tool.ADAPTER_REL)
    adapter = tool.load_adapter(root, adapter_ref)
    if resolution_ref is None:
        resolution_ref = adapter.resolution_reference(root)
    dependencies = adapter.dependency_refs(root, resolution_ref)
    adapter.validate(root, resolution_ref)
    value = deepcopy(prior); value['schema'] = tool.BINDING_SCHEMA
    value['prior_binding_ref'] = prior_ref
    value['resource_continuation'] = {
        'schema': 'd146-resource-continuation/1', 'tool_version': tool.TOOL_VERSION,
        'prior_binding_ref': prior_ref, 'admin_resolution_ref': resolution_ref, 'adapter_ref': adapter_ref,
        'prior_failed_result_ref': tool.reference(root, root / tool.FAILED_REL / 'result.json'),
        'prior_failed_wall_ref': tool.reference(root, root / tool.FAILED_REL / 'wall-accounting.json'),
        'startup_intent_count': 5, 'admin_wall_charge_seconds': tool.admin_wall_charge(root)}
    files = {row['path']: row for row in value['files']}
    for name in tool.REQUIRED_TOOLS:
        files[name] = tool.reference(root, root / name)
    # 适配器专属用例同属新工具来源，存在则入冻结，不强制未知文件名。
    for path in (root / tool.ADAPTER_REL).parent.glob('test_admin*.py'):
        row = tool.reference(root, path); files[row['path']] = row
    inputs = {row['path']: row for row in value['inputs']}
    for row in [prior_ref, *dependencies, *[value['resource_continuation'][name] for name in
                ('admin_resolution_ref', 'adapter_ref', 'prior_failed_result_ref', 'prior_failed_wall_ref')]]:
        tool.checked_ref(root, row)
        tool.require(row['path'] not in inputs or inputs[row['path']] == row, 'MIXED_MEMBER')
        inputs[row['path']] = row
    entry = root / 'Run-Semantic-Acceptance.cmd'; raw = entry.read_bytes()
    template = launcher_template(raw, prior, tool)
    binding_path.parent.mkdir(parents=True, exist_ok=True)
    before = binding_path.parent / 'launcher-before.bin'
    template_path = binding_path.parent / 'launcher-template.bin'
    for path, content in ((before, raw), (template_path, template)):
        with path.open('xb') as stream:
            stream.write(content)
        row = tool.reference(root, path); inputs[row['path']] = row
    value['files'] = sorted(files.values(), key=lambda row: row['path'])
    value['inputs'] = sorted(inputs.values(), key=lambda row: row['path'])
    value['launcher_masked_sha256'] = hashlib.sha256(template).hexdigest()
    encoded = tool.encoded(value); digest = hashlib.sha256(encoded).hexdigest()
    # 新授权字段与全部闭合依赖在触碰唯一CMD前先作纯核验。
    with binding_path.open('xb') as stream:
        stream.write(encoded)
    tool.validate_addon(root, digest)
    entry.write_bytes(template.replace(b'0' * 64, digest.encode('ascii')))
    return {'binding_ref': tool.reference(root, binding_path), 'files': len(files), 'inputs': len(inputs),
            'tool_version': tool.TOOL_VERSION, 'launcher_path': 'Run-Semantic-Acceptance.cmd',
            'Docker_calls': 0, 'native_calls': 0, 'old_results_preserved': True}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(); parser.add_argument('--resolution-ref')
    args = parser.parse_args()
    reference = json.loads(Path(args.resolution_ref).read_bytes()) if args.resolution_ref else None
    print(json.dumps(main(resolution_ref=reference), ensure_ascii=False))
