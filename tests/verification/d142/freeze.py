"""D142最小封存：三显式包/五scope一并绑定，旧D141原件只读。"""
import argparse
import hashlib
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
for _part in ('', 'src', 'tests', 'tests/verification'):
    sys.path.insert(0, str(ROOT / _part))
from verification.d142 import entry, prepare

r, _ = entry.runtime(ROOT)
HOME = r.HOME
VERSION_LABEL = 'platform-targeted-pipeline/0.35.0rc4'
ROLES = (('primary', 'targeted'), ('compat14', 'compatibility'), ('compat13', 'models'))


def frozen_helper():
    value = prepare.helper('freeze')
    value.ROOT, value.HOME, value.r = ROOT, HOME, r
    return value


def composition_inputs(role, phase, plan, references):
    from tools.native_i3_v1.compose_increment import _parent
    path = HOME / role / 'composition-receipt.json'
    receipt = r.document(r.read_ref(r.ref(path)))
    descriptor = receipt['candidate']
    revision, pack = entry.PHASE_METHODS[phase]
    entry.require(descriptor.get('revision') == revision and descriptor.get('rule_pack') == pack
                  and descriptor.get('worker_path') == 'tools/native_i3_v4/worker.py', 'COMPOSITION_IDENTITY')
    installed = r.document(r.read_ref(plan['method_refs'][role]))
    entry.require(all(installed.get(key) == descriptor.get(key) for key in
        ('revision', 'rule_pack', 'composition_path', 'composition_sha256', 'rule_pack_sha256',
         'model_pack_sha256', 'worker_path', 'image_id')), 'INSTALL_RECEIPT_MISMATCH')
    # 直接复用原组合校验，核全树/额外文件/重解析点，不只相信manifest声明。
    directory, manifest, _members = _parent(ROOT, descriptor)
    manifest_ref = r.ref(directory / 'composition-manifest.json')
    entry.require(manifest_ref['sha256'] == descriptor['composition_sha256'], 'COMPOSITION_CHANGED')
    values = [r.ref(path), manifest_ref, *references(receipt)]
    for row in manifest['files']:
        member = r.location(directory.relative_to(ROOT).as_posix() + '/' + row['path'])
        entry.require(member.resolve().is_relative_to(directory.resolve()), 'COMPOSITION_MEMBER_ROOT')
        identity = {'path': member.relative_to(ROOT).as_posix(), 'bytes': row['bytes'], 'sha256': row['sha256']}
        r.read_ref(identity); values.append(identity)
    return values


def inventories(plan):
    helper = frozen_helper()
    old = r.document(r.read_ref(entry.PARENT_BINDING))
    names = {item['path'] for item in old['files']} - {'Run-Semantic-Acceptance.cmd'}
    for directory in (ROOT / 'tests/verification/d142', ROOT / 'tools/native_i3_v4'):
        names.update(p.relative_to(ROOT).as_posix() for p in directory.glob('*')
                     if p.is_file() and p.suffix in ('.py', '.mjs'))
    # 纳入活动新模块/界面源码，不扫runtime或release历史副本。
    for directory in (ROOT / 'src', ROOT / 'apps/frontend/src'):
        names.update(p.relative_to(ROOT).as_posix() for p in directory.rglob('*')
                     if p.is_file() and p.suffix in ('.py', '.json', '.js', '.jsx', '.mjs', '.css'))
    names.add('config/security-native-candidates.json')
    build_path = ROOT / 'apps/frontend/build-meta.json'
    build = r.document(r.read_ref(r.ref(build_path)))
    names.add(build_path.relative_to(ROOT).as_posix())
    for path in build['outputs']:
        destination = r.ordinary(ROOT / 'apps/frontend' / path).resolve()
        entry.require(destination.is_relative_to(ROOT.resolve()), 'BUILD_OUTPUT_ROOT')
        names.add(destination.relative_to(ROOT.resolve()).as_posix())
    files = [r.ref(r.location(name)) for name in sorted(names)]
    inputs = {item['path']: item for item in old['inputs'] if item['path'] != 'Run-Semantic-Acceptance.cmd'}
    budget = r.document(r.read_ref(r.ref(HOME / 'approved-budget.json')))
    expected = {'Docker_maximum': 720, 'cleanup_reserve': 60, 'wall_seconds_maximum': 10800,
                'host_minimum_bytes': 4294967296, 'file_deadline_ms': 5000,
                'C_D_reserve_bytes_each': 2147483648, 'prior_D141_consumed_audit_only': 40,
                'image_builds': 0, 'image_pulls': 0, 'model_calls': 0, 'target_starts': 0}
    entry.require(budget.get('schema') == 'd142-current-task-budget/1'
                  and all(type(budget.get(key)) is int and budget[key] == value for key, value in expected.items())
                  and budget.get('actual_three_before_models') is True
                  and budget.get('no_unchanged_auto_retry') is True
                  and type(budget.get('authority')) is str and bool(budget['authority'].strip()), 'APPROVED_BUDGET_POLICY')
    pending = [entry.PARENT_BINDING, r.ref(HOME / 'phase-plan.json'), r.ref(HOME / 'approved-e-increment.json'),
               r.ref(HOME / 'approved-budget.json'), *helper.references(plan)]
    # 用户对可能风险/原判据/资源预算的批准由同一预算原件保留，不从代码注释代填。
    for identity in plan['scopes'].values():
        pending.extend(helper.references(r.document(r.read_ref(identity))))
    isolation = r.document(r.read_ref(plan['case_isolation_ref']))
    pending.extend(helper.references(isolation))
    for worlds in isolation['worlds'].values():
        for case in worlds:
            pending.extend(helper.references(r.document(r.read_ref(case['scope_ref']))))
    for role, phase in ROLES:
        pending.extend(composition_inputs(role, phase, plan, helper.references))
    for item in pending:
        entry.require(item['path'] not in ('runtime/d142/actual-binding.json', 'Run-Semantic-Acceptance.cmd'),
                      'RAW_SELF_REFERENCE')
        entry.require(item['path'] not in inputs or inputs[item['path']] == item, 'INPUT_IDENTITY_COLLISION')
        inputs[item['path']] = item
    for item in inputs.values():
        r.read_ref(item)
    return old, files, [inputs[name] for name in sorted(inputs)]


def freeze_binding(launcher_masked_sha256, launcher_before_ref=None):
    entry.require(type(launcher_masked_sha256) is str and re.fullmatch('[0-9a-f]{64}', launcher_masked_sha256),
                  'LAUNCHER_MASK_SHA')
    output = HOME / 'actual-binding.json'
    release = ROOT / 'releases/platform-engine-pipeline-0.35.0rc4/manifest.json'
    r.ordinary(output); r.ordinary(release)
    entry.require(not output.exists() and not release.exists(), 'BINDING_ALREADY_EXISTS')
    plan = entry.validate_plan(r, r.document(r.read_ref(r.ref(HOME / 'phase-plan.json'))))
    old, files, inputs = inventories(plan)
    isolation = r.document(r.read_ref(plan['case_isolation_ref']))
    if launcher_before_ref is not None:
        entry.require(launcher_before_ref['path'] != 'Run-Semantic-Acceptance.cmd', 'LAUNCHER_BACKUP_IS_ACTIVE')
        r.read_ref(launcher_before_ref); inputs.append(launcher_before_ref)
    # CreateNew和去重blob沿原已验VersionStore，不物料化另一份完整工程。
    helper = frozen_helper()
    vault = helper.VersionStore(ROOT / 'runtime/maintenance/version-store')
    stored = vault.capture(VERSION_LABEL, {row['path']: r.read_ref(row) for row in files},
                           parent=old['version_store']['version'])
    roles = vault.roles('platform-i3', VERSION_LABEL, old['roles']['stable'], old['roles']['rollback'])
    value = {'schema': 'd142-targeted-regression-binding/1', 'version': entry.VERSION, 'authority': 'D142',
             'parent_binding': entry.PARENT_BINDING, 'files': files, 'inputs': inputs,
             'launcher_masked_sha256': launcher_masked_sha256, 'launcher_before_ref': launcher_before_ref,
             'version_store': stored, 'roles': roles, 'scope': r.ref(HOME / 'phase-plan.json'),
             'phase_methods': entry.PHASE_METHODS, 'source_capacity_changed': False,
             'case_isolation_ref': plan['case_isolation_ref'],
             'execution_shape': {'model_jobs': isolation['model_job_count'],
                 'real_project_jobs': 2, 'regression_additional_real_jobs': 0,
                 'normal_Docker_estimate': isolation['normal_Docker_estimate'],
                 'case_files_is_execution_boundary': True},
             'model_calls': 0, 'target_execution': False, 'image_builds': 0, 'image_pulls': 0,
             'notice': '真实三处先行；旧28/20保留原包和原预期。诊断只辅助，可能风险不是已确认，旧成绩不迁移。'}
    for row in files + inputs:
        r.read_ref(row)
    r.put(output, value); r.put(release, value)
    return value


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--launcher-masked-sha256', required=True)
    parser.add_argument('--launcher-before')
    args = parser.parse_args()
    before = r.ref(r.ordinary(Path(args.launcher_before)).resolve()) if args.launcher_before else None
    value = freeze_binding(args.launcher_masked_sha256, before)
    print(r.encoded({'binding': r.ref(HOME / 'actual-binding.json'),
                     'sha256': hashlib.sha256(r.encoded(value)).hexdigest()}).decode('utf-8'))


if __name__ == '__main__':
    main()
