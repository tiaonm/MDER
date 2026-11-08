"""M侧显式I3包执行适配；只分析获准字节，不导入/启动被审项目。"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys

PACK = 'e-development-mechanisms/0.2.3-rc1'
WORKER = 'tools/native_i3_v4/worker.py'
LEGACY = {
    'e-development-mechanisms/0.2.2-rc1': (
        '2d56fcf8ff661f1427fdb2b5175066a7bc0c33d00a818bab5faa6975faea2cce',
        'e414267c382a571ac8fe26948f4ed5015e567caa817fa912a8040300bafcd97d'),
    'e-development-mechanisms/0.2.1-rc1': (
        'c31c223f1353a05b5c31ccbe34fc4c85c178468a4c655b552e159cab4f2ccc57',
        '1724303e01ccef151e91ef7637a7111bad0d8a9b6ec8db3e5868f9ff4a105b4e'),
}
PACKS = frozenset((PACK, *LEGACY))


def require(value, code):
    if not value:
        raise ValueError(code)


def relative(value):
    require(type(value) is str and 0 < len(value) <= 512 and not value.startswith('/')
            and '\\' not in value and ':' not in value
            and all(p not in ('', '.', '..') for p in value.split('/')), 'I3_PATH')
    return value


def ordinary(path, base):
    # 挂载只读不能阻止符号链接跳出范围，逐级核验后再读取普通文件。
    require(path.is_relative_to(base), 'I3_PATH_SCOPE')
    current = base
    require(not current.is_symlink(), 'I3_LINK')
    for part in path.relative_to(base).parts:
        current = current / part
        require(not current.is_symlink(), 'I3_LINK')
    return path


def read(path, base, maximum):
    path = ordinary(path, base)
    require(path.is_file() and path.stat().st_size <= maximum, 'I3_FILE_LIMIT')
    with path.open('rb') as stream:
        raw = stream.read(maximum + 1)
    require(len(raw) <= maximum, 'I3_FILE_LIMIT')
    return raw


def document(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, 'I3_DUPLICATE_JSON_KEY'); result[key] = value
        return result
    def reject(_):
        raise ValueError('I3_NONFINITE_JSON')
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=reject)


def checked_composition(base):
    raw = read(base / 'composition-manifest.json', base, 2 * 1024 * 1024)
    require(hashlib.sha256(raw).hexdigest() == os.environ['NATIVE_COMPOSITION_SHA256'],
            'COMPOSITION_MANIFEST_CHANGED')
    manifest = document(raw)
    fields = {'schema', 'version', 'source_execution', 'rule_pack', 'files',
              'parent_composition_sha256', 'base_binding_sha256', 'base_only_b2_source_manifest',
              'e_increment_manifest_sha256', 'e_increment_archive_sha256'}
    require(type(manifest) is dict and set(manifest) == fields
            and manifest['schema'] == 'native-source-composition/1'
            and manifest['rule_pack'] in PACKS and manifest['source_execution'] is False,
            'I3_COMPOSITION_SCHEMA')
    require(type(manifest['files']) is list and 1 <= len(manifest['files']) <= 4096,
            'I3_MEMBER_COUNT')
    names, registered_names, total = set(), set(), 0
    for row in manifest['files']:
        require(type(row) is dict and set(row) == {'path', 'bytes', 'sha256'}, 'I3_MEMBER_SCHEMA')
        name = relative(row['path'])
        require(name.casefold() not in names and name != 'composition-manifest.json', 'I3_MEMBER_DUPLICATE')
        names.add(name.casefold()); registered_names.add(name)
        require(type(row['bytes']) is int and 0 <= row['bytes'] <= 8 * 1024 * 1024, 'I3_MEMBER_LIMIT')
        total += row['bytes']; require(total <= 64 * 1024 * 1024, 'I3_TOTAL_LIMIT')
        body = read(base / name, base, row['bytes'])
        require(len(body) == row['bytes'] and hashlib.sha256(body).hexdigest() == row['sha256'],
                'COMPOSITION_MEMBER_CHANGED')
    actual = set()
    for path in base.rglob('*'):
        ordinary(path, base)
        if path.is_file(): actual.add(path.relative_to(base).as_posix())
    require(actual == registered_names | {'composition-manifest.json'} and WORKER.casefold() in names
            and 'tools/native_i3_v4/diagnostics.py' in names,
            'I3_UNLISTED_MEMBER')
    return manifest


def abi():
    from importlib import metadata
    import platform
    import tree_sitter
    import tree_sitter_javascript
    language = tree_sitter.Language(tree_sitter_javascript.language())
    observed = {'schema': 'security-native-i3-abi/1', 'python': list(sys.version_info[:3]),
                'platform': sys.platform, 'machine': platform.machine(),
                'tree_sitter': metadata.version('tree-sitter'),
                'javascript_grammar': metadata.version('tree-sitter-javascript'),
                'grammar_abi': language.abi_version,
                'binding_min_abi': tree_sitter.MIN_COMPATIBLE_LANGUAGE_VERSION,
                'binding_max_abi': tree_sitter.LANGUAGE_VERSION,
                'composition_sha256': os.environ['NATIVE_COMPOSITION_SHA256']}
    ok = (observed['platform'] == 'linux' and observed['machine'] in ('x86_64', 'AMD64')
          and observed['python'] == [3, 12, 16] and observed['tree_sitter'] == '0.25.2'
          and observed['javascript_grammar'] == '0.25.0' and observed['grammar_abi'] == 15
          and observed['binding_min_abi'] == 13 and observed['binding_max_abi'] == 15)
    observed['status'] = 'passed' if ok else 'failed'
    # ABI原件走独立stderr行，不向闭合公共结果schema添加M私有字段。
    print('NATIVE_I3_ABI ' + json.dumps(observed, ensure_ascii=False, sort_keys=True),
          file=sys.stderr, flush=True)
    require(ok, 'I3_ACTUAL_ABI_MISMATCH')


def observed_analysis(call, initialise, write):
    """诊断是旁路：初始化、收尾和stderr失败均不能改变分析或覆盖其首因。"""
    collector, manager = None, None

    def unavailable():
        try:
            write(b'NATIVE_I3_DIAGNOSTIC_FAILURE diagnostic_capture_unavailable\n')
        except Exception:
            pass

    try:
        collector, manager = initialise()
        manager.__enter__()
    except Exception:
        collector, manager = None, None
        unavailable()
    try:
        # 无论诊断是否可用，原分析只能调用一次；分析异常不通过重跑掩盖。
        return call()
    finally:
        if manager is not None:
            try:
                manager.__exit__(None, None, None)
            except Exception:
                unavailable()
        if collector is not None:
            try:
                write(collector.finish())
            except Exception:
                unavailable()


def main():
    base, job_base = Path('/opt/project'), Path('/job')
    manifest = checked_composition(base)
    # 校验完整组合后才允许导入E/B1；vendor是原固定镜像，不使用目标依赖或用户环境。
    sys.path[:] = [str(base), '/opt/vendor', *[p for p in sys.path if p.startswith('/usr/local/lib')]]
    abi()
    from engine_protocol.rules import RuleJob, canonical, RuleResult, closed, digest
    from engine_protocol.project import BUNDLE, unbundle
    from security_engine.rules.runner import analyze
    from security_engine.semantics.limits import Bounds
    require(Bounds().file_ms == 5000, 'I3_FILE_DEADLINE_CHANGED')
    job = document(read(job_base / 'job.json', job_base, 4 * 1024 * 1024))
    accepted = RuleJob.parse(job)
    require(job['composition_sha256'] == os.environ['NATIVE_COMPOSITION_SHA256'], 'JOB_COMPOSITION_CHANGED')
    memory = dict(line.split(':', 1) for line in Path('/proc/meminfo').read_text().splitlines())
    require(int(memory['MemAvailable'].split()[0]) * 1024 >= 2 * 1024**3,
            'LINUX_MEMORY_BELOW_2GIB')
    raw_files, total = {}, 0
    for row in accepted.files:
        name = relative(row['path'])
        raw = read(job_base / 'source' / name, job_base, 2097152)
        total += len(raw); require(total <= 104857600, 'I3_SOURCE_TOTAL_LIMIT')
        require(len(raw) == row['bytes'] and hashlib.sha256(raw).hexdigest() == row['sha256'],
                'I3_SOURCE_CHANGED')
        raw_files[name] = raw
    pack = base / 'rules' / manifest['rule_pack']
    rules = document(read(pack / 'rules.json', base, 1024 * 1024))
    models = document(read(pack / 'models.json', base, 1024 * 1024))
    pack_name = manifest['rule_pack']
    require(rules['id'] + '/' + rules['version'] == pack_name
            and models['id'] + '/' + models['version'] == pack_name, 'I3_PACK_IDENTITY')
    # 目录生成器只从已核只读组合导入，保留e-i3来源身份；不信任活动src或客户替换模型ID。
    from security_engine.development.catalogue_i3 import documents as catalogue_documents
    if pack_name == PACK:
        expected_rules, expected_models = catalogue_documents()
        require(canonical(rules) == canonical(expected_rules) and canonical(models) == canonical(expected_models),
                'I3_CATALOGUE_DOCUMENTS_CHANGED')
    else:
        # 新代码兼容旧包必须用旧原件摘要，不能把新目录生成器伪装成旧模型版本。
        require((digest(rules), digest(models)) == LEGACY[pack_name], 'I3_LEGACY_CATALOGUE_CHANGED')
    inventory = document(read(job_base / 'inventory.json', job_base, 4 * 1024 * 1024))
    closed(inventory, ('schema', 'workspace', 'snapshot_id', 'project_id', 'source_sha256', 'files'))
    require(inventory['schema'] == 'se.project_inventory/1'
            and all(inventory[k] == job[k] for k in ('workspace', 'snapshot_id', 'project_id')),
            'PROJECT_INVENTORY_SCOPE')
    require(digest(inventory['files']) == inventory['source_sha256'], 'PROJECT_INVENTORY_SHA')
    # 只加载已在完整组成清单核过的M诊断模块；不从目标项目或宿主环境发现插件。
    def initialise_diagnostics():
        diag_spec = importlib.util.spec_from_file_location('_native_i3_diag', Path(__file__).with_name('diagnostics.py'))
        diagnostics = importlib.util.module_from_spec(diag_spec)
        diag_spec.loader.exec_module(diagnostics)
        collector = diagnostics.DiagnosticCollector(job, source_reader=lambda entry: raw_files[entry['path']])
        from security_engine.diagnostics import capture
        # E内容之外还要加M身份信封：预留字节与第512条收尾，防止合法E末条被M限额丢掉。
        # 极长合法ID仍可能触发明确truncated；不声称有界诊断能完整记录任意项目。
        # 诊断不改变raw/wire，也不提供候选证明；总上限仍为512KiB/8KiB每行。
        return collector, capture(collector.observe, max_events=511, max_bytes=240 * 1024, max_line_bytes=7168)

    def write_diagnostics(raw):
        sys.stderr.buffer.write(raw)
        sys.stderr.buffer.flush()

    result = observed_analysis(
        lambda: analyze(job, raw_files, rules, models,
                        cancelled=lambda: Path('/control/cancel').exists(),
                        project_inventory=inventory['files']),
        initialise_diagnostics, write_diagnostics)
    if result.get('schema') == BUNDLE:
        rule, _ = unbundle(result); payload = canonical(result)
    else:
        rule, payload = result, RuleResult.parse(result).encoded_bytes
    sys.stdout.buffer.write(payload + b'\n'); sys.stdout.buffer.flush()
    return 3 if rule['control_stop'] else 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception:
        import traceback
        traceback.print_exc()
        raise SystemExit(2)
