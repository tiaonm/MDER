"""Fixed image ABI/source receipt. No target execution or subprocesses."""
from hashlib import sha256
import importlib.metadata as metadata
import json
from pathlib import Path
import sys


def main():
    if sys.argv[1:2] != ['--manifest-sha'] or len(sys.argv) != 3:
        raise ValueError('Exact approved source manifest SHA required')
    root = Path('/opt/project')
    sys.path[:0] = [str(root), '/opt/vendor']
    original = (root / 'd103-source-set.json').read_bytes()
    if sha256(original).hexdigest() != sys.argv[2]:
        raise ValueError('Mounted source-set identity differs')
    manifest = json.loads(original)
    checked = []
    for entry in manifest['members']:
        path = (root / entry['path']).resolve()
        if not path.is_relative_to(root):
            raise ValueError('Source escaped image root')
        data = path.read_bytes()
        actual = {'path': entry['path'], 'bytes': len(data), 'sha256': sha256(data).hexdigest()}
        if entry != actual:
            raise ValueError('Actual image source differs: ' + entry['path'])
        checked.append(actual)
    import tree_sitter
    import tree_sitter_javascript
    language = tree_sitter.Language(tree_sitter_javascript.language())
    if (sys.platform != 'linux' or sys.version_info[:3] != (3, 12, 16)
            or metadata.version('tree-sitter') != '0.25.2'
            or metadata.version('tree-sitter-javascript') != '0.25.0'
            or language.abi_version != 15):
        raise ValueError('Actual parser ABI mismatch')
    notices, distributions = [], []
    for name in ('tree-sitter', 'tree-sitter-javascript'):
        distribution = metadata.distribution(name)
        distributions.append({'name': name, 'version': distribution.version})
        for entry in distribution.files or ():
            if '/licenses/' in entry.as_posix() and entry.name == 'LICENSE':
                data = distribution.locate_file(entry).read_bytes()
                notices.append({'distribution': name, 'path': str(entry), 'bytes': len(data),
                                'sha256': sha256(data).hexdigest()})
    expected = {('tree-sitter', 1088, '1af0790543fffac99dd3bd290bf83ca963f4f8029065eb6f35638f4df863ae8e'),
                ('tree-sitter-javascript', 1080, '2e0110e07abef7c2548b26ec9d6969775617ca539a0dc8dbeeb14d6452c711d1')}
    if {(x['distribution'], x['bytes'], x['sha256']) for x in notices} != expected:
        raise ValueError('Installed license notices differ')
    status = Path('/var/lib/dpkg/status').read_bytes()
    packages = []
    for block in status.decode('utf8').split('\n\n'):
        fields = dict(line.split(': ', 1) for line in block.splitlines() if ': ' in line and not line.startswith(' '))
        if fields.get('Status') == 'install ok installed':
            packages.append({k: fields[k] for k in ('Package', 'Version', 'Architecture')})
    cgroup = {name: (Path('/sys/fs/cgroup') / name).read_text('ascii').strip()
              for name in ('memory.max', 'pids.max', 'cpu.max')}
    if cgroup['memory.max'] != '1073741824' or cgroup['pids.max'] != '64':
        raise ValueError('Actual cgroup limits differ')
    import engine_protocol.semantic_revision1 as public
    from security_engine.semantics import bridge_versions
    if (public.COMPONENT_VERSION, public.BASELINE_ID, bridge_versions.COMPOSITION) != (
            '0.1.1-rc1', 'B2-D75/1', 'E2B-D75/1'):
        raise ValueError('Actual semantic component differs')
    print(json.dumps({'schema': 'd103-actual-abi-and-components/1', 'status': 'passed',
                      'python': list(sys.version_info[:3]), 'grammar_abi': language.abi_version,
                      'distributions': distributions, 'installed_notices': notices,
                      'dpkg_status_bytes': len(status), 'dpkg_status_sha256': sha256(status).hexdigest(),
                      'OS_packages': packages, 'image_sources': checked, 'cgroup': cgroup,
                      'source_manifest_sha256': sys.argv[2], 'target_execution': False,
                      'production_admission': False}, ensure_ascii=False, sort_keys=True))


if __name__ == '__main__':
    main()
