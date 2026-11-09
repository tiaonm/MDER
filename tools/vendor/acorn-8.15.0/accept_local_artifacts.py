"""D155离线制品接收：只核本地原件并安全展开固定文件，不联网、不安装、不执行包。

默认只读检查；--accept 才把通过校验的原字节写入本目录。metadata/integrity
只能证明给定两件材料的一致性，不冒充发布者签名；原网络拒绝回执永不覆写。
"""
import argparse
import base64
import binascii
import gzip
from hashlib import sha1, sha256, sha512
import io
import json
from pathlib import Path, PurePosixPath
import tarfile


HOME = Path(__file__).resolve().parent
LIMIT = 2 * 1024 * 1024
TARBALL = 'https://registry.npmjs.org/acorn/-/acorn-8.15.0.tgz'
REQUIRED = ('package/dist/acorn.mjs', 'package/package.json', 'package/LICENSE')


def pairs(values):
    result = {}
    for key, value in values:
        if key in result:
            raise ValueError('duplicate_json_key')
        result[key] = value
    return result


def document(raw):
    return json.loads(raw.decode('utf-8', errors='strict'), object_pairs_hook=pairs)


def bounded_file(path):
    path = Path(path)
    resolved = path.resolve()
    # 父junction指向UNC时原输入可能仍是盘符路径；同时核解析后的实际目的地。
    if (str(path).startswith('\\\\') or str(resolved).startswith('\\\\')
            or path.is_symlink() or not path.is_file()):
        raise ValueError('local_regular_artifact_required')
    with path.open('rb') as handle:
        raw = handle.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError('artifact_byte_limit')
    return raw


def validate(metadata_raw, archive_raw):
    """全量先验在内存完成；路径/类型/总量不满足时不会产生解包文件。"""
    if not metadata_raw or not archive_raw or len(metadata_raw) + len(archive_raw) > LIMIT:
        raise ValueError('combined_artifact_byte_limit')
    metadata = document(metadata_raw)
    if (type(metadata) is not dict or metadata.get('name') != 'acorn'
            or metadata.get('version') != '8.15.0' or metadata.get('license') != 'MIT'):
        raise ValueError('metadata_identity')
    dist = metadata.get('dist')
    if type(dist) is not dict or dist.get('tarball') != TARBALL:
        raise ValueError('metadata_tarball_identity')
    integrity = dist.get('integrity')
    if type(integrity) is not str or not integrity.startswith('sha512-'):
        raise ValueError('sha512_integrity_required')
    try:
        expected = base64.b64decode(integrity[7:], validate=True)
    except (ValueError, binascii.Error) as error:
        raise ValueError('metadata_integrity_encoding') from error
    if len(expected) != 64 or sha512(archive_raw).digest() != expected:
        raise ValueError('archive_sha512_mismatch')
    if 'shasum' in dist and dist['shasum'] != sha1(archive_raw).hexdigest():
        raise ValueError('archive_declared_sha1_mismatch')
    picked, seen, unpacked = {}, set(), 0
    # tarfile解释PAX/长名之前先限制整个解压流，避免小压缩包制造巨量header或padding。
    with gzip.GzipFile(fileobj=io.BytesIO(archive_raw), mode='rb') as stream:
        tar_raw = stream.read(LIMIT + 65536 + 1)
    if len(tar_raw) > LIMIT + 65536:
        raise ValueError('archive_tar_stream_byte_limit')
    with tarfile.open(fileobj=io.BytesIO(tar_raw), mode='r:') as archive:
        for index, member in enumerate(archive):
            if index >= 128:
                raise ValueError('archive_member_limit')
            name = member.name.rstrip('/')
            path = PurePosixPath(name)
            if (not name or '\\' in name or ':' in name or path.is_absolute()
                    or '..' in path.parts or path.parts[0] != 'package'
                    or any(ord(char) < 32 for char in name) or name in seen):
                raise ValueError('archive_member_path')
            seen.add(name)
            if member.isdir():
                continue
            if not member.isreg() or member.size < 0:
                raise ValueError('archive_special_member')
            unpacked += member.size
            if unpacked > LIMIT:
                raise ValueError('archive_unpacked_byte_limit')
            if name in REQUIRED:
                handle = archive.extractfile(member)
                if handle is None:
                    raise ValueError('archive_member_unreadable')
                raw = handle.read(member.size + 1)
                if len(raw) != member.size:
                    raise ValueError('archive_member_size')
                picked[name] = raw
    if set(picked) != set(REQUIRED):
        raise ValueError('archive_required_members_missing')
    package = document(picked['package/package.json'])
    if (type(package) is not dict or
            (package.get('name'), package.get('version'), package.get('license')) != ('acorn', '8.15.0', 'MIT')):
        raise ValueError('archive_package_identity')
    license_raw = picked['package/LICENSE']
    if b'MIT' not in license_raw or b'Permission is hereby granted' not in license_raw:
        raise ValueError('license_original_not_mit')
    picked['version-metadata.json'] = metadata_raw
    picked['acorn-8.15.0.tgz'] = archive_raw
    manifest = {'schema': 'e24-acorn-artifact/1', 'name': 'acorn', 'version': '8.15.0', 'license': 'MIT',
        'declared_upstream_tarball': TARBALL, 'dist_integrity': integrity,
        'integrity_scope': 'supplied_metadata_archive_consistency_not_publisher_signature',
        'network_requests': 0, 'install_or_build': False, 'package_execution': False,
        'files': [{'path': name, 'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}
                  for name, raw in sorted(picked.items())]}
    return picked, manifest


def accept(files, manifest):
    """所有写入限本目录；已有不同字节即冲突，不覆盖、不删除、不静默迁移。"""
    rows = dict(files)
    rows['artifact-manifest.json'] = (json.dumps(manifest, ensure_ascii=False, indent=2,
                                                allow_nan=False) + '\n').encode('utf-8')
    for relative, raw in rows.items():
        target = HOME / relative
        if target.is_symlink() or not target.resolve().is_relative_to(HOME.resolve()):
            raise ValueError('accept_path_escape')
        if target.exists() and (not target.is_file() or target.read_bytes() != raw):
            raise FileExistsError('existing_artifact_conflict:' + relative)
    # manifest最后写，避免部分展开被 availability() 当成完整依赖；故障部分原件保留。
    for relative, raw in rows.items():
        target = HOME / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists():
            with target.open('xb') as handle:
                handle.write(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--metadata', required=True)
    parser.add_argument('--archive', required=True)
    parser.add_argument('--accept', action='store_true')
    args = parser.parse_args()
    files, manifest = validate(bounded_file(args.metadata), bounded_file(args.archive))
    if args.accept:
        accept(files, manifest)
    print(json.dumps({'accepted': args.accept, 'read_only_check': not args.accept,
        'metadata_path': str(Path(args.metadata).resolve()), 'archive_path': str(Path(args.archive).resolve()),
        'manifest': manifest}, ensure_ascii=False, indent=2, allow_nan=False))


if __name__ == '__main__':
    main()
