# 离线核实际docker-save包：target／manifest／config与解压层diffID是不同身份，不能把两个SHA混为一个。
"""Bound actual Docker-save bytes to distinct target, manifest and config IDs.

No registry requests, extraction, Docker invocation, or acceptance-grade mutation.
Both OCI compressed-layer exports and classic uncompressed exports are verified.
"""
import gzip
import hashlib
from pathlib import Path
import re
import tarfile

from . import receipts as R

MAX_ARCHIVE = 1_073_741_824
MAX_METADATA = 2_097_152
DIGEST = re.compile(r'^sha256:[0-9a-f]{64}$')
MANIFESTS = {'application/vnd.oci.image.manifest.v1+json',
             'application/vnd.docker.distribution.manifest.v2+json'}
INDEXES = {'application/vnd.oci.image.index.v1+json',
           'application/vnd.docker.distribution.manifest.list.v2+json'}
GZIP = {'application/vnd.oci.image.layer.v1.tar+gzip',
        'application/vnd.docker.image.rootfs.diff.tar.gzip'}
PLAIN = {'application/vnd.oci.image.layer.v1.tar',
         'application/vnd.docker.image.rootfs.diff.tar'}


# 固定sha256:前缀及实际字节摘要，既不读取镜像标签也不请求registry。
def digest(raw): return 'sha256:' + hashlib.sha256(raw).hexdigest()


# 只接完整小写64位SHA256标识，缩写或普通标签不作确定镜像身份。
def is_digest(value): return type(value) is str and DIGEST.fullmatch(value) is not None


# descriptor需准确类型、大小预算和mediaType；大小与哈希之后仍须核原blob。
def _descriptor(value):
    R.require(type(value) is dict and is_digest(value.get('digest'))
              and type(value.get('size')) is int and 0 <= value['size'] <= MAX_ARCHIVE
              and type(value.get('mediaType')) is str,
              'IMAGE_DESCRIPTOR', 'bounded exact SHA256 descriptor required')
    return value


# BuildKit真实IID／digest须与已验证包对应；config字段缺失可用真实descriptor闭合，但二者皆无则拒绝。
# 不为适配常见输出而补造原metadata没有的config字段。
def verify_build(metadata, iid, proof, inspection):
    """Bind real BuildKit outputs, without inventing an absent config field."""
    R.require(type(metadata) is dict
              and iid in {proof['image_id'],proof['config_digest'],proof['manifest_digest']}
              and metadata.get('containerimage.digest') in {proof['image_id'],proof['manifest_digest']},
              'IMAGE_BUILD', 'actual build IID/digest differs from byte-verified worker')
    declared_config = metadata.get('containerimage.config.digest')
    if declared_config is not None:
        R.require(declared_config == proof['config_digest'], 'IMAGE_BUILD', 'actual declared build config differs')
    descriptor = metadata.get('containerimage.descriptor')
    if descriptor is not None:
        _descriptor(descriptor)
        inspected = inspection.get('Descriptor')
        R.require(type(inspected) is dict
                  and all(descriptor[k] == inspected.get(k) for k in ('digest','size','mediaType'))
                  and descriptor['digest'] == proof['target_digest'],
                  'IMAGE_BUILD', 'actual build descriptor differs from verified target')
    R.require(declared_config is not None or descriptor is not None,
              'IMAGE_BUILD', 'actual config or verified descriptor metadata required')
    return {'config_field_present':declared_config is not None,
            'descriptor_present':descriptor is not None,'verified':True}


# 仅读tar成员不解压宿主，外层上限1GiB并拒绝链接／重复／多目标／错误平台。
# OCI逐层核descriptor及压缩blob，再解压核config中的diffID；classic路径另按实际config身份处理。
def verify_archive(path, inspection, *, expected_config=None, expected_manifest=None):
    """Return a proof only after metadata, compressed blobs and diffIDs agree."""
    path = Path(path)
    R.require(path.is_file() and path.stat().st_size <= MAX_ARCHIVE,
              'IMAGE_BOUND', 'saved image exceeds original 1GiB limit')
    R.require(type(inspection) is dict and is_digest(inspection.get('Id')),
              'IMAGE_INSPECT', 'actual inspected image ID required')
    R.require(inspection.get('Os') == 'linux' and inspection.get('Architecture') == 'amd64',
              'IMAGE_PLATFORM', 'fixed Linux/amd64 image required')
    with tarfile.open(path, mode='r:') as archive:
        entries = archive.getmembers()
        R.require(len(entries) <= 1024 and len({x.name for x in entries}) == len(entries),
                  'IMAGE_FORMAT', 'duplicate or excessive outer archive members')
        members = {}
        for m in entries:
            R.relative(m.name.rstrip('/'))
            R.require(m.isfile() or m.isdir(), 'IMAGE_FORMAT', 'outer link/device forbidden')
            R.require(0 <= m.size <= MAX_ARCHIVE, 'IMAGE_BOUND', 'oversized member')
            members[m.name] = m
        R.require(sum(m.size for m in entries) <= MAX_ARCHIVE,
                  'IMAGE_BOUND', 'outer payload exceeds original bound')

        # 每个引用必须指向包内普通文件，不能用目录或缺失成员代替blob。
        def member(name):
            R.relative(name)
            m = members.get(name)
            R.require(m is not None and m.isfile(), 'IMAGE_MEMBER', 'missing regular image member: ' + name)
            return m

        # 元数据单独2MiB预算且读长须相等，不从截断JSON构造身份。
        def raw_metadata(name):
            m = member(name)
            R.require(m.size <= MAX_METADATA, 'IMAGE_BOUND', 'oversized image metadata')
            with archive.extractfile(m) as f: raw = f.read(MAX_METADATA + 1)
            R.require(len(raw) == m.size, 'IMAGE_FORMAT', 'short metadata bytes')
            return raw

        # 元数据核实际SHA，层blob流式核压缩字节；解压身份在后续diffID步骤独立验证。
        def blob(desc, *, metadata):
            desc = _descriptor(desc)
            name = 'blobs/sha256/' + desc['digest'][7:]
            m = member(name)
            R.require(m.size == desc['size'], 'IMAGE_DESCRIPTOR', 'descriptor size differs')
            if metadata:
                raw = raw_metadata(name)
                R.require(digest(raw) == desc['digest'], 'IMAGE_HASH', 'metadata digest differs')
                return name, raw
            h = hashlib.sha256()
            with archive.extractfile(m) as f:
                for chunk in iter(lambda: f.read(1_048_576), b''): h.update(chunk)
            R.require('sha256:' + h.hexdigest() == desc['digest'], 'IMAGE_HASH', 'compressed layer digest differs')
            return name, None

        docker_raw = raw_metadata('manifest.json')
        rows = R.loads(docker_raw, MAX_METADATA)
        R.require(type(rows) is list and len(rows) == 1 and type(rows[0]) is dict,
                  'IMAGE_FORMAT', 'exactly one saved image required')
        row = rows[0]
        R.require(type(row.get('Config')) is str and type(row.get('Layers')) is list
                  and 0 < len(row['Layers']) <= 128 and all(type(x) is str for x in row['Layers']),
                  'IMAGE_FORMAT', 'bounded config/layer references required')
        config_raw = raw_metadata(row['Config'])
        config_digest = digest(config_raw)
        config = R.loads(config_raw, MAX_METADATA)
        R.require(type(config) is dict and config.get('os') == 'linux' and config.get('architecture') == 'amd64',
                  'IMAGE_PLATFORM', 'config differs from frozen platform')
        diff_ids = config.get('rootfs', {}).get('diff_ids')
        R.require(type(diff_ids) is list and len(diff_ids) == len(row['Layers'])
                  and all(type(x) is str and DIGEST.fullmatch(x) for x in diff_ids),
                  'IMAGE_CONFIG', 'exact layer diffIDs required')
        R.require(inspection.get('RootFS', {}).get('Layers') == diff_ids,
                  'IMAGE_INSPECT', 'inspected layer chain differs from actual config')
        if expected_config is not None:
            R.require(config_digest == expected_config, 'BASE_IDENTITY', 'actual config differs from fixed config digest')

        layer_descriptors = None
        oci_raw = None
        manifest_digest = None
        target_digest = None
        if 'oci-layout' in members or 'index.json' in members:
            R.require(R.loads(raw_metadata('oci-layout')) == {'imageLayoutVersion':'1.0.0'},
                      'IMAGE_FORMAT', 'unsupported OCI layout')
            index = R.loads(raw_metadata('index.json'))
            R.require(type(index) is dict and index.get('schemaVersion') == 2
                      and type(index.get('manifests')) is list and len(index['manifests']) == 1,
                      'IMAGE_FORMAT', 'one unambiguous exported target required')
            desc = _descriptor(index['manifests'][0])
            target_digest = desc['digest']
            actual_desc = inspection.get('Descriptor')
            if actual_desc is not None:
                _descriptor(actual_desc)
                R.require(all(actual_desc[k] == desc[k] for k in ('digest','size','mediaType'))
                          and inspection['Id'] == desc['digest'],
                          'IMAGE_INSPECT', 'exported target differs from actual inspection')
            else:
                R.require(inspection['Id'] == config_digest, 'IMAGE_INSPECT', 'classic inspected ID must equal verified config')
            # OCI索引递归固定最多4层，每层仅一个目标；不在这里任意挑一个架构求通过。
            for _ in range(4):
                _, raw = blob(desc, metadata=True)
                doc = R.loads(raw, MAX_METADATA)
                R.require(type(doc) is dict and doc.get('schemaVersion') == 2,
                          'IMAGE_FORMAT', 'invalid OCI manifest/index')
                if desc['mediaType'] in MANIFESTS:
                    oci_raw, manifest_digest = raw, desc['digest']
                    break
                R.require(desc['mediaType'] in INDEXES and type(doc.get('manifests')) is list
                          and len(doc['manifests']) == 1,
                          'IMAGE_FORMAT', 'multiple platforms or unsupported target are not admitted')
                desc = _descriptor(doc['manifests'][0])
            R.require(oci_raw is not None, 'IMAGE_FORMAT', 'excessive index nesting')
            config_desc = _descriptor(doc.get('config'))
            R.require(config_desc['mediaType'] in {'application/vnd.oci.image.config.v1+json',
                                                   'application/vnd.docker.container.image.v1+json'},
                      'IMAGE_CONFIG', 'unsupported config descriptor type')
            config_name, actual_config = blob(config_desc, metadata=True)
            R.require(config_name == row['Config'] and actual_config == config_raw,
                      'IMAGE_CONFIG', 'Docker and OCI config references differ')
            layer_descriptors = doc.get('layers')
            R.require(type(layer_descriptors) is list and len(layer_descriptors) == len(row['Layers']),
                      'IMAGE_FORMAT', 'OCI and Docker layer counts differ')
            if expected_manifest is not None:
                R.require(target_digest == expected_manifest and manifest_digest == expected_manifest,
                          'BASE_IDENTITY', 'actual fixed base manifest differs')
        else:
            R.require(inspection.get('Descriptor') is None and inspection['Id'] == config_digest,
                      'IMAGE_INSPECT', 'no target bytes for a descriptor-based image')
            if expected_manifest is not None:
                R.require(any(x.endswith('@' + expected_manifest) for x in inspection.get('RepoDigests', [])),
                          'BASE_IDENTITY', 'classic exact pinned repository digest missing')

        layers = []
        # 所有层的解压总量共用上限，压缩体小不代表可无界展开。
        total_uncompressed = 0
        for i, name in enumerate(row['Layers']):
            m = member(name)
            media = 'classic-uncompressed-layer'
            if layer_descriptors is not None:
                layer = _descriptor(layer_descriptors[i])
                actual_name, _ = blob(layer, metadata=False)
                R.require(actual_name == name, 'IMAGE_FORMAT', 'OCI/Docker layer order or reference differs')
                media = layer['mediaType']
                R.require(media in GZIP | PLAIN, 'IMAGE_FORMAT', 'unsupported layer compression; no guessing')
            compressed_hash = hashlib.sha256()
            with archive.extractfile(m) as f:
                for c in iter(lambda: f.read(1_048_576), b''): compressed_hash.update(c)
            diff = hashlib.sha256()
            size = 0
            with archive.extractfile(m) as raw_layer:
                stream = gzip.GzipFile(fileobj=raw_layer) if media in GZIP else raw_layer
                try:
                    for chunk in iter(lambda: stream.read(1_048_576), b''):
                        size += len(chunk)
                        total_uncompressed += len(chunk)
                        R.require(total_uncompressed <= MAX_ARCHIVE, 'IMAGE_BOUND', 'decompressed layer bound exceeded')
                        diff.update(chunk)
                finally:
                    if stream is not raw_layer: stream.close()
            R.require('sha256:' + diff.hexdigest() == diff_ids[i],
                      'IMAGE_DIFFID', 'actual uncompressed layer differs from config')
            layers.append({'member':name,'stored_bytes':m.size,'stored_sha256':compressed_hash.hexdigest(),
                           'uncompressed_bytes':size,'diff_id':diff_ids[i],'media_type':media})
    # 返回证明只针对本地这些字节，registry_origin_asserted保持false，不能据此自称官方来源已验。
    return {'kind':'verified-local-docker-save/2','image_id':inspection['Id'],
            'image_id_semantics':'target_descriptor' if inspection.get('Descriptor') is not None else 'config',
            'config_digest':config_digest,'target_digest':target_digest,'manifest_digest':manifest_digest,
            'layers':layers,'registry_origin_asserted':False,
            'config_raw':config_raw,'docker_manifest_raw':docker_raw,'oci_manifest_raw':oci_raw}
