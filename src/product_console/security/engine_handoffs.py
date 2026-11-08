"""M核对E不可变增量：只读ZIP与成员身份，不import源码、不启用未验包。"""
from io import BytesIO
from pathlib import Path
import stat
import zipfile
from . import contracts as c
from .adapters.osv import strict_json
from ..local_projects import ordinary


_LEGACY_FIELDS = {'increment', 'parent_platform_source', 'parent_manifest_sha256', 'members',
    'lightweight_tests_passed', 'python', 'native_acceptance', 'public_protocol_changes', 'immutable_after_handoff'}
_I2_FIELDS = {'schema', 'increment', 'created_at', 'cumulative_after', 'supersedes_i1_production_overlay',
    'immutable_after_handoff', 'working_root', 'platform_source_reference', 'expected_parent_composition_sha256',
    'production_count', 'production_members_sha256', 'development_test_material_count', 'archive', 'members',
    'validation', 'public_wire_changes', 'formal_rule_pack_changes', 'production_admission',
    'parent_preimages_syntax_equal', 'kernel_note'}
_ROLE_PREFIX = {'production': 'src/security_engine/',
    'development_test_or_material': 'tests/verification/security_engine_v2/',
    'handoff_document': '交付文档/引擎窗口/',
    'lightweight_log': '实施记录/引擎窗口/', 'author_record': '实施记录/引擎窗口/'}


def _manifest_contract(manifest):
    """两种已登记作者格式显式分派；未知schema/字段不按相似版本猜兼容。"""
    if type(manifest) is not dict:
        c.fail('ENGINE_INCREMENT_CONTRACT', 'E交接清单必须是对象。', 409)
    if 'schema' not in manifest:
        if (not {'increment', 'members', 'public_protocol_changes'} <= manifest.keys()
                or not manifest.keys() <= _LEGACY_FIELDS or manifest['public_protocol_changes'] is not False):
            c.fail('ENGINE_INCREMENT_CONTRACT', '旧E交接字段或协议声明无效。', 409)
        return 'legacy-i1'
    if (manifest.get('schema') != 'e-engine-author-increment/1' or set(manifest) != _I2_FIELDS
            or any(manifest[k] is not False for k in ('public_wire_changes', 'formal_rule_pack_changes', 'production_admission'))
            or manifest['immutable_after_handoff'] is not True or manifest['supersedes_i1_production_overlay'] is not True):
        c.fail('ENGINE_INCREMENT_CONTRACT', '未登记E作者格式或本次协议/生产声明不符。', 409)
    c.sha(manifest['production_members_sha256']); c.sha(manifest['expected_parent_composition_sha256'])
    if (type(manifest['production_count']) is not int or type(manifest['development_test_material_count']) is not int
            or not 1 <= manifest['production_count'] <= 512 or not 0 <= manifest['development_test_material_count'] <= 512):
        c.fail('ENGINE_INCREMENT_COUNTS', 'E角色成员数无效。', 409)
    c.fields(manifest['archive'], {'path', 'bytes', 'sha256'})
    if (manifest['archive']['path'] != 'source.zip' or type(manifest['archive']['bytes']) is not int
            or not 0 < manifest['archive']['bytes'] <= 32 * 1024 * 1024):
        c.fail('ENGINE_INCREMENT_ARCHIVE', 'E归档引用无效。', 409)
    c.sha(manifest['archive']['sha256'])
    return 'e-engine-author-increment/1'


def verified_handoff(root, ref):
    """只读核全部ZIP原字节；返回核实的字节供M另版物料化，不写入或导入源码。"""
    c.fields(ref, {'manifest', 'archive', 'manifest_sha256', 'archive_sha256'})
    data = {}
    for kind in ('manifest', 'archive'):
        path = ordinary(Path(root) / c.relative_path(ref[kind]))
        c.sha(ref[kind + '_sha256'])
        limit = 1024 * 1024 if kind == 'manifest' else 32 * 1024 * 1024
        if not path.is_file() or path.stat().st_size > limit:
            c.fail('ENGINE_INCREMENT_SIZE', 'E交接缺失或超出读取预算。', 409)
        raw = path.read_bytes()
        if c.digest(raw) != ref[kind + '_sha256']:
            c.fail('ENGINE_INCREMENT_CHANGED', 'E交接原件摘要已变化。', 409)
        data[kind] = raw
    manifest = strict_json(data['manifest'])
    format_id = _manifest_contract(manifest)
    if (type(manifest.get('members')) is not list or not 1 <= len(manifest['members']) <= 512
            or type(manifest.get('increment')) is not str or not 0 < len(manifest['increment']) <= 160):
        c.fail('ENGINE_INCREMENT_CONTRACT', 'E交接需要有界增量身份与非空成员。', 409)
    if format_id != 'legacy-i1' and (manifest['archive']['bytes'] != len(data['archive'])
            or manifest['archive']['sha256'] != ref['archive_sha256']):
        c.fail('ENGINE_INCREMENT_ARCHIVE', 'E清单内外归档身份不一致。', 409)
    expected = {}; folded = set()
    for row in manifest['members']:
        c.fields(row, {'path', 'bytes', 'sha256'} if format_id == 'legacy-i1' else {'path', 'role', 'bytes', 'sha256'})
        name = c.relative_path(row['path']); c.sha(row['sha256'])
        if (not name.startswith(('src/security_engine/', 'tests/verification/security_engine_v2/',
                                 '实施记录/引擎窗口/', '交付文档/引擎窗口/'))
                or name.casefold() in folded or type(row['bytes']) is not int or not 0 <= row['bytes'] <= 2 * 1024 * 1024):
            c.fail('ENGINE_INCREMENT_MEMBER', 'E成员越界、重名或超出单文件大小。', 409)
        if format_id != 'legacy-i1':
            prefix = _ROLE_PREFIX.get(row['role']) if type(row['role']) is str else None
            if prefix is None or not name.startswith(prefix) or row['role'] == 'production' and not name.endswith('.py'):
                c.fail('ENGINE_INCREMENT_ROLE', 'E成员角色与所属路径不匹配。', 409)
            if row['role'] == 'lightweight_log' and not name.endswith('.log'):
                c.fail('ENGINE_INCREMENT_ROLE', '轻量日志不能作为生产源成员。', 409)
        expected[name] = row; folded.add(name.casefold())
    if format_id != 'legacy-i1':
        production_count = sum(row['role'] == 'production' for row in expected.values())
        development_count = sum(row['role'] == 'development_test_or_material' for row in expected.values())
        if production_count != manifest['production_count'] or development_count != manifest['development_test_material_count']:
            c.fail('ENGINE_INCREMENT_COUNTS', 'E清单角色分母与实际成员不符。', 409)
    contents = {}
    with zipfile.ZipFile(BytesIO(data['archive'])) as archive:
        infos = archive.infolist()
        if len(infos) != len(expected) or {i.filename for i in infos} != set(expected):
            c.fail('ENGINE_INCREMENT_MEMBERS', 'ZIP与交接清单成员集合不一致。', 409)
        if sum(i.file_size for i in infos) > 32 * 1024 * 1024:
            c.fail('ENGINE_INCREMENT_SIZE', 'E解压字节超过读取预算。', 409)
        for info in infos:
            if info.is_dir() or info.flag_bits & 1 or stat.S_ISLNK(info.external_attr >> 16):
                c.fail('ENGINE_INCREMENT_MEMBER', 'E交接不接受目录、加密项或符号链接。', 409)
            row = expected[info.filename]
            if info.file_size != row['bytes']:
                c.fail('ENGINE_INCREMENT_MEMBER_CHANGED', 'E成员字节数与归档头不符。', 409)
            raw = archive.read(info)
            if len(raw) != row['bytes'] or c.digest(raw) != row['sha256']:
                c.fail('ENGINE_INCREMENT_MEMBER_CHANGED', 'E成员原字节不符。', 409)
            contents[info.filename] = raw
    return manifest, contents


def inspect_handoff(root, ref):
    """增量成员只允许E归属命名空间；作者通过数不升级为原生准入。"""
    manifest, contents = verified_handoff(root, ref)
    return {'increment': manifest['increment'], 'manifest_sha256': ref['manifest_sha256'],
            'archive_sha256': ref['archive_sha256'], 'member_count': len(contents),
            'parent_platform_source': manifest.get('parent_platform_source', manifest.get('platform_source_reference')),
            'supersedes': manifest.get('cumulative_after'),
            'identity_verified': True, 'native_acceptance': 'pending', 'production_admitted': False,
            'notice': '只核作者ZIP身份；不从可变src取同名文件，不继承旧组或作者单元成绩为原生通过。'}


def handoff_catalog(root):
    """M显式登记不可变引用；GET不搜索最新版、不复制或安装增量。"""
    path = ordinary(Path(root) / 'config/security-engine-handoffs.json')
    if not path.is_file():
        return []
    raw = path.read_bytes()
    if len(raw) > 65536:
        c.fail('ENGINE_INCREMENT_CATALOG', '交接目录超过读取预算。', 409)
    value = strict_json(raw)
    c.fields(value, {'schema', 'increments'})
    c.schema(value['schema'], 'security-engine-handoffs/1')
    if type(value['increments']) is not list or len(value['increments']) > 20:
        c.fail('ENGINE_INCREMENT_CATALOG', '交接目录数量无效。', 409)
    return [inspect_handoff(root, ref) for ref in value['increments']]
