"""从具名父清单+增量ZIP读取准确模块；不复制整树，不回落活动src。"""
from pathlib import Path
from hashlib import sha256
import importlib.abc
import importlib.util
import json
import sys
import zipfile

PARENT_SHA = '4f6e4125c59d3188e5da1cd1c4e17b4904f38ae9fcbaf028221203ba7a59c010'
I3_MANIFEST_SHA = '1e760cecd9494bb71dec62e42782081e2298725540bef7ffb5d9c248efff0a77'
I3_ZIP_SHA = '43984aea0e3547480e8f03ff860e1350b9c9e32844d1b4157f4119c291306adf'


def checked(raw, expected):
    if sha256(raw).hexdigest() != expected:
        raise ValueError('frozen_member_changed')
    return raw


class FrozenProjection(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    """只处理登记的E/B包；未登记子模块不能从cwd、src或pyc悄悄补齐。"""
    def __init__(self, root):
        self.root = Path(root).resolve()
        self.parent = self.root / 'runtime/security/native-engine/v1/compositions/d120-i2-r1'
        self.delivery = self.root / '交付文档/引擎窗口/E0008_I3'
        raw = checked((self.parent/'composition-manifest.json').read_bytes(), PARENT_SHA)
        parent = json.loads(raw)
        self.parents = {r['path']:r for r in parent['files']}
        if len(self.parents) != len(parent['files']):
            raise ValueError('parent_duplicate_member')
        i3 = json.loads(checked((self.delivery/'manifest.json').read_bytes(), I3_MANIFEST_SHA))
        archive_raw = checked((self.delivery/'source.zip').read_bytes(), I3_ZIP_SHA)
        import io
        self.archive = zipfile.ZipFile(io.BytesIO(archive_raw))
        self.i3 = {r['path']:r for r in i3['members']}
        if len(self.i3) != len(i3['members']) or set(self.archive.namelist()) != set(self.i3):
            raise ValueError('increment_member_set_changed')
        self.overlay = {}
        for r in i3['members']:
            if r['role'] == 'production':
                if not r['path'].startswith('src/security_engine/'):
                    raise ValueError('increment_production_path')
                name = r['path'][len('src/'):]
                original = self.parents.get(name)
                if r['change'] == 'modified' and (original is None or original['sha256'] != r['parent_sha256']):
                    raise ValueError('increment_parent_mismatch')
                if r['change'] == 'new' and original is not None:
                    raise ValueError('increment_new_path_conflict')
                self.overlay[name] = r
        if len(self.overlay) != 9:
            raise ValueError('increment_production_count')
        self.loaded = []

    def document(self, name):
        row = self.i3[name]
        raw = checked(self.archive.read(name), row['sha256'])
        if len(raw) != row['bytes']:
            raise ValueError('increment_size_changed')
        return json.loads(raw)

    def member(self, name):
        if name in self.overlay:
            row = self.overlay[name]
            raw = checked(self.archive.read(row['path']), row['sha256'])
            origin = str(self.delivery/'source.zip') + '!' + row['path']
            owner = 'I3_zip'
        else:
            row = self.parents[name]
            path = self.parent/name
            if not path.resolve().is_relative_to(self.parent.resolve()) or path.is_symlink():
                raise ValueError('parent_path_escape')
            raw = checked(path.read_bytes(), row['sha256'])
            origin, owner = str(path), 'D120_parent'
        if len(raw) != row['bytes']:
            raise ValueError('frozen_member_size_changed')
        return raw, origin, owner, row['sha256']

    def find_spec(self, fullname, path=None, target=None):
        if fullname.split('.')[0] not in ('security_engine','engine_protocol'):
            return None
        prefix = fullname.replace('.', '/')
        for member, package in ((prefix+'/__init__.py',True),(prefix+'.py',False)):
            if member in self.overlay or member in self.parents:
                spec = importlib.util.spec_from_loader(fullname,self,is_package=package)
                spec.loader_state = (member,package)
                return spec
        raise ModuleNotFoundError('unregistered_frozen_module:' + fullname)

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        name, package = module.__spec__.loader_state
        raw, origin, owner, digest = self.member(name)
        module.__file__ = origin
        module.__spec__.origin = origin
        if package:
            module.__path__ = [str(self.parent/name.rsplit('/',1)[0])]
        # 仅执行已核引擎/公共包模块；待审项目文本不进入本loader或exec。
        exec(compile(raw,origin,'exec',dont_inherit=True),module.__dict__)
        self.loaded.append({'module':module.__name__,'member':name,'sha256':digest,'owner':owner})

    def install(self):
        if any(k == 'security_engine' or k.startswith('security_engine.') or k == 'engine_protocol' or k.startswith('engine_protocol.') for k in sys.modules):
            raise RuntimeError('fresh_process_required')
        sys.meta_path.insert(0,self)
        return self

    def close(self):
        if self in sys.meta_path:
            sys.meta_path.remove(self)
        self.archive.close()
