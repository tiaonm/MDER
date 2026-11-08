"""R3准确父加新E0021显式增量，未登记模块不回落维护树或旧路径。"""
from hashlib import sha256
import json
from pathlib import Path
import sys
from verification.security_engine_v2.e0009.frozen_projection import FrozenProjection, checked

PARENT_SHA = '4db5e9e15d4d7667fa0c05ca7245855f11e374247525883981a91d7d9c292f61'
REVISION = 'engine_revisions/e0021_metadata_values_rc1'


class CandidateProjection(FrozenProjection):
    def __init__(self, root, *, parent_only=False):
        self.root = Path(root).resolve()
        self.parent = self.root / 'runtime/security/native-engine/v1/compositions/d146-e0020-primary-r1'
        body = json.loads(checked((self.parent / 'composition-manifest.json').read_bytes(), PARENT_SHA))
        self.parents = {row['path']: row for row in body['files']}
        if len(self.parents) != len(body['files']):
            raise ValueError('duplicate_parent_member')
        self.author_members, self.overlay, self.loaded = {}, {}, []
        base = self.root / REVISION
        # 只枚举本轮新修订命名空间，不把整个维护工程/父工程复制成新版本。
        for path in (() if parent_only else sorted((base / 'security_engine').rglob('*.py'))):
            if path.is_symlink() or not path.resolve().is_relative_to(base.resolve()):
                raise ValueError('author_path_escape')
            member, raw = path.relative_to(base).as_posix(), path.read_bytes()
            self.author_members[member] = (path, raw, sha256(raw).hexdigest())
            self.overlay[member] = None

    def member(self, name):
        if name in self.author_members:
            path, raw, digest = self.author_members[name]
            checked(path.read_bytes(), digest)
            return raw, str(path), 'E0021_author_delta', digest
        raw, origin, _owner, digest = super().member(name)
        return raw, origin, 'D146_frozen_member', digest

    def close(self):
        if self in sys.meta_path:
            sys.meta_path.remove(self)
