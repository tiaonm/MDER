"""准确D140父件加显式E0014增量；不得从宿主维护树隐式补齐模块。"""
from hashlib import sha256
import json
from pathlib import Path
import sys

from verification.security_engine_v2.e0009.frozen_projection import FrozenProjection, checked


PARENT_SHA = '973e67478e66ca0c87d5416a0893264c157e46604608b973dc9cf557619ea69a'
# 仅显式列入本轮实质修改的生产成员；其他E/B代码一律取准确父SHA。
AUTHORS = (
    'development/catalogue_i3.py', 'rules/bindings.py', 'rules/commonjs.py',
    'rules/commonjs_objects.py', 'rules/python_relations.py',
    'rules/engine.py', 'rules/evidence.py',
)


class CandidateProjection(FrozenProjection):
    def __init__(self, root, *, parent_only=False):
        self.root = Path(root).resolve()
        self.parent = self.root / 'runtime/security/native-engine/v1/compositions/d140-i3-r1'
        document = json.loads(checked((self.parent / 'composition-manifest.json').read_bytes(), PARENT_SHA))
        self.parents = {row['path']: row for row in document['files']}
        if len(self.parents) != len(document['files']):
            raise ValueError('duplicate_parent_member')
        self.author_members, self.loaded, self.overlay = {}, [], {}
        for name in (() if parent_only else AUTHORS):
            path = self.root / 'src/security_engine' / name
            member = 'security_engine/' + name
            raw = path.read_bytes()
            self.author_members[member] = (path, raw, sha256(raw).hexdigest())
            self.overlay[member] = None

    def member(self, name):
        if name in self.author_members:
            path, raw, digest = self.author_members[name]
            checked(path.read_bytes(), digest)
            return raw, str(path), 'E0014_author_delta', digest
        return super().member(name)

    def close(self):
        if self in sys.meta_path:
            sys.meta_path.remove(self)
