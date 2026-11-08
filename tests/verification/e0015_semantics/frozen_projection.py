"""准确D141父组成与显式作者增量；未登记E/B模块不回落维护树。"""
from hashlib import sha256
import json
from pathlib import Path
import sys
from verification.security_engine_v2.e0009.frozen_projection import FrozenProjection, checked


PARENT_SHA = '6b5b73969264f3e9baa2a65d590385100af8a2144b457d7f9212e3214e5b50e2'
AUTHORS = (
    'diagnostics.py', 'development/catalogue_i3.py', 'rules/js_links.py',
    'rules/bindings.py', 'rules/engine.py', 'rules/evidence.py',
    'rules/commonjs_objects.py', 'semantics/transfer.py',
    'rules/commonjs.py', 'rules/possible_receivers.py',
    'project/build.py', 'project/planner.py',
)


class CandidateProjection(FrozenProjection):
    def __init__(self, root, *, parent_only=False):
        self.root = Path(root).resolve()
        self.parent = self.root / 'runtime/security/native-engine/v1/compositions/d141-i3-r1'
        document = json.loads(checked((self.parent / 'composition-manifest.json').read_bytes(), PARENT_SHA))
        self.parents = {row['path']: row for row in document['files']}
        if len(self.parents) != len(document['files']):
            raise ValueError('duplicate_parent_member')
        self.author_members, self.loaded, self.overlay = {}, [], {}
        for name in (() if parent_only else AUTHORS):
            path = self.root / 'src/security_engine' / name
            raw = path.read_bytes()
            member = 'security_engine/' + name
            self.author_members[member] = (path, raw, sha256(raw).hexdigest())
            self.overlay[member] = None

    def member(self, name):
        if name in self.author_members:
            path, raw, digest = self.author_members[name]
            checked(path.read_bytes(), digest)
            return raw, str(path), 'E0015_author_delta', digest
        # D141物化成员实际为HardLink，原父loader的路径/SHA/长度门保持不变。
        # 这里只修正历史loader硬编码的显示owner，不允许未登记链接或维护树回落。
        raw, origin, _owner, digest = super().member(name)
        return raw, origin, 'D141_frozen_member', digest

    def close(self):
        if self in sys.meta_path:
            sys.meta_path.remove(self)
