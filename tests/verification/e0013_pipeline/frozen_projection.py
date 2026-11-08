"""准确E0012父组成+显式E0013作者成员；未登记模块不回落当前src。"""
from pathlib import Path
from hashlib import sha256
import json
import sys
from verification.security_engine_v2.e0009.frozen_projection import FrozenProjection, checked


PARENT_SHA = '35aa80cce2cfcd6342af6cd51ae50a3772cf676ef4a017d28353b938c57fcabe'
AUTHORS = (
    'development/catalogue_i3.py', 'project/build.py', 'project/planner.py',
    'rules/runner.py', 'rules/bindings.py', 'rules/commonjs.py', 'rules/js_links.py',
    'rules/js_trivia.py', 'rules/engine.py', 'rules/usage_arguments.py', 'rules/string_effects.py',
    'semantics/transfer.py', 'semantics/bindings.py', 'semantics/lowering/python.py',
)


class CandidateProjection(FrozenProjection):
    def __init__(self, root):
        self.root = Path(root).resolve()
        self.parent = self.root/'runtime/security/native-engine/v1/compositions/d129-i3-strict-r1'
        manifest = json.loads(checked((self.parent/'composition-manifest.json').read_bytes(), PARENT_SHA))
        self.parents = {m['path']: m for m in manifest['files']}
        if len(self.parents) != len(manifest['files']):
            raise ValueError('duplicate_parent_member')
        self.author_members, self.loaded, self.overlay = {}, [], {}
        for name in AUTHORS:
            path = self.root/'src/security_engine'/name
            raw = path.read_bytes(); member = 'security_engine/' + name
            self.author_members[member] = (path, raw, sha256(raw).hexdigest())
            self.overlay[member] = None

    def member(self, name):
        if name in self.author_members:
            path, raw, digest = self.author_members[name]
            checked(path.read_bytes(), digest)
            return raw, str(path), 'E0013_author_delta', digest
        return super().member(name)

    def close(self):
        if self in sys.meta_path:
            sys.meta_path.remove(self)
