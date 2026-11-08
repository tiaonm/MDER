"""rc4准确源码映射，只叠加本轮engine.py作者字节；无宿主兜底/目标执行。"""
from pathlib import Path
from hashlib import sha256
import json
import sys
from ..e0009.frozen_projection import FrozenProjection, checked


PARENT_SHA = '3dc4f2b8685abdc0d823613812eb22b68537d7eabdce5553dd7bcb3611c1d689'


class CandidateProjection(FrozenProjection):
    def __init__(self, root):
        self.root = Path(root).resolve()
        self.parent = self.root/'runtime/security/native-engine/v1/compositions/d128-i3-strict-r1'
        manifest = json.loads(checked((self.parent/'composition-manifest.json').read_bytes(), PARENT_SHA))
        self.parents = {r['path']: r for r in manifest['files']}
        if len(self.parents) != len(manifest['files']):
            raise ValueError('duplicate_parent_member')
        self.overlay, self.loaded = {}, []
        baseline = json.loads((self.root/'实施记录/引擎窗口/E0012_I3异常边传播修订/baseline.json').read_text('utf-8'))
        self.author_members = {}
        for name in ('engine.py', 'evidence.py'):
            path = self.root/'src/security_engine/rules'/name
            original = next(m for m in baseline['production_preimages'] if m['path'].endswith('/rules/' + name))
            member = 'security_engine/rules/' + name
            if self.parents[member]['sha256'] != original['sha256']:
                raise ValueError('author_parent_mismatch')
            raw = path.read_bytes()
            self.author_members[member] = (path, raw, sha256(raw).hexdigest())

    def member(self, name):
        if name in self.author_members:
            path, raw, digest = self.author_members[name]
            checked(path.read_bytes(), digest)
            return raw, str(path), 'E0012_author_delta', digest
        return super().member(name)

    def close(self):
        if self in sys.meta_path:
            sys.meta_path.remove(self)
