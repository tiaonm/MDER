"""准确D127执行源码+本轮单文件增量的纯算法加载；不加载目标、lower或宿主兜底。"""
from pathlib import Path
from hashlib import sha256
import json
import sys

from ..e0009.frozen_projection import FrozenProjection, checked


PARENT_SHA = '5bf3f35269f9e1f1a875e934e498f1a58d7a5c2666e8b045ae15cd9d3d7323e9'


class CandidateProjection(FrozenProjection):
    def __init__(self, root):
        # 继承的是已核成员的import协议，不沿旧D120/I3构造器另取父件。
        self.root = Path(root).resolve()
        self.parent = self.root/'runtime/security/native-engine/v1/compositions/d127-i3-strict-r1'
        manifest = json.loads(checked((self.parent/'composition-manifest.json').read_bytes(), PARENT_SHA))
        self.parents = {r['path']: r for r in manifest['files']}
        if len(self.parents) != len(manifest['files']):
            raise ValueError('duplicate_parent_member')
        self.overlay, self.loaded = {}, []
        self.author_path = self.root/'src/security_engine/rules/bindings.py'
        self.author_raw = self.author_path.read_bytes()
        self.author_sha256 = sha256(self.author_raw).hexdigest()
        baseline = json.loads((self.root/'实施记录/引擎窗口/E0011_I3入口修订/baseline.json').read_text('utf-8'))
        original = next(m for m in baseline['production_preimages'] if m['path'].endswith('/rules/bindings.py'))
        if self.parents['security_engine/rules/bindings.py']['sha256'] != original['sha256']:
            raise ValueError('author_parent_mismatch')

    def member(self, name):
        if name == 'security_engine/rules/bindings.py':
            # 执行前快照作者字节，运行期间若工作树变化立即拒绝；不是任意src兜底。
            checked(self.author_path.read_bytes(), self.author_sha256)
            return self.author_raw, str(self.author_path), 'E0011_author_delta', self.author_sha256
        return super().member(name)

    def close(self):
        if self in sys.meta_path:
            sys.meta_path.remove(self)
