"""M当前经验到E私有纯核的适配；不执行规则、模型请求或正式发布。"""
from __future__ import annotations
from copy import deepcopy
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from importlib.machinery import ModuleSpec
from pathlib import Path
from types import SimpleNamespace, ModuleType
import re
import sys
import uuid
from . import contracts as c
from .adapters.osv import strict_json
from .engine_experience import EngineExperienceView
from ..local_projects import ordinary

VERSION = 'm-engine-experience-bridge/0.1.0-rc1'
_PACKAGE = 'security_engine/experience/'
_MEMBERS = ('__init__.py', 'types.py', 'compiler.py', 'evaluation.py', 'm_adapter.py')


def _require(ok, code):
    if not ok:
        c.fail(code, '当前经验、候选纯核或来源绑定不闭合；未执行或发布。', 409)


def _aware(value):
    _require(type(value) is datetime and value.tzinfo is not None and value.utcoffset() is not None,
             'ENGINE_KERNEL_CLOCK')
    return value


def _inside(root, relative):
    path = ordinary(Path(root) / c.relative_path(relative))
    _require(path.resolve().is_relative_to(Path(root).resolve()), 'ENGINE_KERNEL_PATH')
    return path


@dataclass(frozen=True)
class MappingReference:
    identity: str
    sha256: str


@dataclass(frozen=True)
class ApprovedMechanismMapping:
    """仅M可信映射提供者创建；没有此对象时获准经验仍不授权任何机制。"""
    identity: str
    experience_version: str
    experience_payload_sha256: str
    source_result_sha256: str
    target_basis_sha256: str
    allowed_mechanisms: tuple[str, ...]
    references: tuple[MappingReference, ...]
    expires_at: datetime
    reviewer: str


class CheckedKernel:
    """只加载准确组合中的experience包，独立命名空间避免活动src和旧缓存串用。"""
    def __init__(self, root, descriptor):
        self.root = Path(root).resolve()
        c.fields(descriptor, {'composition_path', 'composition_sha256', 'model_pack_sha256'})
        self.descriptor = deepcopy(descriptor)
        c.sha(descriptor['composition_sha256']); c.sha(descriptor['model_pack_sha256'])
        self.directory = _inside(self.root, descriptor['composition_path'])
        _require(self.directory.resolve().is_relative_to((self.root / 'runtime/d119').resolve()),
                 'ENGINE_KERNEL_CANDIDATE_SCOPE')
        self.namespace = '_m_e_kernel_' + uuid.uuid4().hex
        self._loaded = False
        self._initial = self._identity()
        self.api = None
        try:
            # 从刚核过的原字节compile；不读SourceFileLoader的旧pyc，也不在核hash后另找活动源码。
            module = ModuleType(self.namespace); module.__package__ = self.namespace
            module.__path__ = []; module.__spec__ = ModuleSpec(self.namespace, None, is_package=True)
            sys.modules[self.namespace] = module
            loaded = {}
            for name in ('types', 'compiler', 'evaluation', 'm_adapter'):
                target = ModuleType(self.namespace + '.' + name)
                target.__package__ = self.namespace; target.__spec__ = ModuleSpec(target.__name__, None)
                sys.modules[target.__name__] = target
                self._exec_verified(target, name + '.py')
                loaded[name] = target; setattr(module, name, target)
            self._exec_verified(module, '__init__.py')
            adapter, types = loaded['m_adapter'], loaded['types']
            self.api = SimpleNamespace(package=module, adapter=adapter, types=types,
                propose=module.propose, evaluate=module.evaluate)
            self._loaded = True
            self.assert_current()
        except BaseException:
            self.close()
            raise

    def _exec_verified(self, module, filename):
        row = next(r for r in self._initial['pure_kernel_members'] if r['path'] == _PACKAGE + filename)
        path = ordinary(self.directory / row['path'])
        _require(path.stat().st_size == row['bytes'], 'ENGINE_KERNEL_MEMBER_CHANGED')
        raw = path.read_bytes()
        _require(len(raw) == row['bytes'] and c.digest(raw) == row['sha256'], 'ENGINE_KERNEL_MEMBER_CHANGED')
        module.__file__ = str(path)
        exec(compile(raw, str(path), 'exec'), module.__dict__)

    def _identity(self):
        manifest_path = ordinary(self.directory / 'composition-manifest.json')
        _require(manifest_path.is_file() and manifest_path.stat().st_size <= 2 * 1024 * 1024,
                 'ENGINE_KERNEL_MANIFEST')
        raw = manifest_path.read_bytes()
        _require(c.digest(raw) == self.descriptor['composition_sha256'], 'ENGINE_KERNEL_COMPOSITION_CHANGED')
        manifest = strict_json(raw)
        _require(type(manifest) is dict and manifest.get('schema') == 'native-source-composition/1'
                 and manifest.get('source_execution') is False and type(manifest.get('files')) is list
                 and 0 < len(manifest['files']) <= 4096, 'ENGINE_KERNEL_MANIFEST')
        seen, members, total = set(), {}, 0
        for row in manifest['files']:
            c.fields(row, {'path', 'bytes', 'sha256'})
            name = c.relative_path(row['path']); c.sha(row['sha256'])
            _require(name.casefold() not in seen and type(row['bytes']) is int
                and 0 <= row['bytes'] <= 2 * 1024 * 1024, 'ENGINE_KERNEL_MEMBER')
            seen.add(name.casefold()); total += row['bytes']
            _require(total <= 32 * 1024 * 1024, 'ENGINE_KERNEL_BUDGET')
            path = ordinary(self.directory / name)
            _require(path.resolve().is_relative_to(self.directory.resolve()) and path.is_file()
                     and path.stat().st_size == row['bytes'], 'ENGINE_KERNEL_MEMBER_CHANGED')
            _require(c.digest(path.read_bytes()) == row['sha256'], 'ENGINE_KERNEL_MEMBER_CHANGED')
            members[name] = deepcopy(row)
        pure = []
        for filename in _MEMBERS:
            name = _PACKAGE + filename
            _require(name in members, 'ENGINE_KERNEL_MISSING_MEMBER')
            pure.append(members[name])
        model_names = [name for name in members if name.startswith('rules/') and name.endswith('/models.json')]
        matching_models = [members[name] for name in model_names
            if c.digest(c.encoded(strict_json((self.directory / name).read_bytes()))) == self.descriptor['model_pack_sha256']]
        _require(len(matching_models) == 1, 'ENGINE_KERNEL_MODEL_CHANGED')
        # 旧AST配方未搬到E：同时绑定旧文件与配方，不能继承旧算法的评价身份。
        from .ai import rule_engine
        legacy = ordinary(self.root / 'src/product_console/security/ai/rule_engine.py')
        _require(legacy.is_file() and legacy.stat().st_size <= 2 * 1024 * 1024, 'ENGINE_KERNEL_LEGACY_RECIPE')
        return {'composition_sha256': self.descriptor['composition_sha256'],
            'model_pack_sha256': self.descriptor['model_pack_sha256'], 'pure_kernel_members': pure,
            'model_member': matching_models[0], 'legacy_engine_sha256': c.digest(legacy.read_bytes()),
            'legacy_recipe_sha256': c.digest(c.encoded(rule_engine.recipe())),
            'M_adapter_sha256': c.digest(Path(__file__).read_bytes())}

    def assert_current(self):
        """每次计算及持久化前回核实际文件；旧模块缓存不能授权变化后的实现。"""
        _require(self._loaded, 'ENGINE_KERNEL_CLOSED')
        now = self._identity()
        _require(now == self._initial, 'ENGINE_KERNEL_IMPLEMENTATION_CHANGED')
        return deepcopy(now)

    @property
    def implementation_sha256(self):
        return c.digest(c.encoded(self.assert_current()))

    def close(self):
        for key in tuple(sys.modules):
            if key == self.namespace or key.startswith(self.namespace + '.'):
                sys.modules.pop(key, None)
        self._loaded = False


def load_candidate_kernel(root, descriptor):
    """descriptor仅由M注册配置提供；HTTP正文不得决定路径或代码来源。"""
    return CheckedKernel(root, descriptor)


class EngineKernelBridge:
    def __init__(self, broker, kernel, *, clock=None, mapping_provider=None):
        _require(type(kernel) is CheckedKernel and kernel._loaded, 'ENGINE_KERNEL_CHECKED_API')
        self.broker, self.kernel = broker, kernel
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.mapping_provider = mapping_provider

    def _mapping(self, item, document, now):
        """空映射是合法保守默认，不能从经验自然语言猜机制授权。"""
        if self.mapping_provider is None:
            return (), (), None
        mapping = self.mapping_provider(deepcopy(item), deepcopy(document))
        if mapping is None:
            return (), (), None
        _require(type(mapping) is ApprovedMechanismMapping and bool(mapping.identity)
            and type(mapping.reviewer) is str and bool(mapping.reviewer), 'ENGINE_KERNEL_MAPPING_TRUST')
        _require((mapping.experience_version, mapping.experience_payload_sha256, mapping.source_result_sha256,
                  mapping.target_basis_sha256) == (item['id'], item['payload_sha256'], item['source_result_sha256'],
                  c.digest(c.encoded(document['basis']))) and _aware(mapping.expires_at) > now,
                 'ENGINE_KERNEL_MAPPING_BINDING')
        _require(type(mapping.allowed_mechanisms) is tuple and len(mapping.allowed_mechanisms) <= 32
            and len(set(mapping.allowed_mechanisms)) == len(mapping.allowed_mechanisms)
            and all(type(x) is str and re.fullmatch(r'[a-z][a-z0-9-]{0,127}', x) for x in mapping.allowed_mechanisms),
            'ENGINE_KERNEL_MAPPING_VALUE')
        _require(type(mapping.references) is tuple and len(mapping.references) <= 32
            and (not mapping.allowed_mechanisms or bool(mapping.references)), 'ENGINE_KERNEL_MAPPING_REFERENCES')
        for ref in mapping.references:
            _require(type(ref) is MappingReference and type(ref.identity) is str and bool(ref.identity),
                     'ENGINE_KERNEL_MAPPING_REFERENCES')
            c.sha(ref.sha256)
        refs = tuple(self.kernel.api.package.EvidenceRef(r.identity, r.sha256) for r in mapping.references)
        public = {**asdict(mapping), 'expires_at': mapping.expires_at.isoformat()}
        return mapping.allowed_mechanisms, refs, public

    def _current(self, snapshot_id, task_id, version):
        self.kernel.assert_current()
        document = EngineExperienceView(self.broker).view(snapshot_id, task_id)
        _require(document.get('state') == 'available' and document.get('workspace') == self.broker.store.workspace,
                 'ENGINE_KERNEL_EXPERIENCE_PENDING')
        unsigned = {key: value for key, value in document.items() if key != 'handoff_sha256'}
        actual = c.digest(c.encoded(unsigned))
        # 当前M/E实件codec相同；不改写原hash。未来不同时报冲突，不掩盖身份变化。
        _require(document.get('handoff_sha256') == actual == self.kernel.api.types.digest_value(unsigned),
                 'ENGINE_KERNEL_HANDOFF_CODEC_CHANGED')
        items = [row for row in document['items'] if row['id'] == version]
        _require(len(items) == 1, 'ENGINE_KERNEL_EXPERIENCE_NOT_CURRENT')
        item = items[0]; now = _aware(self.clock())
        expires = _aware(datetime.fromisoformat(item['expires_at']))
        _require(expires > now, 'ENGINE_KERNEL_EXPERIENCE_EXPIRED')
        mechanisms, refs, mapping = self._mapping(item, document, now)
        source_check = {'experience_version': version, 'experience_payload_sha256': item['payload_sha256'],
            'source_job': item['source_job'], 'source_result_sha256': item['source_result_sha256'],
            'source_basis': item['basis'], 'target_basis': document['basis'],
            'M_handoff_sha256': actual, 'E_handoff_sha256': actual, 'codec': 'canonical-json-utf8-no-newline',
            'checked_at': now.isoformat(), 'mapping': mapping}
        until = min(now + timedelta(minutes=2), expires)
        if mapping is not None:
            until = min(until, datetime.fromisoformat(mapping['expires_at']))
        permit = self.kernel.api.package.ExperiencePermit(workspace=document['workspace'], experience_version=version,
            experience_payload_sha256=item['payload_sha256'], source_result_sha256=item['source_result_sha256'],
            basis_sha256=c.digest(c.encoded(document['basis'])), handoff_sha256=actual,
            source_check_sha256=c.digest(c.encoded(source_check)), checked_at=now, valid_until=until,
            current_state='approved_current_source_verified', allowed_mechanisms=mechanisms, mapping_references=refs)
        return document, item, now, permit, source_check

    def propose(self, snapshot_id, task_id, experience_version, intent=None):
        """实时读取而非旧交接回放；只返回数据草稿DTO，由M另行保存、评价。"""
        document, item, now, permit, source_check = self._current(snapshot_id, task_id, experience_version)
        typed_intent = None
        if intent is not None:
            c.fields(intent, {'mechanism', 'language', 'exception_codes', 'targets'})
            _require(type(intent['exception_codes']) is list and type(intent['targets']) is list, 'ENGINE_KERNEL_INTENT')
            typed_intent = self.kernel.api.package.Intent(intent['mechanism'], intent['language'],
                tuple(intent['exception_codes']), tuple(intent['targets']))
        identity = self.kernel.api.package.KernelIdentity(self.kernel.api.types.VERSION, self.kernel.implementation_sha256)
        try:
            experience = self.kernel.api.adapter.from_m_handoff(document, experience_version, permit)
            draft = self.kernel.api.propose(experience, permit, typed_intent, identity, now=now)
        except (ValueError, TypeError) as exc:
            c.fail('ENGINE_KERNEL_CONTRACT', 'E纯核拒绝当前输入：' + str(exc)[:180], 409)
        # 计算后再取当前来源，防撤回/换版竞争；有限窗口不能取代当前状态。
        fresh, _, fresh_now, fresh_permit, fresh_check = self._current(snapshot_id, task_id, experience_version)
        _require(permit.checked_at <= fresh_now < permit.valid_until, 'ENGINE_KERNEL_PERMIT_EXPIRED_DURING_COMPUTE')
        _require(fresh['handoff_sha256'] == document['handoff_sha256']
            and fresh_permit.allowed_mechanisms == permit.allowed_mechanisms
            and fresh_permit.mapping_references == permit.mapping_references
            and fresh_check['mapping'] == source_check['mapping'], 'ENGINE_KERNEL_SOURCE_CHANGED_DURING_COMPUTE')
        self.kernel.assert_current()
        return {'schema': 'security-engine-experience-proposal/1', 'bridge_version': VERSION,
            'workspace': document['workspace'], 'snapshot_id': snapshot_id, 'task_id': document['task_id'],
            'experience_version': experience_version, 'experience_payload_sha256': item['payload_sha256'],
            'source_result_sha256': item['source_result_sha256'], 'source_basis': deepcopy(item['basis']),
            'target_basis': deepcopy(document['basis']), 'M_handoff_sha256': document['handoff_sha256'],
            'E_handoff_sha256': permit.handoff_sha256, 'codec_identity': 'M-and-E-identical-canonical-json-utf8-no-newline',
            'current_check': source_check, 'permit_checked_at': now.isoformat(), 'permit_valid_until': permit.valid_until.isoformat(),
            'allowed_mechanisms': list(permit.allowed_mechanisms), 'kernel': asdict(identity),
            'implementation': self.kernel.assert_current(), 'draft': asdict(draft), 'decision': draft.decision,
            'executable': False, 'production_admission': False, 'source_execution': False, 'model_calls': 0,
            'notice': '仅经验草稿分类；目标analysis basis仍为准确历史，I2纯核身份不表示I2源码检测已获准。'}
