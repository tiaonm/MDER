"""D143 r2：只修派生诊断元数据的写入/回放互认，原生任务与判据不变。"""
import argparse
import hashlib
import importlib.util
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
for _part in ('', 'src', 'tests', 'tests/verification'):
    sys.path.insert(0, str(ROOT / _part))
ENTRY = {'path': 'tests/verification/d143/entry.py', 'bytes': 14907,
    'sha256': '32cca2a25b129d403d6725ec0ca455324f3eccd11a6bff2385ea5ffefe66a116'}
PREVIOUS_BINDING = {'path': 'runtime/d143/actual-binding.json', 'bytes': 267117,
    'sha256': 'c5f68afd109339d6a117b41b6904c795af181cb2fbade3bf04e3f9a4bdd76ac0'}
PREVIOUS_WALL = {'path': 'runtime/d143/run-20261107-153342-bfa2a4/wall-accounting.json', 'bytes': 207,
    'sha256': 'f8c747b30aa59b4b67af9b2e8d8787a49ae9984926ec7f348dbbbb856e84cfd7'}
DIAGNOSTIC_SCHEMA = 'd142-evaluation-diagnostics/1'
DERIVED_SCHEMAS = frozenset((DIAGNOSTIC_SCHEMA, 'd134-native-reference-comparison/1',
                            'd140-native-regression-comparison/1'))
METADATA = {'authority': 'D143', 'acceptance_method': 'possible-static-acceptance/0.1.0-rc1',
            'native_execution_authority': 'D142', 'product_version': '0.35.0rc4'}


def require(value, code):
    if not value:
        raise ValueError('D143_R2_' + code)


def load_entry(root=ROOT):
    path = Path(root) / ENTRY['path']; raw = path.read_bytes()
    require(len(raw) == ENTRY['bytes'] and hashlib.sha256(raw).hexdigest() == ENTRY['sha256'],
            'FROZEN_ENTRY_CHANGED')
    spec = importlib.util.spec_from_file_location('_d143_r2_frozen_entry', path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def projected(value):
    """只投影三种具名派生schema；字段冲突拒绝，原始Job/raw/public一律不改。"""
    if type(value) is not dict or value.get('schema') not in DERIVED_SCHEMAS:
        return value
    require(all(key not in value or value[key] == expected for key, expected in METADATA.items()),
            'DIAGNOSTIC_METADATA_CONFLICT')
    return {**value, **METADATA}


def install_projection(r):
    encoded, put = r.encoded, r.put
    r.encoded = lambda value: encoded(projected(value))
    # 必须在旧put覆盖元数据之前核冲突；仅改encoded不足以保证这一点。
    r.put = lambda path, value: put(path, projected(value))


def extra_wall(r):
    value = r.document(r.read_ref(PREVIOUS_WALL))
    require(type(value.get('seconds')) in (int, float) and value['seconds'] >= 0, 'PRIOR_WALL_VALUE')
    return value['seconds']


def verify_binding(parent, r, home, expected_sha256):
    """沿原验证门逐SHA核验；唯一变化是self指本次r2，旧c5是必须保留的输入。"""
    require(type(expected_sha256) is str and re.fullmatch('[0-9a-f]{64}',expected_sha256),'BINDING_SHA')
    path=home/'actual-binding.json'
    require(r.sha(path)==expected_sha256,'BINDING_CHANGED')
    value=r.document(path.read_bytes())
    require(value.get('schema')=='d143-possible-risk-continuation-binding/1'
            and value.get('method')==parent.METHOD and value.get('parent_binding')==parent.PARENT_BINDING
            and value.get('parent_entry')==parent.PARENT_ENTRY,'BINDING_IDENTITY')
    own=path.relative_to(r.ROOT).as_posix(); identities={}
    for row in value['files']+value['inputs']:
        require(row['path'] not in ('Run-Semantic-Acceptance.cmd',own),'RAW_SELF_REFERENCE')
        require(row['path'] not in identities or identities[row['path']]==row,'MIXED_IDENTITIES')
        identities[row['path']]=row; r.read_ref(row)
    copied_plan=(home/'continuation-plan.json').relative_to(r.ROOT).as_posix()
    required={'runtime/d143/continuation-plan.json',copied_plan,'tests/verification/d143/entry.py',
              'tests/verification/d143/possible_checks.py','tests/verification/d143/replay_revision1.py'}
    require(required<=identities.keys(),'AUTHORITY_NOT_BOUND')
    require(PREVIOUS_BINDING in value['inputs'] and PREVIOUS_WALL in value['inputs'],'PRIOR_ACCEPTANCE_NOT_BOUND')
    r.read_ref(PREVIOUS_BINDING); extra_wall(r)
    require(parent.launcher_matches((r.ROOT/'Run-Semantic-Acceptance.cmd').read_bytes(),expected_sha256,
                                     value['launcher_masked_sha256']),'NEW_LAUNCHER_CHANGED')
    raw=(home/'continuation-plan.json').read_bytes()
    require(raw==(r.ROOT/'runtime/d143/continuation-plan.json').read_bytes(),'PLAN_COPY_CHANGED')
    parent.validate_plan(r,home,r.document(raw))
    return value


def runtime(root=ROOT):
    root, parent = Path(root).resolve(), load_entry(root)
    r, a = parent.runtime(root)
    install_projection(r)
    home = root / 'runtime/d143/r2'
    a.HOME = home
    old_wall = a.wall_spent

    def verify(binding_sha256):
        return verify_binding(parent,r,home,binding_sha256)

    a.verify_binding = verify
    # 原closure已算D142149.766及新home墙钟；只再加旧D14340.766一次，不归零/不重复叠加。
    a.wall_spent = lambda current: old_wall(current) + extra_wall(r)
    return r, a


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--binding-sha256', required=True)
    parser.add_argument('--agent', action='store_true')
    args = parser.parse_args()
    _, a = runtime()
    return a.run('all', args.binding_sha256)


if __name__ == '__main__':
    raise SystemExit(main())
