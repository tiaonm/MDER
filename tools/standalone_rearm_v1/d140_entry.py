"""D140具名一次续跑：只隔离已后验释放的控制器丢失任务，不放行任何分析成功。"""
import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sys
from unittest.mock import patch

PLAN_PATH = 'runtime/d140/rearm-20261107-01/plan.json'
BINDING_PATH = 'runtime/d140/actual-binding.json'
BINDING_SHA256 = 'f78e0cdcb9252ce231298612c899c70b618ac65d31a53c40cb98e2211a66f120'
ORIGINAL_ENTRY_SHA256 = '8e7b6fa6c52fd5892a87371ced190338a9303cb3975b8542aa00f700e8c411e4'
LAUNCHER_PATH = 'Run-Semantic-Acceptance.cmd'
WRAPPER_PATH = 'tools/standalone_rearm_v1/d140_entry.py'
SKIPPED_DIRECTORY = ('runtime/d140/models/run-native-models-20261107-012659-1d18f7/'
                     'projects/e0013-javascript-models')


def require(value, code):
    if not value:
        raise ValueError('D140_REARM_' + code)


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def document(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, 'DUPLICATE_JSON_KEY')
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError('D140_REARM_NONFINITE_JSON')))


def location(root, relative):
    require(type(relative) is str and relative and '\\' not in relative and ':' not in relative
            and '\x00' not in relative, 'RELATIVE_PATH')
    parts = PurePosixPath(relative)
    require(not parts.is_absolute() and '..' not in parts.parts and parts.as_posix() == relative, 'RELATIVE_PATH')
    path = (Path(root) / relative).resolve()
    require(path.is_relative_to(Path(root).resolve()), 'PATH_ESCAPE')
    return path


def read_ref(root, reference):
    require(type(reference) is dict and set(reference) == {'path', 'bytes', 'sha256'}
            and type(reference['bytes']) is int and reference['bytes'] >= 0
            and type(reference['sha256']) is str and re.fullmatch('[0-9a-f]{64}', reference['sha256']), 'REFERENCE')
    raw = location(root, reference['path']).read_bytes()
    require(len(raw) == reference['bytes'] and digest(raw) == reference['sha256'], 'REFERENCE_CHANGED')
    return raw


def verify_plan(root, plan_path, sha256):
    """逐字节核旧绑定；唯一CMD按单一摘要槽屏蔽，不产生互相引用的摘要循环。"""
    root = Path(root).resolve()
    supplied = Path(plan_path)
    path = (supplied if supplied.is_absolute() else root / supplied).resolve()
    require(path == location(root, PLAN_PATH), 'PLAN_LOCATION')
    require(type(sha256) is str and re.fullmatch('[0-9a-f]{64}', sha256), 'PLAN_SHA')
    raw = path.read_bytes()
    require(digest(raw) == sha256, 'PLAN_CHANGED')
    plan = document(raw)
    require(type(plan) is dict and plan.get('schema') == 'd140-explicit-rearm/1', 'PLAN_SCHEMA')
    original = plan['original_binding']
    require(original['path'] == BINDING_PATH and original['sha256'] == BINDING_SHA256, 'ORIGINAL_BINDING')
    binding = document(read_ref(root, original))
    require(binding.get('version') == '0.35.0rc2', 'VERSION')
    backup = plan['original_entry_backup']
    require(backup['sha256'] == ORIGINAL_ENTRY_SHA256, 'ORIGINAL_ENTRY')
    read_ref(root, backup)
    wrapper = plan['wrapper_ref']
    require(wrapper['path'] == WRAPPER_PATH
            and location(root, wrapper['path']) == Path(__file__).resolve(), 'WRAPPER_LOCATION')
    read_ref(root, wrapper)
    launcher = location(root, LAUNCHER_PATH).read_bytes()
    require(launcher.count(sha256.encode('ascii')) == 1, 'LAUNCHER_DIGEST_SLOT')
    masked = launcher.replace(sha256.encode('ascii'), b'0' * 64)
    require(digest(masked) == plan.get('launcher_masked_sha256'), 'LAUNCHER_CHANGED')
    found_launcher = False
    for item in binding['files'] + binding['inputs']:
        if item['path'] == LAUNCHER_PATH:
            require(item['sha256'] == ORIGINAL_ENTRY_SHA256, 'ORIGINAL_ENTRY')
            found_launcher = True
        else:
            read_ref(root, item)
    require(found_launcher, 'LAUNCHER_NOT_BOUND')
    closure = document(read_ref(root, plan['closure_ref']))
    require(closure.get('released') is True and closure.get('capture_complete') is False
            and closure.get('execution_accepted') is False, 'CLOSURE_NOT_RELEASE_ONLY')
    skipped = plan['skipped_project']
    require(skipped['directory'] == SKIPPED_DIRECTORY, 'SKIPPED_DIRECTORY')
    require(skipped['request_ref']['path'] == SKIPPED_DIRECTORY + '/request.json'
            and skipped['signature_ref']['path'] == SKIPPED_DIRECTORY + '/project-signature.json', 'SKIPPED_REFERENCES')
    request = document(read_ref(root, skipped['request_ref']))
    signature = document(read_ref(root, skipped['signature_ref']))
    require(request['id'] == skipped['task_id'] and request['scope_sha256'] == request['plan_sha256']
            == signature['approved_scope_sha256'] == skipped['scope_sha256'], 'SKIPPED_IDENTITY')
    require(not (location(root, SKIPPED_DIRECTORY) / 'execution-result.json').exists(), 'SKIPPED_EXECUTION_EXISTS')
    return plan


def runtime(root):
    for part in ('', 'src', 'tests', 'tests/verification'):
        sys.path.insert(0, str(Path(root) / part))
    from verification.d140 import acceptance, runner
    return acceptance, runner


def run(root, plan_path, sha256):
    """先CreateNew消费本次授权；只跳过精确的已释放失败任务，其他held及原通过校验不动。"""
    root = Path(root).resolve()
    plan = verify_plan(root, plan_path, sha256)
    consumed = location(root, PLAN_PATH).parent / 'consumed.json'
    with consumed.open('xb') as stream:
        stream.write(encoded({'schema': 'd140-explicit-rearm-consumed/1', 'plan_sha256': sha256,
                              'automatic_retry': False, 'execution_accepted': False}))
    acceptance, runner = runtime(root)
    original_core = runner.core
    skipped = plan['skipped_project']

    def rearmed_core(*args, **kwargs):
        module, scope = original_core(*args, **kwargs)
        original_prior = module.prior_project

        def prior_project(project, value, install):
            try:
                return original_prior(project, value, install)
            except module.PriorProjectHeld as error:
                # 不按项目名泛化豁免：任务、原件、计划、签名和新释放回读缺一即维持held。
                if Path(error.directory).resolve() != location(root, skipped['directory']):
                    raise
                request = document(read_ref(root, skipped['request_ref']))
                signature = document(read_ref(root, skipped['signature_ref']))
                if (request['id'] != skipped['task_id'] or digest(encoded(value)) != skipped['scope_sha256']
                        or signature != module.project_signature(project, value, install)
                        or module.release_proof(error.directory, request).get('released') is not True
                        or (Path(error.directory) / 'execution-result.json').exists()):
                    raise
                return None

        module.prior_project = prior_project
        return module, scope

    def checked_binding():
        verify_plan(root, plan_path, sha256)
        return document(read_ref(root, plan['original_binding']))

    with ExitStack() as stack:
        stack.enter_context(patch.object(acceptance, 'verify_binding', checked_binding))
        stack.enter_context(patch.object(runner, 'core', rearmed_core))
        return acceptance.main()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--plan', required=True)
    parser.add_argument('--plan-sha256', required=True)
    parser.add_argument('--agent', action='store_true')
    args = parser.parse_args()
    return run(Path(__file__).resolve().parents[2], args.plan, args.plan_sha256)


if __name__ == '__main__':
    raise SystemExit(main())
