"""第二次具名续跑只补资源阻断的接续身份，原预算、签名与JS单项重试仍由v1核验。"""
import argparse
import hashlib
import importlib.util
from pathlib import Path

PLAN_PATH = 'runtime/d140/rearm-20261107-02/plan.json'
WRAPPER_PATH = 'tools/standalone_rearm_v2/d140_entry.py'
V1_PATH = 'tools/standalone_rearm_v1/d140_entry.py'
V1_SHA256 = 'f09327c2da6b5a8035a265c129d46249157a9aeb5eb136522a0c347a319e2dd9'
PREVIOUS_ATTEMPT_PATH = 'runtime/d140/rearm-20261107-01/consumed.json'
PREVIOUS_PLAN_SHA256 = 'fa6e26b9b065a1a62fa44aa97b78500e9831af38b9607dbf3d23bb9710fd4e7a'
PREVIOUS_RESULT_PATH = 'runtime/d140/run-20261107-023313-192b4d/result.json'


def _load_v1(root):
    """先核已验v1的准确字节再加载；不调用同名但未经身份核对的入口。"""
    path = (Path(root).resolve() / V1_PATH).resolve()
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != V1_SHA256:
        raise ValueError('D140_REARM_V2_V1_CHANGED')
    spec = importlib.util.spec_from_file_location('_d140_rearm_v1_bound', path)
    module = importlib.util.module_from_spec(spec)
    # 只执行刚验过的内存字节，避免校验和实际加载分别读到不同版本。
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def _configured_v1(root):
    v1 = _load_v1(root)
    original_verify = v1.verify_plan
    v1.PLAN_PATH = PLAN_PATH

    def checked(root, plan_path, sha256):
        plan = original_verify(root, plan_path, sha256)
        wrapper = plan['entry_wrapper_ref']
        v1.require(wrapper['path'] == WRAPPER_PATH
                   and v1.location(root, wrapper['path']) == Path(__file__).resolve(), 'V2_WRAPPER_LOCATION')
        v1.read_ref(root, wrapper)
        previous = plan['previous_attempt_ref']
        v1.require(previous['path'] == PREVIOUS_ATTEMPT_PATH, 'V2_PREVIOUS_ATTEMPT_PATH')
        attempt = v1.document(v1.read_ref(root, previous))
        v1.require(attempt.get('schema') == 'd140-explicit-rearm-consumed/1'
                   and attempt.get('plan_sha256') == PREVIOUS_PLAN_SHA256
                   and attempt.get('automatic_retry') is False
                   and attempt.get('execution_accepted') is False, 'V2_PREVIOUS_ATTEMPT')
        previous = plan['previous_result_ref']
        v1.require(previous['path'] == PREVIOUS_RESULT_PATH, 'V2_PREVIOUS_RESULT_PATH')
        result = v1.document(v1.read_ref(root, previous))
        # 原轮确实未派发、资源已闭合，不能把实际断言失败换皮当作资源重试。
        v1.require(result.get('status') == 'blocked_resource' and result.get('stages') == []
                   and type(result.get('Docker_commands_D140_cumulative')) is int
                   and result['Docker_commands_D140_cumulative'] == 20
                   and result.get('passed') is False and result.get('resources_released') is True,
                   'V2_PREVIOUS_NOT_RESOURCE_ONLY')
        return plan

    v1.verify_plan = checked
    return v1


def verify_plan(root, plan_path, sha256):
    return _configured_v1(root).verify_plan(root, plan_path, sha256)


def run(root, plan_path, sha256):
    # v1原run在02目录CreateNew消费；01标记和所有原结果保持原字节。
    return _configured_v1(root).run(root, plan_path, sha256)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--plan', required=True)
    parser.add_argument('--plan-sha256', required=True)
    parser.add_argument('--agent', action='store_true')
    args = parser.parse_args()
    return run(Path(__file__).resolve().parents[2], args.plan, args.plan_sha256)


if __name__ == '__main__':
    raise SystemExit(main())
