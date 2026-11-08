# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Explicit source-review decisions, bound to the eight retained observations."""
import json
from pathlib import Path
import sys
from hashlib import sha256
ROOT = Path(__file__).resolve().parents[2]
HOME = ROOT / 'runtime/d109/source-review-20261103-v1'
TASKS = ('st-1bf6487b1f6d57c6841d95949dec879f', 'st-869d05b381d65bd3b2495ad65f9d268b')


def sha(raw): return sha256(raw).hexdigest()


def make():
    notes = {
        ('introduction/mitre.py', 158): ('密码安全用途', 'MD5结果随后作为CSRF_user_tbl密码条件参与身份查询，不是缓存或非安全校验。',
            [('introduction/mitre.py', 152, 159, 'password=password')]),
        ('introduction/mitre.py', 215): ('外部表达式', 'POST字段先读取再进入eval，当前函数内没有先于解释的可信映射或数据格式解析。',
            [('introduction/mitre.py', 212, 216, 'eval(expression)')]),
        ('introduction/mitre.py', 230): ('跨函数命令文本', 'POST来源在调用者拼接后传入command_out；被调函数显式shell=True。静态调用关系保留，不宣称目标环境可用。',
            [('introduction/mitre.py', 229, 231, 'shell=True'), ('introduction/mitre.py', 234, 239, 'command_out(command)')]),
        ('introduction/views.py', 954): ('外部请求地址', 'POST下标取得的url直接交给requests.get；认证装饰器不是目标地址约束。网络与重定向行为未运行。',
            [('introduction/views.py', 946, 957, 'requests.get(url)')]),
        ('introduction/views.py', 1017): ('密码安全用途', 'MD5结果随后作为CF_user密码条件参与查询，不适用“仅算法名称/用途未知”的解除理由。',
            [('introduction/views.py', 1009, 1019, 'password=password')]),
        ('app/routes/contributions.js', 24): ('preTax', 'eval在数值和范围校验之前执行；注释中的parseInt修复没有生效。路由注册存在，实际身份与字符串输入条件仍需部署证据。',
            [('app/routes/contributions.js', 20, 37, 'eval(req.body.preTax)'), ('app/routes/index.js', 1, 180, 'contributionsHandler.handleContributionsUpdate')]),
        ('app/routes/contributions.js', 25): ('afterTax', 'afterTax外部字段先进入eval；后续isNaN不是先行代码解释防护。未用普通数值输入证明整个输入域安全。',
            [('app/routes/contributions.js', 20, 37, 'eval(req.body.afterTax)')]),
        ('app/routes/contributions.js', 26): ('roth', 'roth外部字段先进入eval；同一处理器的三个不同字段保留独立观察，不合并成一个漏洞数。',
            [('app/routes/contributions.js', 20, 37, 'eval(req.body.roth)')]),
    }
    rows = []
    for tid in TASKS:
        folder = ROOT / 'runtime/security/v1/tasks' / tid
        body = (folder / 'stdout.json').read_bytes(); value = json.loads(body)
        for at, row in enumerate(value['observations']):
            source = row['source']; path = source['path']; line = row['start']['line']
            raw = (folder / 'job/source' / path).read_bytes()
            assert len(raw) == source['bytes'] and sha(raw) == source['sha256']
            name, reason, proofs = notes[(path, line)]
            evidence = []
            for name_, start, end, needle in proofs:
                b = (folder / 'job/source' / name_).read_bytes()
                lines = b.decode('utf-8-sig').splitlines()
                end = min(end, len(lines)); segment = '\n'.join(lines[start-1:end])
                assert needle in segment, (name_, start, end)
                evidence.append({'path': name_, 'bytes': len(b), 'sha256': sha(b), 'start_line': start,
                    'end_line': end, 'required_source_fact': needle})
            rows.append({'id': 'D109-R' + str(len(rows)+1).zfill(2), 'task_id': tid, 'snapshot_id': value['snapshot_id'],
                'workspace': value['workspace'], 'fingerprint': row['fingerprint'], 'rule_id': row['rule_id'],
                'rule_pack_sha256': value['rule_pack_sha256'], 'model_pack_sha256': value['model_pack_sha256'],
                'source': source, 'line': line, 'input_location': row['input_location'], 'sink_location': row['sink_location'],
                'raw_ref': {'path': str((folder / 'stdout.json').relative_to(ROOT).as_posix()), 'bytes': len(body), 'sha256': sha(body),
                            'pointer': '/observations/' + str(at)},
                'decision': 'retain_candidate', 'origin': 'source_review', 'context': name, 'reason': reason,
                'evidence': evidence, 'false_positive_basis': None,
                'unverified': ['未启动目标应用、未运行目标源代码、未确认实际可达性/输入域/部署条件',
                               '源码依据复核，不是独立人工审查或漏洞确认；不据此计算准确率']})
    assert len(rows) == 8
    report = {'schema': 'd109-source-review/1', 'status': 'source_review_complete', 'items': rows,
              'counts': {'reviewed': 8, 'retain_candidate': 8, 'false_positive': 0},
              'accuracy': None, 'accuracy_reason': '没有完整独立预期或未发现问题分母；0个已证误报不是100%准确率。',
              'source_execution': False, 'target_apps_started': False, 'model_calls': 0}
    out = HOME / 'source-review.json'
    with out.open('x', encoding='utf8') as f: json.dump(report, f, ensure_ascii=False, indent=2)
    print(json.dumps(report['counts']))


if __name__ == '__main__': make()
