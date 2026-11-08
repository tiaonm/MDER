"""原创开发资料，仅检验纯算法；不代表真实批准、独立保留集或模型调用。"""
from datetime import datetime, timezone, timedelta
from security_engine.experience.types import *

NOW = datetime(2026, 11, 5, 0, 0, tzinfo=timezone.utc)


def fixture():
    e = Experience('dev-exp:1', 'dev-exp', 1, 'development-workspace', 'risk_pattern', ('python',),
        'a'*64, 'b'*64, 'c'*64, ('仅适用于经核定的请求来源关系。',), ('正常常量不能当输入。',),
        (EvidenceRef('development-source-result', 'd'*64),), NOW + timedelta(days=1), 'operator')
    p = ExperiencePermit(e.workspace, e.version, e.payload_sha256, e.source_result_sha256, e.basis_sha256,
        'f'*64, '9'*64, NOW, NOW + timedelta(minutes=5), 'approved_current_source_verified',
        ('request-code-write', 'sql-query-structure', 'outbound-destination', 'shell-command-text'),
        (EvidenceRef('explicit-synthetic-mapping-for-algorithm-tests-only', '6'*64),))
    k = KernelIdentity(VERSION, 'e'*64)
    return e, p, k
