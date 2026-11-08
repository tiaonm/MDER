# 规则阶段的封闭传输契约，复用B1原字节坐标；静态候选不升级为安全确认，也不替代B2语义契约。
"""Closed rule-stage extension; reuses B1 bytes/positions, never replaces B2."""
from dataclasses import dataclass
from hashlib import sha256
import json
import re

COMPONENT_VERSION = '0.1.0-rc1'
JOB_SCHEMA = 'se.rule_job/1'
RESULT_SCHEMA = 'se.rule_result/1'
CANDIDATE_SCHEMA = 'se.rule_candidate/1'
MAX_CANDIDATES = 10000


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf8')


def digest(value):
    return sha256(value if type(value) is bytes else canonical(value)).hexdigest()


def require(value, code):
    if not value:
        raise ValueError(code)


# 字段集合必须完全相等，拒绝缺字段和未知字段，不猜兼容别名。
def closed(value, names):
    require(type(value) is dict and set(value) == set(names), 'RULE_CLOSED_FIELDS')


def path(value):
    require(type(value) is str and 0 < len(value) <= 512 and '\\' not in value
            and not value.startswith('/') and ':' not in value
            and all(x not in ('', '.', '..') for x in value.split('/')), 'RULE_SOURCE_PATH')
    return value


# 每条源清单核相对路径、精确摘要、大小和支持语言；实际字节由后续位置／准入核验。
def source_entry(value):
    closed(value, ('path', 'bytes', 'sha256', 'language'))
    path(value['path'])
    require(type(value['bytes']) is int and 0 <= value['bytes'] <= 2097152, 'RULE_FILE_LIMIT')
    require(type(value['sha256']) is str and re.fullmatch('[0-9a-f]{64}', value['sha256']), 'RULE_FILE_SHA')
    require(value['language'] in ('python', 'javascript'), 'RULE_LANGUAGE')
    return value


@dataclass(frozen=True)
class RuleJob:
    task_id: str
    workspace: str
    snapshot_id: str
    project_id: str
    files: tuple
    rule_pack_sha256: str
    model_pack_sha256: str
    composition_sha256: str
    selected_rules: tuple

    # 固定身份、源集合预算、规则选择和禁止源码执行声明，不由引擎结果反向修改本次输入。
    @classmethod
    def parse(cls, value):
        closed(value, ('schema', 'task_id', 'workspace', 'snapshot_id', 'project_id', 'files', 'rule_pack_sha256',
                       'model_pack_sha256', 'composition_sha256', 'selected_rules', 'source_execution'))
        require(value['schema'] == JOB_SCHEMA and value['source_execution'] is False, 'RULE_JOB_SCHEMA')
        for name in ('task_id', 'workspace', 'snapshot_id', 'project_id'):
            require(type(value[name]) is str and 0 < len(value[name]) <= 256, 'RULE_JOB_ID')
        for name in ('rule_pack_sha256', 'model_pack_sha256', 'composition_sha256'):
            require(type(value[name]) is str and re.fullmatch('[0-9a-f]{64}', value[name]), 'RULE_JOB_SHA')
        require(type(value['files']) is list and 1 <= len(value['files']) <= 5000, 'RULE_JOB_FILES')
        rows = tuple(source_entry(row) for row in value['files'])
        require(len({r['path'] for r in rows}) == len(rows) and sum(r['bytes'] for r in rows) <= 104857600, 'RULE_JOB_INVENTORY')
        selected = value['selected_rules']
        require(type(selected) is list and 1 <= len(selected) <= 100
                and all(type(x) is str and re.fullmatch('[a-z][a-z0-9._-]{0,95}', x) for x in selected)
                and len(set(selected)) == len(selected), 'RULE_JOB_SELECTION')
        return cls(value['task_id'], value['workspace'], value['snapshot_id'], value['project_id'], rows,
                   value['rule_pack_sha256'], value['model_pack_sha256'], value['composition_sha256'], tuple(selected))


# 沿既定B1形状核原大小／摘要及UTF-8字节端点，BOM和CRLF属于原坐标，不补造缺失位置。
def validate_span(span, entry, raw):
    """Raw-byte coordinates, including BOM/CRLF; never infer a missing point."""
    require(type(span) is dict and span.get('schema') == 'se.source_span/1', 'RULE_SPAN_SCHEMA')
    # Reuse the complete B1 source span shape; not an alternate coordinate DTO.
    closed(span, ('schema','protocol_version','workspace_id','project_id','snapshot_id','path','file_sha256',
                  'start_byte','end_byte','start_line','end_line','start_column_byte','end_column_byte'))
    require(span['protocol_version']=='1.0.0-rc1','RULE_SPAN_VERSION')
    require(span.get('path') == entry['path'] and span.get('file_sha256') == entry['sha256']
            and len(raw) == entry['bytes'] and digest(raw) == entry['sha256'], 'RULE_SPAN_SOURCE')
    lo, hi = span.get('start_byte'), span.get('end_byte')
    require(type(lo) is int and type(hi) is int and 0 <= lo < hi <= len(raw), 'RULE_SPAN_RANGE')
    for offset, line, column in [(lo, span.get('start_line'), span.get('start_column_byte')),
                                  (hi, span.get('end_line'), span.get('end_column_byte'))]:
        prefix = raw[:offset]
        prefix.decode('utf-8-sig')
        actual_line = prefix.count(b'\n') + 1
        actual_col = offset - (prefix.rfind(b'\n') + 1)
        require(type(line) is int and type(column) is int and line == actual_line and column == actual_col, 'RULE_SPAN_POINT')
    raw[lo:hi].decode('utf8')
    return span


@dataclass(frozen=True)
class RuleCandidate:
    """Owned canonical bytes are immutable; source-byte checks stay at admission."""
    encoded_bytes: bytes

    # 只接受candidate_only与必须复核的静态证据，runtime_trace及security_confirmation固定为False。
    @classmethod
    def parse(cls, row):
        closed(row, ('schema','id','fingerprint','source_token','rule_id','cwe','summary','reason','repair','severity',
            'source','start','end','sink_location','input_location','source_model','sink_model','conditions',
            'evidence','classification','review_required','workspace','snapshot_id','rule_pack_sha256','model_pack_sha256'))
        require(row['schema']==CANDIDATE_SCHEMA and row['classification']=='candidate_only' and row['review_required']is True,'RULE_CANDIDATE_SCHEMA')
        for key in ('id','fingerprint','rule_id','cwe','summary','reason','repair','workspace','snapshot_id','rule_pack_sha256','model_pack_sha256'):
            require(type(row[key])is str and 0<len(row[key])<=4000,'RULE_CANDIDATE_TEXT')
        require(row['source_token']is None or type(row['source_token'])is str and re.fullmatch('source:[0-9a-f]{64}',row['source_token']),'RULE_SOURCE_TOKEN')
        closed(row['source'],('path','bytes','sha256'));path(row['source']['path'])
        require(row['severity']in ('high','medium','low'),'RULE_CANDIDATE_SEVERITY')
        require(type(row['conditions'])is list and len(row['conditions'])<=100 and all(type(x)is str and len(x)<=4000 for x in row['conditions']),'RULE_CONDITIONS')
        evidence=row['evidence'];closed(evidence,('format','paths','gaps','state','runtime_trace','security_confirmation'))
        require(evidence['format']=='native-static-path/v1' and evidence['runtime_trace']is False and evidence['security_confirmation']is False,'RULE_STATIC_EVIDENCE')
        require(evidence['state']in ('partial_static','model_supported_static') and type(evidence['paths'])is list and len(evidence['paths'])<=8,'RULE_STATIC_PATHS')
        require(type(evidence['gaps'])is list and len(evidence['gaps'])<=1000 and all(type(x)is str and len(x)<=4000 for x in evidence['gaps']),'RULE_EVIDENCE_GAPS')
        for route in evidence['paths']:
            require(type(route)is list and 1<=len(route)<=256,'RULE_PATH_STEPS')
            for step in route:
                closed(step,('id','operation','location','model_refs','summary_refs','unknown_reasons'))
                require(type(step['id'])is str and type(step['operation'])is str,'RULE_STEP_IDENTITY')
                for key in ('model_refs','summary_refs','unknown_reasons'):
                    require(type(step[key])is list and len(step[key])<=1000 and all(type(x)is str and len(x)<=4000 for x in step[key]),'RULE_STEP_REFERENCES')
        return cls(canonical(row))

    def as_dict(self):return json.loads(self.encoded_bytes)


@dataclass(frozen=True)
class RuleResult:
    encoded_bytes: bytes

    # 核结果边界、停止原因和候选计数，再逐候选验证；部分静态分析不等于业务或安全结论。
    @classmethod
    def parse(cls, row):
        closed(row, ('schema','engine','engine_version','rule_stage_version','task_id','workspace','snapshot_id','source_execution',
            'security_confirmation','rule_pack_sha256','model_pack_sha256','composition_sha256','selected_rules',
            'analysis_state','control_stop','observations','observation_count','coverage','tool_errors','diagnostics',
            'model_activations','sanitizer_suppressed_path_count','gaps','limits','elapsed_ms'))
        require(row['schema']==RESULT_SCHEMA and row['engine']=='native-sast' and row['source_execution']is False
            and row['security_confirmation']is False,'RULE_RESULT_SCHEMA')
        require(row['analysis_state']in ('complete','partial') and row['control_stop']in (None,'cancelled','job_deadline'),'RULE_RESULT_STATE')
        require(type(row['observations'])is list and len(row['observations'])<=MAX_CANDIDATES
            and type(row['observation_count'])is int and row['observation_count']==len(row['observations']),'RULE_RESULT_COUNT')
        require(type(row['coverage'])is list and 1<=len(row['coverage'])<=5000,'RULE_RESULT_COVERAGE')
        for candidate in row['observations']:RuleCandidate.parse(candidate)
        return cls(canonical(row))

    def as_dict(self):return json.loads(self.encoded_bytes)
