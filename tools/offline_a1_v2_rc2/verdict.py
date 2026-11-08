"""Independent native-byte consumer. No subprocess imports or engine calls."""
try:
    from .common import require,strict_json,original,context,native_path,bad_stderr,clean_stderr
    from .framing import core_json,cli_json
except ImportError:
    from common import require,strict_json,original,context,native_path,bad_stderr,clean_stderr
    from framing import core_json,cli_json

def frame_record(record):
    require(record.get('capture_complete') is True and record.get('timed_out') is False and record.get('output_truncated') is False,'CAPTURE_INCOMPLETE')
    out=original(record,'stdout');err=original(record,'stderr')
    require(record.get('role') in {'normal','probe','meta'},'FRAMING_ROLE')
    value,audit=(cli_json if record['role']=='meta' else core_json)(out)
    return value,err,audit

def decode(record):
    value,err,audit=frame_record(record)
    require(type(value) is dict and value.get('version')=='1.179.0','PRODUCER_VERSION')
    require(type(value.get('results')) is list and type(value.get('errors')) is list,'NATIVE_JSON_FIELDS')
    require(value.get('skipped_rules',[])==[],'SKIPPED_RULES')
    require(value.get('paths',{}).get('skipped',[])==[],'SKIPPED_PATHS')
    return value,err,audit

def normal(record,row):
    require(record.get('role')=='normal' and record.get('case_id')==row['case_id'],'NORMAL_IDENTITY')
    value,err,audit=decode(record)
    require(record.get('exit_code')==0 and not value['errors'] and not value['results'] and not bad_stderr(err),'NORMAL_NATIVE_ERROR_OR_EMPTY_SELECTION')
    return {'case_id':row['case_id'],'status':'normal_native_complete','framing':audit}

def span(location,row):
    require(type(location) is dict and native_path(location.get('path'))==row['relative_path'],'DIAGNOSTIC_PATH')
    start,end=location.get('start',{}),location.get('end',{})
    require(type(start) is dict and type(end) is dict,'DIAGNOSTIC_SPAN_MISSING')
    require(type(start.get('line')) is int and type(end.get('line')) is int and 1<=start['line']<=end['line']<=row['line_count'],'DIAGNOSTIC_SPAN')
    require(type(start.get('col')) is int and type(end.get('col')) is int and start['col']>=1 and end['col']>=1,'DIAGNOSTIC_COLUMN')

def probe(record,row):
    require(record.get('role')=='probe' and record.get('case_id')==row['case_id'],'PROBE_IDENTITY')
    value,err,audit=decode(record)
    require(record.get('exit_code') in (0,2) and not value['results'] and value['errors'],'PARSER_EXPECTED_REJECTION_MISSING')
    require('no valid yaml rules' not in clean_stderr(err).lower(),'EMPTY_PROBE_SELECTION')
    expected=row['json_pointer'][1:].split('/')
    for error in value['errors']:
        kind=error.get('error_type')
        require(type(kind) is list and len(kind)==2 and kind[0]=='PatternParseError' and type(kind[1]) is list
            and len(kind[1])>=2 and all(type(x) is str for x in kind[1]) and kind[1][:2]==expected[:2]
            and error.get('severity')=='error','EXPECTED_PATTERN_DIAGNOSTIC_TYPE')
        require(error.get('rule_id')==row['rule_id'],'DIAGNOSTIC_RULE_ID')
        span(error.get('location'),row)
        require(type(error.get('message')) is str and bool(error['message']),'DIAGNOSTIC_MESSAGE')
    return {'case_id':row['case_id'],'rule_id':row['rule_id'],'status':'expected_parser_rejection','framing':audit}

def meta(record,lock):
    require(record.get('role')=='meta' and record.get('case_id')=='meta-scan','META_IDENTITY')
    value,err,audit=decode(record);require(record.get('exit_code')==0 and not value['errors'] and not bad_stderr(err),'META_NATIVE_ERROR')
    paths=value.get('paths',{}).get('scanned');require(type(paths) is list,'SCANNED_PATHS_MISSING')
    normalized=[native_path(x) for x in paths];expected=lock['meta_scan_targets']
    require(len(normalized)==len(set(normalized))==15 and set(normalized)==set(expected),'ACTUAL_TARGET_COVERAGE')
    rows={x['relative_path']:x for x in lock['materials']};pairs=set()
    allowed={(x['expected_metacheck_ids'][0],x['relative_path']) for x in lock['materials'] if x['role']=='control' and x['control_role']=='bad'}
    require(len(allowed)==6,'SIX_EXPECTED_CONTROL_PAIRS')
    for hit in value['results']:
        path=native_path(hit.get('path'));pair=(hit.get('check_id'),path)
        require(pair in allowed,'UNEXPECTED_METACHECK_FINDING')
        span({'path':hit['path'],'start':hit.get('start'),'end':hit.get('end')},rows[path]);pairs.add(pair)
    require(pairs==allowed,'METACHECK_ACTIVATION_MISSING')
    return {'targets_observed':sorted(normalized),'activated_pairs':sorted(pairs),'raw_occurrences':len(value['results']),'framing':audit}

def cleanup(value):
    require(value.get('original_exit_observed') is True and value.get('removed_and_absent') is True and value.get('unknown_helper') is False,'CLEANUP_UNKNOWN')
    cid=value.get('container_id');require(type(cid) is str and len(cid)==64 and all(x in '0123456789abcdef' for x in cid),'ORIGINAL_FULL_CONTAINER_ID')
    return cid

def budget(records):
    require(len(records)<=17,'COMMAND_BUDGET')
    require(sum(x.get('role')=='normal' for x in records)<=3 and sum(x.get('role')=='probe' for x in records)<=13 and sum(x.get('role')=='meta' for x in records)<=1,'ROLE_BUDGET')

def expected_arguments(row,lock):
    meta_path='/src/'+next(x['relative_path'] for x in lock['materials'] if x['role']=='metachecks')
    if row['role']!='meta':
        return [lock['producer_contract']['fixed_core_path'],'-json','-check_rules',meta_path,'/src/'+row['relative_path'],'-j','1']
    return ['semgrep','scan','--oss-only','--strict','--config='+meta_path,'--json','--metrics=off','--disable-version-check',
        '--disable-nosem','--no-git-ignore','--no-rewrite-rule-ids','--x-ignore-semgrepignore-files','--jobs=1']+['/src/'+x for x in lock['meta_scan_targets']]

def processing(records,lock,run_id,binding_sha):
    budget(records);expected=[(x['role'],x['case_id']) for x in lock['materials'] if x['role'] in {'normal','probe'}]+[('meta','meta-scan')]
    require([(x.get('role'),x.get('case_id')) for x in records]==expected and len(records)==17,'EXACT_ORDER_AND_COVERAGE')
    normals=[];probes=[];metas=[]
    by_id={x['case_id']:x for x in lock['materials']}
    for record in records:
        context(record,run_id,binding_sha)
        row=by_id[record['case_id']] if record['role']!='meta' else {'role':'meta'}
        require(record.get('arguments')==expected_arguments(row,lock),'NATIVE_ARGUMENT_SCOPE')
        if record['role']=='normal':normals.append(normal(record,by_id[record['case_id']]))
        elif record['role']=='probe':probes.append(probe(record,by_id[record['case_id']]))
        else:metas.append(meta(record,lock))
    require(len({x['rule_id'] for x in probes})==13,'THIRTEEN_NATIVE_RULE_IDENTITIES')
    return {'normal':normals,'probes':probes,'metachecks':metas[0]}

def final(records,lock,run_id,binding_sha,cleanup_record):
    observed=processing(records,lock,run_id,binding_sha);cid=cleanup(cleanup_record)
    return {'schema':'offline-a1-final/v2','method_version':'0.2.0-rc2','run_id':run_id,'binding_sha256':binding_sha,
        'accepted':True,'observed':observed,'container_id':cid,'A2_gate_automatically_open':False,'target_source_units':0}
