# 本地审查上下文只是待确认材料，不自动派发模型；原始来源SHA和脱敏后片段摘要各有含义。
"""Local-only minimal context, byte-bound and credential-literal redacted."""
from engine_protocol.rules import digest
from engine_protocol.project.redaction import redact

# 直接在含BOM／CRLF的原字节上求行与字节列，避免把原偏移再次当归一视图偏移。
def raw_span(span,lo,hi,data):
    # 以LF计行，列按前一个LF后字节数量计算；不是Unicode字符列。
    def point(at):
        prefix=data[:at];return prefix.count(b'\n')+1,at-prefix.rfind(b'\n')-1
    a,b=point(lo),point(hi)
    return {**span,'start_byte':lo,'end_byte':hi,'start_line':a[0],'start_column_byte':a[1],'end_line':b[0],'end_column_byte':b[1]}

# 片段最多4096字节，遇UTF-8尾部半字符退回完整边界；脱敏位置仍绑定原文范围。
def snippet(path,span,data,source=None):
    if not span:return None
    lo=span['start_byte'];hi=min(span['end_byte'],lo+4096)
    while hi>lo:
        try:text=data[lo:hi].decode('utf8');break
        except UnicodeDecodeError:hi-=1
    else:return None
    text,masks=redact(text,lo)
    actual=raw_span(span,lo,hi,data)
    return {'path':path,'span':actual,'text':text,'redactions':masks,'truncated':hi<span['end_byte'],
            'content_sha256':digest(text.encode('utf8')),'untrusted_source':True}

# 独立审查、缺口追问及候选复核分层选取；独立审查先于告警选择，避免只审已发现区域。
def prepare(functions,calls,gaps,observations,data,units,budget):
    funcs={f['id']:f for f in functions};by_func={};gap_funcs={}
    for c in calls:by_func.setdefault(c['caller'],[]).append(c)
    for g in gaps:
        if g['function_id']:gap_funcs.setdefault(g['function_id'],[]).append(g)
    out=[];seen=set()
    # 每类／函数去重，最多24组、每组3个邻居与32条关系；无可引用片段就不伪造上下文。
    def add(kind,fid,priority,reason,rule_ids=()):
        if fid not in funcs or (kind,fid)in seen or len(out)>=24:return
        budget.poll();f=funcs[fid];related=by_func.get(fid,[])[:32];neighbors=sorted({t for c in related for t in c['targets']if t in funcs})[:3]
        snippets=[]
        for target in (fid,*neighbors):
            fn=funcs[target];unit=units.get(fn['path']);raw=data.get(fn['path'],b'')
            span=fn['span']
            if span is None and unit and raw:
                # SourceUnit.span uses a normalized parser view; these offsets
                # are RAW bytes (BOM/CRLF included), so bind them explicitly.
                span={'schema':'se.source_span/1','protocol_version':'1.0.0-rc1',**dict(unit.source.prepared.binding),
                    'path':fn['path'],'file_sha256':unit.source.sha256}
                span=raw_span(span,0,len(raw),raw)
            s=snippet(fn['path'],span,raw,unit.source if unit else None)
            if s:snippets.append(s)
        if not snippets:return
        seen.add((kind,fid));base=[kind,fid,[s['content_sha256']for s in snippets]]
        out.append({'id':'context.'+digest(base),'kind':kind,'priority':priority,'reason':reason,'focus_function':fid,
            'function_ids':[fid,*neighbors],'call_ids':[c['id']for c in related],'gap_ids':[g['id']for g in gap_funcs.get(fid,[])[:32]],
            'snippets':snippets,'rule_ids':sorted(set(rule_ids)),'status':'prepared_local_only','requires_confirmation':True})
    # Independent selection is deliberately BEFORE and independent of findings.
    ranked=sorted(functions,key=lambda f:(f['entry_role']!='request_handler',-len(by_func.get(f['id'],[])),f['path'],f['id']))
    for f in ranked[:8]:add('independent_review',f['id'],80 if f['entry_role']=='request_handler'else 50,'按入口及调用密度选择独立审查区域；不是以已有告警为唯一入口。')
    for fid,rows in sorted(gap_funcs.items(),key=lambda x:(-len(x[1]),x[0]))[:8]:add('gap_followup',fid,75,'存在有位置的未闭合调用或语义缺口；需要补充静态依据，尚未发给模型。')
    for obs in observations[:8]:
        location=obs['sink_location'];matches=[f for f in functions if f['path']==location['path']and f['span']and f['span']['start_byte']<=location['span']['start_byte']<=f['span']['end_byte']]
        if matches:
            focus=min(matches,key=lambda f:f['span']['end_byte']-f['span']['start_byte']);add('candidate_review',focus['id'],90,'核对已有候选的成立条件、正常例外和缺失证据；不自动确认。',[obs['rule_id']])
    return out
