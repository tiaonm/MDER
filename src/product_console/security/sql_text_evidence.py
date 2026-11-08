# 解析实际Semgrep文本块并关联原JSON候选，缺片段／歧义不合成路径。
"""Read actual Semgrep text trace blocks; never synthesize a path from a rule."""
import re
from . import contracts as c

ARTIFACT='dataflow.txt'
MAX_BYTES=4*1024*1024
RULE=re.compile(r'^\s*[❯❱]+\s+([A-Za-z0-9_.-]+)\s*$')
LINE=re.compile(r'^\s*(\d+)┆(.*)$')
HEADINGS=('Taint comes from:', 'Taint flows through these intermediate variables:', 'This is how taint reaches the sink:')


# 容器副本按单个普通tar成员及大小读取，不解包任意路径，不假定退出后tmpfs还存在。
def collect(cli,cid):
    import io, tarfile
    value=cli.require(cli.command(['container','cp',cid+':/tmp/semgrep-dataflow.txt','-'],
                                  stdout_limit=MAX_BYTES+65536))
    with tarfile.open(fileobj=io.BytesIO(value['out']),mode='r:') as archive:
        members=archive.getmembers()
        if (len(members)!=1 or not members[0].isfile() or members[0].name!='semgrep-dataflow.txt'
                or not 0<=members[0].size<=MAX_BYTES):raise ValueError('SQL_TEXT_ARCHIVE_SHAPE')
        stream=archive.extractfile(members[0]);raw=stream.read(MAX_BYTES+1)
        if len(raw)!=members[0].size:raise ValueError('SQL_TEXT_ARCHIVE_SIZE')
    return raw


# 严格UTF-8及固定文本形态；按文件、规则与接收行关联，文本和JSON候选集合必须相同。
# 只有唯一块、顺序标记及真实源码行闭合才标engine_provided，并返回原文本UTF-8字节区间。
def map_evidence(raw, observations, reader):
    if type(raw) is not bytes or len(raw)>MAX_BYTES:raise ValueError('SQL_TEXT_LIMIT')
    text=raw.decode('utf-8',errors='strict')
    if '\x1b' in text:raise ValueError('SQL_TEXT_ANSI_UNSUPPORTED')
    sources={r['source']['path']:r['source'] for r in observations}
    keys={}
    for row in observations:
        key=(row['source']['path'],row['rule_id'],row['start']['line'])
        keys[key]=keys.get(key,0)+1
    lines=text.splitlines(keepends=True);offsets=[0]
    for line in lines:offsets.append(offsets[-1]+len(line.encode('utf-8')))
    file=None;starts=[]
    for i,line in enumerate(lines):
        if line.strip() in sources:file=line.strip()
        match=RULE.fullmatch(line.rstrip('\r\n'))
        if match:
            if file is None:raise ValueError('SQL_TEXT_SOURCE_MISSING')
            starts.append((i,file,match[1]))
    blocks={}
    for number,(i,path,rule) in enumerate(starts):
        end=starts[number+1][0] if number+1<len(starts) else len(lines)
        block=lines[i:end];points=[(j,LINE.fullmatch(line.rstrip('\r\n'))) for j,line in enumerate(block)]
        points=[(j,int(m[1]),m[2].strip()) for j,m in points if m]
        if not points:raise ValueError('SQL_TEXT_SINK_MISSING')
        key=(path,rule,points[0][1]);blocks.setdefault(key,[]).append((i,end,block,points))
    if set(blocks)!=set(keys):raise ValueError('SQL_TEXT_JSON_FINDING_SET_MISMATCH')
    answer=[]
    for row in observations:
        key=(row['source']['path'],row['rule_id'],row['start']['line'])
        candidates=blocks[key]
        provided=False;ref=None
        if keys[key]==1 and len(candidates)==1:
            i,end,block,points=candidates[0];content=''.join(block)
            markers=[content.find(heading) for heading in HEADINGS]
            provided=all(x>=0 for x in markers) and markers==sorted(markers) and points[-1][1]==row['start']['line']
            if provided:
                source=reader(row['source'])
                if len(source)!=row['source']['bytes'] or c.digest(source)!=row['source']['sha256']:
                    raise ValueError('SQL_TEXT_SOURCE_BYTES_CHANGED')
                source_lines=source.decode('utf-8',errors='strict').splitlines()
                for _,line_number,snippet in points:
                    if not 1<=line_number<=len(source_lines) or snippet!=source_lines[line_number-1].strip():
                        raise ValueError('SQL_TEXT_SOURCE_SNIPPET_MISMATCH')
                ref={'artifact':ARTIFACT,'sha256':c.digest(raw),'pointer':None,
                     'byte_range':{'start':offsets[i],'end':offsets[end]},
                     'locator':f'UTF-8 bytes [{offsets[i]}, {offsets[end]})'}
        answer.append({'state':'engine_provided' if provided else 'not_provided',
                       'format':'semgrep-text/v1.179.0','raw_ref':ref,
                       'notice':'原文本路径片段按规则/文件/接收点对应，并核对实际源码行；不生成中间路径或补缺失原件。'})
    return answer
