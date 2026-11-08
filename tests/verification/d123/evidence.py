"""平台验收原件按项目和负例分层，保持排他写入并让执行异常进入JUnit。"""
from pathlib import Path
import json,re,stat,xml.etree.ElementTree as ET

def ordinary(path):
    path=Path(path).absolute()
    for item in (path,*path.parents):
        if item.exists()or item.is_symlink():
            value=item.lstat()
            if stat.S_ISLNK(value.st_mode)or getattr(value,'st_file_attributes',0)&1024:
                raise ValueError('D123_EVIDENCE_REPARSE')
    return path

def save_json(path,value):
    # 编码与路径核验均先于写入；不留下把NaN等非JSON材料当成证据的半文件。
    raw=json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode('utf8')
    path=ordinary(path);path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('xb')as file:file.write(raw)
    return path

def save_negative(out,case_id,code,status,body):
    if type(case_id)is not str or not re.fullmatch('[a-z0-9-]{1,80}',case_id):raise ValueError('D123_CASE_ID')
    if type(code)is not str or not re.fullmatch('[A-Z][A-Z0-9_]{0,79}',code):raise ValueError('D123_NEGATIVE_CODE')
    return save_json(ordinary(out)/'negative'/case_id/(code+'.json'),{'status':status,'body':body})

def write_junit(path,checks,errors):
    names=[row['name']for row in checks]
    if len(names)!=len(set(names)):raise ValueError('D123_DUPLICATE_CHECK_NAME')
    # 已完成检查全过，也不能掩盖随后发生的脚本异常；错误另占一个真实case。
    root=ET.Element('testsuite',name='D123-platform-remainder',tests=str(len(checks)+len(errors)),
                    failures=str(sum(not row['ok']for row in checks)),errors=str(len(errors)))
    for row in checks:
        child=ET.SubElement(root,'testcase',name=row['name'])
        if not row['ok']:ET.SubElement(child,'failure').text=str(row.get('detail'))
    for ordinal,error in enumerate(errors,1):
        child=ET.SubElement(root,'testcase',name='execution-error-%02d-%s'%(ordinal,error['phase']))
        ET.SubElement(child,'error',type=error['type']).text=error['message']
    raw=ET.tostring(root,encoding='utf8',xml_declaration=True)
    path=ordinary(path);path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('xb')as file:file.write(raw)
