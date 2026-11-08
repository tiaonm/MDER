"""Inspect the frozen rule's body guard without loading Java or changing the add-on."""
import argparse
import hashlib
import io
from pathlib import Path
import struct
import zipfile
from tools.run_d31_authorized import save,require


class Reader:
    def __init__(self,raw):self.raw=raw;self.pos=0
    def take(self,n):
        value=self.raw[self.pos:self.pos+n];require(len(value)==n,'CLASS_TRUNCATED');self.pos+=n;return value
    def u1(self):return self.take(1)[0]
    def u2(self):return struct.unpack('>H',self.take(2))[0]
    def u4(self):return struct.unpack('>I',self.take(4))[0]


def inspect_class(raw):
    r=Reader(raw);require(r.u4()==0xcafebabe,'CLASS_MAGIC');r.take(4)
    size=r.u2();cp=[None]*size;i=1
    while i<size:
        tag=r.u1()
        if tag==1:cp[i]=r.take(r.u2()).decode('utf-8','replace')
        elif tag in (7,8,16,19,20):cp[i]=(tag,r.u2())
        elif tag in (9,10,11,12,17,18):cp[i]=(tag,r.u2(),r.u2())
        elif tag in (3,4):r.take(4)
        elif tag in (5,6):r.take(8);i+=1
        elif tag==15:r.take(3)
        else:raise ValueError('CLASS_TAG:'+str(tag))
        i+=1
    r.take(6);r.take(2*r.u2())
    def attrs():return [(cp[r.u2()],r.take(r.u4())) for _ in range(r.u2())]
    for _ in range(r.u2()):r.take(6);attrs()
    code=None
    for _ in range(r.u2()):
        r.u2();name=cp[r.u2()];r.u2();attributes=attrs()
        if name=='scanHttpResponseReceive':
            data=next(v for k,v in attributes if k=='Code');cr=Reader(data);cr.take(4);code=cr.take(cr.u4())
    require(code is not None,'RULE_METHOD_MISSING')
    refs={}
    for i,value in enumerate(cp):
        if isinstance(value,tuple) and value[0] in (10,11):
            _,owner,nt=value;_,name,desc=cp[nt];refs[i]={'owner':cp[cp[owner][1]],'name':cp[name],'descriptor':cp[desc]}
    bodies=[i for i,x in refs.items() if x['name']=='getResponseBody']
    lengths=[i for i,x in refs.items() if x['name']=='length' and x['descriptor']=='()I']
    matches=[]
    for body in bodies:
        for length in lengths:
            pattern=b'\xb6'+struct.pack('>H',body)+b'\xb6'+struct.pack('>H',length)
            pc=code.find(pattern)
            if pc<0:continue
            branch=pc+len(pattern)
            require(code[branch]==0x9e,'EXPECTED_IFLE_GUARD')
            target=branch+struct.unpack('>h',code[branch+1:branch+3])[0]
            require(code[target]==0xb1,'GUARD_MUST_SKIP_TO_RETURN')
            matches.append({'body_call':refs[body],'length_call':refs[length],'body_call_pc':pc,
                'conditional_pc':branch,'conditional_opcode':'ifle (length <= 0)',
                'jump_target_pc':target,'jump_target_opcode':'return','guard_bytes_hex':code[pc:branch+3].hex()})
    require(len(matches)==1,'UNIQUE_BODY_GUARD')
    return {'method':'scanHttpResponseReceive','code_sha256':hashlib.sha256(code).hexdigest(),
        'body_guard':matches[0],'body_zero_skips_rule_checks':True,'java_executed':False}


def main():
    p=argparse.ArgumentParser();p.add_argument('--folder',type=Path,required=True);a=p.parse_args()
    archive=Path(r'D:\SecuritySamples\Stage8-20261030\downloads\pscanrules-release-77.zap')
    data=archive.read_bytes();digest=hashlib.sha256(data).hexdigest()
    from tools.run_d31_authorized import ROOT
    import json
    expected=json.loads((ROOT/'实施记录/D30_准备制品清单.json').read_bytes())
    row=next(x for x in expected['artifacts'] if x['filename']==archive.name)
    require(digest==row['sha256'],'FROZEN_RULE_ARCHIVE_CHANGED')
    member='org/zaproxy/zap/extension/pscanrules/XContentTypeOptionsScanRule.class'
    raw=zipfile.ZipFile(io.BytesIO(data)).read(member)
    value={'archive_sha256':digest,'class_member':member,'class_sha256':hashlib.sha256(raw).hexdigest(),**inspect_class(raw)}
    save(a.folder/'XContentTypeOptionsScanRule.class',raw);save(a.folder/'compiled-body-guard.json',value)
    print(__import__('json').dumps(value))


if __name__=='__main__':main()
