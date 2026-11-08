"""历史保全清单读取：兼容原SHA-only格式，不补造原件未声明的预期大小。"""
from pathlib import Path
import hashlib,re,stat

def require(ok,reason):
    if not ok:raise ValueError('HISTORY_'+reason)

def ordinary(path):
    path=Path(path).absolute()
    for item in (path,*path.parents):
        if item.exists()or item.is_symlink():
            s=item.lstat();require(not stat.S_ISLNK(s.st_mode) and not getattr(s,'st_file_attributes',0)&1024,'LINK')
    return path

def relative(value):
    require(type(value)is str and 0<len(value)<=1024 and not value.startswith('/')
            and not any(c in value for c in '\\:*?<>|"') and not any(ord(c)<32 for c in value),'PATH')
    require(all(p not in ('','.','..') and p.rstrip(' .')==p for p in value.split('/')),'PATH')
    require(not any(re.fullmatch(r'(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?',p)for p in value.split('/')),'PATH')
    return value

def verify_originals(root,rows):
    root=ordinary(root).resolve();require(type(rows)is list and 0<len(rows)<=10000,'ROWS')
    seen=set();legacy=0;observations=[]
    for row in rows:
        require(type(row)is dict and set(row)in ({'path','sha256'},{'path','bytes','sha256'}),'FORMAT')
        name=relative(row['path']);require(name.casefold()not in seen,'DUPLICATE');seen.add(name.casefold())
        require(type(row['sha256'])is str and re.fullmatch('[0-9a-f]{64}',row['sha256']),'SHA')
        declared='bytes'in row
        if declared:require(type(row['bytes'])is int and row['bytes']>=0,'SIZE_TYPE')
        path=ordinary(root/name);require(path.resolve().is_relative_to(root) and path.is_file(),'FILE')
        before=path.stat();digest=hashlib.sha256();size=0
        with path.open('rb')as stream:
            for block in iter(lambda:stream.read(1024*1024),b''):size+=len(block);digest.update(block)
        after=path.stat()
        require((before.st_size,before.st_mtime_ns)==(after.st_size,after.st_mtime_ns) and size==after.st_size,'READ_CHANGED')
        require(digest.hexdigest()==row['sha256'],'CONTENT_CHANGED')
        if declared:require(size==row['bytes'],'SIZE_CHANGED')
        else:legacy+=1
        # actual_bytes是本次观察，不回填旧清单、不给旧格式捏造expected bytes。
        observations.append({'path':name,'actual_bytes':size,'sha256':digest.hexdigest(),'size_declared':declared})
    return {'verified':True,'files':len(rows),'legacy_sha_only':legacy,'size_and_sha':len(rows)-legacy,'observations':observations}
