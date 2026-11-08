# Windows用户绑定DPAPI封装：公开数据库/响应只流转随机引用，原密钥不进入模型提示或CLI参数。
# 源码中的路径和字段定义不是秘密本身；注释任务不读取实际私有文件。
"""Windows user-bound DPAPI; no API keys in DB, exports, environment or responses."""
import ctypes
from ctypes import wintypes as w
import os
import re
import uuid
from pathlib import Path
from ...local_projects import ordinary,save_new
from ..contracts import fail

# ctypes映射Windows DATA_BLOB；size和data需与仍存活的字节buffer配对使用。
class Blob(ctypes.Structure):_fields_=[('size',w.DWORD),('data',ctypes.POINTER(ctypes.c_ubyte))]

# 当前用户DPAPI并以workspace作额外熵；非Windows或API失败拒绝，不退回明文存储。
# Windows分配的输出在finally LocalFree，输入buffer引用保留到API调用完成。
def crypt(raw,entropy,decrypt=False):
    if os.name!='nt':fail('AI_SECRET_OS','本版秘密存储需要当前Windows用户的DPAPI。',503)
    api=ctypes.WinDLL('crypt32',use_last_error=True);kernel=ctypes.WinDLL('kernel32',use_last_error=True)
    kernel.LocalFree.argtypes=[ctypes.c_void_p];kernel.LocalFree.restype=ctypes.c_void_p
    # 复制Python字节到ctypes连续buffer，并同时返回结构和buffer，防止提前释放。
    def blob(value):
        buffer=(ctypes.c_ubyte*len(value)).from_buffer_copy(value);return Blob(len(value),buffer),buffer
    src,srcbuf=blob(raw);salt,saltbuf=blob(entropy);out=Blob()
    fn=api.CryptUnprotectData if decrypt else api.CryptProtectData
    fn.argtypes=[ctypes.POINTER(Blob),ctypes.c_void_p,ctypes.POINTER(Blob),ctypes.c_void_p,ctypes.c_void_p,w.DWORD,ctypes.POINTER(Blob)]
    if not fn(ctypes.byref(src),None,ctypes.byref(salt),None,None,1,ctypes.byref(out)):fail('AI_SECRET_DPAPI','本地密钥加解密失败；未回退明文。',503)
    try:return ctypes.string_at(out.data,out.size)
    finally:kernel.LocalFree(out.data)

# 核密钥可见ASCII形状后，用新随机名独占保存加密字节；只返回引用，不回显原值。
def put(root,workspace,value):
    if type(value)is not str or not 12<=len(value)<=512 or any(ord(x)<33 or ord(x)>126 for x in value):fail('AI_SECRET','密钥格式无效，不回显原文。')
    identity=uuid.uuid4().hex;folder=ordinary(Path(root)/'runtime/d113/private/secrets'/workspace);folder.mkdir(parents=True,exist_ok=True)
    save_new(folder/(identity+'.dpapi'),crypt(value.encode(),workspace.encode()));return identity

# 仅接受32位小写十六进制引用，在同workspace私有目录解封；不按任意路径读取。
def get(root,workspace,identity):
    if type(identity)is not str or not re.fullmatch('[0-9a-f]{32}',identity):fail('AI_SECRET_REFERENCE','密钥引用无效。',503)
    p=ordinary(Path(root)/'runtime/d113/private/secrets'/workspace/(identity+'.dpapi'))
    return crypt(p.read_bytes(),workspace.encode(),True).decode('ascii')
