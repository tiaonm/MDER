"""Read-only Win32 facts for two owned PIDs and one fixed local port."""
import ctypes as ct
from ctypes import wintypes as wt
import hashlib
import os
from pathlib import Path
import socket
import struct

PORT=18768
def require_windows():
    if os.name!='nt':raise RuntimeError('windows_profile_required')

def kernel():
    require_windows();k=ct.WinDLL('kernel32',use_last_error=True)
    k.OpenProcess.argtypes=[wt.DWORD,wt.BOOL,wt.DWORD];k.OpenProcess.restype=wt.HANDLE
    k.CloseHandle.argtypes=[wt.HANDLE];k.CloseHandle.restype=wt.BOOL
    k.GetProcessTimes.argtypes=[wt.HANDLE,*([ct.POINTER(wt.FILETIME)]*4)];k.GetProcessTimes.restype=wt.BOOL
    k.QueryFullProcessImageNameW.argtypes=[wt.HANDLE,wt.DWORD,wt.LPWSTR,ct.POINTER(wt.DWORD)];k.QueryFullProcessImageNameW.restype=wt.BOOL
    return k

def process_identity(pid):
    k=kernel();h=k.OpenProcess(0x1000|0x10,False,pid)
    if not h:raise RuntimeError('owned_process_query_failed')
    try:
        times=[wt.FILETIME() for _ in range(4)]
        if not k.GetProcessTimes(h,*[ct.byref(x) for x in times]):raise RuntimeError('creation_time_query_failed')
        start=str((times[0].dwHighDateTime<<32)|times[0].dwLowDateTime)
        size=wt.DWORD(32768);buf=ct.create_unicode_buffer(size.value)
        if not k.QueryFullProcessImageNameW(h,0,buf,ct.byref(size)):raise RuntimeError('executable_query_failed')
        image=Path(buf.value).resolve()
        class Unicode(ct.Structure):_fields_=[('length',wt.USHORT),('maximum',wt.USHORT),('buffer',ct.c_void_p)]
        nt=ct.WinDLL('ntdll').NtQueryInformationProcess
        nt.argtypes=[wt.HANDLE,wt.ULONG,ct.c_void_p,wt.ULONG,ct.POINTER(wt.ULONG)];nt.restype=wt.LONG
        needed=wt.ULONG();nt(h,60,None,0,ct.byref(needed))
        if not 1<=needed.value<=65536:raise RuntimeError('command_line_size_failed')
        raw=ct.create_string_buffer(needed.value)
        if nt(h,60,raw,needed.value,ct.byref(needed))<0:raise RuntimeError('command_line_query_failed')
        text=Unicode.from_buffer(raw);line=ct.wstring_at(text.buffer,text.length//2)
        shell=ct.WinDLL('shell32');shell.CommandLineToArgvW.argtypes=[wt.LPCWSTR,ct.POINTER(ct.c_int)];shell.CommandLineToArgvW.restype=ct.POINTER(wt.LPWSTR)
        count=ct.c_int();argv=shell.CommandLineToArgvW(line,ct.byref(count))
        if not argv:raise RuntimeError('command_line_parse_failed')
        try:command=[argv[i] for i in range(count.value)]
        finally:
            k.LocalFree.argtypes=[ct.c_void_p];k.LocalFree(ct.cast(argv,ct.c_void_p))
        return {'pid':pid,'start_token':start,'executable_path':str(image),'executable_sha256':hashlib.sha256(image.read_bytes()).hexdigest(),'command_line':command}
    finally:k.CloseHandle(h)

def original_gone(identity):
    k=kernel();h=k.OpenProcess(0x1000,False,identity['pid'])
    if not h:
        if ct.get_last_error()==87:return True
        raise RuntimeError('exit_query_not_proven')
    try:
        times=[wt.FILETIME() for _ in range(4)]
        if not k.GetProcessTimes(h,*[ct.byref(x) for x in times]):raise RuntimeError('exit_time_query_failed')
        created=str((times[0].dwHighDateTime<<32)|times[0].dwLowDateTime)
        return created!=identity['start_token'] or bool(times[1].dwHighDateTime or times[1].dwLowDateTime)
    finally:k.CloseHandle(h)

def listeners():
    require_windows();api=ct.WinDLL('iphlpapi').GetExtendedTcpTable
    api.argtypes=[ct.c_void_p,ct.POINTER(wt.DWORD),wt.BOOL,wt.ULONG,wt.ULONG,wt.ULONG];api.restype=wt.DWORD
    class Row4(ct.Structure):_fields_=[(n,wt.DWORD) for n in ('state','address','port','remote','remote_port','pid')]
    class Row6(ct.Structure):_fields_=[('address',ct.c_ubyte*16),('scope',wt.DWORD),('port',wt.DWORD),('remote',ct.c_ubyte*16),('remote_scope',wt.DWORD),('remote_port',wt.DWORD),('state',wt.DWORD),('pid',wt.DWORD)]
    result=[]
    for family,rowtype in ((2,Row4),(23,Row6)):
        size=wt.DWORD();status=api(None,ct.byref(size),False,family,3,0)
        if status not in (0,122):raise RuntimeError('tcp_table_size_failed')
        raw=ct.create_string_buffer(max(size.value,4))
        if api(raw,ct.byref(size),False,family,3,0)!=0:raise RuntimeError('tcp_table_query_failed')
        count=wt.DWORD.from_buffer(raw).value
        for i in range(count):
            row=rowtype.from_buffer_copy(raw,4+i*ct.sizeof(rowtype))
            if socket.ntohs(row.port&0xffff)!=PORT:continue
            address=socket.inet_ntoa(struct.pack('<I',row.address)) if family==2 else socket.inet_ntop(socket.AF_INET6,bytes(row.address))
            result.append({'host':address,'port':PORT,'pid':row.pid,'state':row.state})
    return result

def descendants(pid):
    k=kernel()
    class Entry(ct.Structure):
        _fields_=[('size',wt.DWORD),('usage',wt.DWORD),('pid',wt.DWORD),('heap',ct.c_size_t),('module',wt.DWORD),('threads',wt.DWORD),('parent',wt.DWORD),('priority',wt.LONG),('flags',wt.DWORD),('name',wt.WCHAR*260)]
    k.CreateToolhelp32Snapshot.argtypes=[wt.DWORD,wt.DWORD];k.CreateToolhelp32Snapshot.restype=wt.HANDLE
    k.Process32FirstW.argtypes=[wt.HANDLE,ct.POINTER(Entry)];k.Process32NextW.argtypes=[wt.HANDLE,ct.POINTER(Entry)]
    snapshot=k.CreateToolhelp32Snapshot(2,0)
    if snapshot==ct.c_void_p(-1).value:raise RuntimeError('process_snapshot_failed')
    try:
        entry=Entry();entry.size=ct.sizeof(entry);pairs=[]
        available=k.Process32FirstW(snapshot,ct.byref(entry))
        while available:
            pairs.append((entry.pid,entry.parent));available=k.Process32NextW(snapshot,ct.byref(entry))
        seen={pid};changed=True
        while changed:
            added={child for child,parent in pairs if parent in seen and child not in seen};changed=bool(added);seen.update(added)
        return sorted(seen-{pid})
    finally:k.CloseHandle(snapshot)

class Job:
    """Exact member tracking; no limits, no breakaway and no kill-on-close."""
    def __init__(self,name):
        self.name=name;self.k=kernel();self.handle=None
        self.k.CreateJobObjectW.argtypes=[ct.c_void_p,wt.LPCWSTR];self.k.CreateJobObjectW.restype=wt.HANDLE
        self.k.AssignProcessToJobObject.argtypes=[wt.HANDLE,wt.HANDLE];self.k.AssignProcessToJobObject.restype=wt.BOOL
        self.k.QueryInformationJobObject.argtypes=[wt.HANDLE,ct.c_int,ct.c_void_p,wt.DWORD,ct.POINTER(wt.DWORD)];self.k.QueryInformationJobObject.restype=wt.BOOL
        ct.set_last_error(0);handle=self.k.CreateJobObjectW(None,name);error=ct.get_last_error()
        if not handle:raise RuntimeError('job_create_failed')
        if error==183:self.k.CloseHandle(handle);raise RuntimeError('job_name_already_exists')
        self.handle=handle
        class Limits(ct.Structure):
            _fields_=[('process_time',ct.c_longlong),('job_time',ct.c_longlong),('flags',wt.DWORD),('min_ws',ct.c_size_t),('max_ws',ct.c_size_t),('active_limit',wt.DWORD),('affinity',ct.c_size_t),('priority',wt.DWORD),('scheduling',wt.DWORD)]
        limits=Limits();self._query(2,limits)
        if limits.flags!=0:self.close();raise RuntimeError('unexpected_job_limits')
    def _query(self,kind,value):
        if not self.k.QueryInformationJobObject(self.handle,kind,ct.byref(value),ct.sizeof(value),None):raise RuntimeError('job_query_failed')
    def assign(self,process_handle):
        if not self.k.AssignProcessToJobObject(self.handle,wt.HANDLE(int(process_handle))):raise RuntimeError('job_assignment_failed')
    def members(self):
        class Members(ct.Structure):_fields_=[('assigned',wt.DWORD),('count',wt.DWORD),('pids',ct.c_size_t*128)]
        value=Members();self._query(3,value)
        if value.count>128:raise RuntimeError('job_member_limit')
        return sorted(value.pids[i] for i in range(value.count))
    def active(self):
        class Accounting(ct.Structure):_fields_=[('user',ct.c_longlong),('kernel',ct.c_longlong),('period_user',ct.c_longlong),('period_kernel',ct.c_longlong),('faults',wt.DWORD),('total',wt.DWORD),('active',wt.DWORD),('terminated',wt.DWORD)]
        value=Accounting();self._query(1,value);return value.active
    def close(self):
        if self.handle:self.k.CloseHandle(self.handle);self.handle=None
