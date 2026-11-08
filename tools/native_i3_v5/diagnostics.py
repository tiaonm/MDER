"""私有有界capture保持v4原协议；不收常量/源码，不给公共候选补证。"""
import hashlib
import importlib.util
from pathlib import Path

BASE_SHA='4a754b0c932679a043ccc399638f554eee13f166809b4e23df17b54c95c9eade'
path=Path(__file__).resolve().parents[2]/'tools/native_i3_v4/diagnostics.py'
raw=path.read_bytes()
if hashlib.sha256(raw).hexdigest()!=BASE_SHA:
    raise ValueError('D145_FROZEN_DIAGNOSTICS_CHANGED')
spec=importlib.util.spec_from_file_location('_native_i3_v5_frozen_diagnostics',path)
_impl=importlib.util.module_from_spec(spec)
exec(compile(raw,str(path),'exec'),_impl.__dict__)
DiagnosticCollector=_impl.DiagnosticCollector
parse_eval_diagnostics=_impl.parse_eval_diagnostics
PREFIX,MAX_EVENTS,MAX_BYTES,MAX_LINE_BYTES,MAX_STDERR_BYTES=(
    _impl.PREFIX,_impl.MAX_EVENTS,_impl.MAX_BYTES,_impl.MAX_LINE_BYTES,_impl.MAX_STDERR_BYTES)
