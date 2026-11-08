"""Reuse the byte-pinned original local SSH transport; importing is inert."""
import hashlib
import importlib.util
from pathlib import Path

SHA='6a90db0ed03d2309feb9c5f47d2bb3c5db9cac5d5ba5f20bdc2aebb5328181f1'


def run_python(script,*,label,timeout_seconds=30):
    path=Path(__file__).resolve().parent.parent/'d4_remote.py'
    if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest()!=SHA:
        raise ValueError('original pinned local SSH transport changed')
    spec=importlib.util.spec_from_file_location('d4_gpg_original_transport',path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module.run_python(script,label=label,timeout_seconds=timeout_seconds)
