"""Use the unchanged foundation transport; no task I/O until run_python."""
import hashlib,importlib.util
from pathlib import Path

SHA='6d7378e1f25f774afb3443a1b666f455b58786a1f04001227ea40773e1c49c2a'


def run_python(script,*,label,timeout_seconds=30):
    path=Path(__file__).resolve().parent.parent/'d4_gpg_v1/transport.py'
    if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest()!=SHA:
        raise ValueError('immutable foundation transport changed')
    spec=importlib.util.spec_from_file_location('d4_gpg_foundation_transport',path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module.run_python(script,label=label,timeout_seconds=timeout_seconds)
