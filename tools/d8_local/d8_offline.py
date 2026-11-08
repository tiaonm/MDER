"""Frozen offline-only entry. It has no target/SSH/start command."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
import artifact_contract as c
import export_core as e
from evaluate import ordinary,strict_json

def verify_release(baseline):
    release=Path(__file__).parent
    raw=ordinary(Path(baseline)).read_bytes();declared=strict_json(raw)
    actual={p.relative_to(release).as_posix():e.sha(p.read_bytes()) for p in release.rglob('*') if p.is_file()}
    e.need(actual==declared['files'],'offline_release_changed')
    runtime=declared['runtime']
    e.need(sys.version.split()[0]==runtime['python_version'] and e.sha(Path(sys.executable).read_bytes())==runtime['executable_sha256'],'offline_runtime_changed')
    c.verify_frozen_contract_files(release)

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--baseline',required=True)
    parser.add_argument('--workspace',required=True);parser.add_argument('--case',required=True);parser.add_argument('--output',required=True)
    parser.add_argument('--producer-release');parser.add_argument('--producer-baseline');args=parser.parse_args()
    verify_release(args.baseline)
    metadata={'workspace_root':args.workspace}
    if args.producer_release or args.producer_baseline:
        e.need(args.producer_release and args.producer_baseline,'producer_pair_required')
        metadata.update(producer_release=args.producer_release,producer_baseline=args.producer_baseline)
    result=e.deliver_case(args.case,args.output,metadata)
    verify_release(args.baseline)
    print(json.dumps(result,ensure_ascii=False,allow_nan=False))

if __name__=='__main__':
    try:main()
    except Exception as exc:
        print(json.dumps({'status':'blocked','error_type':type(exc).__name__,'reason':str(exc) if isinstance(exc,e.DeliveryBlocked) else 'invalid_offline_input'}));raise SystemExit(2)
