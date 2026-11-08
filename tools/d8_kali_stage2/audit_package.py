"""Recompute a D8 package from originals before a report merger consumes it."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import tempfile
import zipfile
import artifact_contract as c
import export_core as e
from evaluate import ordinary,relative,strict_json

def inspect_package(path,expected_sha256,allow_fixture=False,producer_metadata=None):
    path=ordinary(Path(path));raw=path.read_bytes()
    e.need(e.sha(raw)==expected_sha256,"d8_archive_digest_mismatch")
    # Read budgets, names, metadata and archive bytes even before temporary extraction.
    from shape_scan import scan_public_zip
    scan_public_zip(path)
    with zipfile.ZipFile(path) as archive:
        names=archive.namelist()
        e.need(names==sorted(names) and not archive.comment and all(x.compress_type==zipfile.ZIP_STORED and not x.extra and not x.comment for x in archive.infolist()),"noncanonical_d8_archive")
        members={name:archive.read(name) for name in names}
    manifest=e.checked_json(members['manifest.json'],'manifest')
    e.need(manifest['files']==[e.descriptor(n,r) for n,r in sorted(members.items()) if n!='manifest.json'],"d8_manifest_set_mismatch")
    source=e.checked_json(members['result.json'],'result')
    e.need(source['evidence_origin']!='offline_fixture' or allow_fixture,"fixture_not_admitted_to_real_delivery")
    originals={n:r for n,r in members.items() if n.startswith('original/') or n in {'capture-index.json','literal-scan.json','closure.json','runtime-cleanup.json'}}
    e.need(set(members)==set(originals)|{'result.json','report.md','manifest.json','schemas.v1.json','provenance.v1.json','oracle.v1.json'},"unclassified_public_member")
    for name in ('schemas.v1.json','provenance.v1.json','oracle.v1.json'):
        e.need(members[name]==(Path(__file__).parent/name).read_bytes(),"package_contract_changed")
    with tempfile.TemporaryDirectory(prefix='d8-import-review-') as temporary:
        folder=Path(temporary).resolve()
        e.need(folder.parent==Path(tempfile.gettempdir()).resolve() and folder.name.startswith('d8-import-review-'),"unsafe_import_temporary_root")
        for name,content in originals.items():
            name=relative(name);target=folder/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(content)
        data,sealed,scope,profile,identity,observation,retest=e.binding(folder,producer_metadata or {})
        expected=e.project_result(data,sealed,scope,profile,observation,retest,source['generated_at'])
        e.need(source==expected,"saved_d8_result_cannot_override_originals")
        e.need(members['report.md']==e._FROZEN_REPORT(source),"saved_d8_report_cannot_override_originals")
        shape=e.shape_review(path,members,sealed,scope,identity)
    return {'schema':'d8-import-verification/v1','archive_sha256':e.sha(raw),'members':len(members),'expanded_bytes':sum(map(len,members.values())),
            'result':source,'shape_hits_explained':len(shape['explanations']),'raw_originals_recomputed':True,'new_target_requests':0}

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--archive',required=True);parser.add_argument('--sha256',required=True)
    parser.add_argument('--allow-offline-fixture',action='store_true');parser.add_argument('--workspace')
    parser.add_argument('--producer-release');parser.add_argument('--producer-baseline');args=parser.parse_args()
    metadata={k:v for k,v in {'workspace_root':args.workspace,'producer_release':args.producer_release,'producer_baseline':args.producer_baseline}.items() if v is not None}
    result=inspect_package(args.archive,args.sha256,args.allow_offline_fixture,metadata)
    print(json.dumps(result,ensure_ascii=False,allow_nan=False))

if __name__=='__main__':
    try:main()
    except Exception as exc:
        print(json.dumps({'status':'blocked','error_type':type(exc).__name__,'reason':str(exc) if isinstance(exc,e.DeliveryBlocked) else 'invalid_d8_source'}));raise SystemExit(2)
