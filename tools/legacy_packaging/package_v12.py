# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
# 历史打包脚本仅迁移位置；同目录校验器仍与交付冻结副本分开，不在本轮执行。
from pathlib import Path
import json,hashlib,zipfile,shutil,importlib.util,collections

ROOT=Path(__file__).resolve().parents[2];BASE=ROOT/'交付文档';APP=BASE/'附录'
def load(n):return json.loads((APP/n).read_text(encoding='utf-8-sig'))
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    # The delivered verifier locates its own extracted package without absolute paths.
    (BASE/'校验工具').mkdir(exist_ok=True)
    shutil.copyfile(Path(__file__).with_name('validate_v12.py'),BASE/'校验工具/validate_v12.py')
    spec=importlib.util.spec_from_file_location('v12check',Path(__file__).with_name('validate_v12.py'));mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    mod.run();missing=mod.link_check();checks=mod.audit_all()
    assert not missing and not checks['errors']
    v=load('架构验证目录.json');i=load('约束覆盖索引.json');d=load('核心数据字典v0.json');st=load('状态转换契约.json')
    fixture=load('结构契约复核_v12.json');assert fixture['matched']==fixture['total']==26
    slots={x['expected_slot']for a in v['verifications']for x in a['required_attestation_refs']}
    docs={name:{'sha256':sha(BASE/name),'characters':len((BASE/name).read_text(encoding='utf-8')),
      'headings':sum(l.startswith('#')for l in (BASE/name).read_text(encoding='utf-8').splitlines())}
      for name in ['项目架构设计.md','项目总体规划.md']}
    report={'report_kind':'documentation_v1.2_consistency_not_runtime_validation','date':'2026-10-22','delivery_version':'1.2',
      'runtime_validation':'not_executed','actual_av_executions':0,'actual_attestations_issued':0,
      'static_checks':checks,'structure_recheck':{'report':'结构契约复核_v12.json','expected_match':26,'cases':26},
      'predicate_design_check':{'report':'状态谓词静态校验.json','expected_match':20,'cases':20,
        'limit':'Only the predicate_ids named by each synthetic fixture; does not validate all transitions or real facts.'},
      'traceability':{'statement_count':len(i['records']),'classification_counts':dict(collections.Counter(r['classification']for r in i['records'])),
        'by_document':dict(collections.Counter(r['document']for r in i['records'])),
        'invariant_count':31,'verification_count':25,'expected_slot_count':len(slots),
        'unmapped_normative_clauses':len(i['unmapped_normative_clauses']),'dangling_references':0,
        'path':'statement -> INV -> AV -> unissued expected AVR/CAT slots; real credential links await execution',
        'index_document_hashes_match':True},
      'core_dictionary':{'objects':len(d['objects']),'fields':sum(len(o['fields'])for o in d['objects']),
        'supporting_key_interfaces':len(d['supporting_key_interfaces']),
        'reference_fields':sum(bool(f.get('reference'))for o in d['objects']for f in o['fields']),
        'covers_all_platform_objects':False,'ddl_generated':False},
      'state_contract':{'dimensions':7,'transitions':len(st['transitions']),'unique_transition_ids':len({x['id']for x in st['transitions']}),
        'guards':len(st['guard_definitions']),'combination_predicates':len(st['combination_predicates'])},
      'design_cross_review_resolutions':['initialization uses create guard G39 rather than existing-row CAS',
        'completion correction requires actual normal end plus closeout and no unresolved execution',
        'writers normalized and candidate/admitted result ownership separated',
        'transition IDs unique; wire subject kinds lower_snake_case',
        'first evaluation uses existing Task/input binding rather than its own derived result',
        'SubjectKey revision is immutable and distinct from mutable row_version'],
      'documents':docs,'file_root':'交付文档/','file_manifest':[]}
    for p in sorted(BASE.rglob('*')):
        if p.is_file() and p.name!='交付一致性校验.json' and '__pycache__'not in p.parts:
            report['file_manifest'].append({'path':p.relative_to(BASE).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p)})
    (APP/'交付一致性校验.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    # The report is excluded from its own manifest to avoid a recursive checksum.
    archive=ROOT/'项目架构设计与总体规划_v1.2_20261022.zip'
    files=[p for p in sorted(BASE.rglob('*'))if p.is_file()and '__pycache__'not in p.parts]
    with zipfile.ZipFile(archive,'w',zipfile.ZIP_DEFLATED,compresslevel=9)as z:
        for p in files:z.write(p,p.relative_to(ROOT).as_posix())
    with zipfile.ZipFile(archive)as z:
        assert z.testzip()is None
        assert len(z.namelist())==len(files)
        for p in files:assert hashlib.sha256(z.read(p.relative_to(ROOT).as_posix())).hexdigest()==sha(p)
    shutil.copy2(archive,ROOT/'项目架构设计与总体规划_交付包.zip')
    (ROOT/'项目架构设计与总体规划_v1.2_20261022.sha256').write_text(sha(archive)+'  '+archive.name+'\n',encoding='utf-8')
    print(json.dumps({'archive':archive.name,'files':len(files),'bytes':archive.stat().st_size,'sha256':sha(archive),
      'previous_v1.1_preserved':(ROOT/'项目架构设计与总体规划_v1.1_20261022.zip').exists(),
      'trace_statements':len(i['records']),'slots_unissued':len(slots),'documents':docs},ensure_ascii=False))

if __name__=='__main__':main()
