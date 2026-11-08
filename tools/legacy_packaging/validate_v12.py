# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
from pathlib import Path
import json,re,hashlib

ROOT=Path(__file__).resolve().parents[2]
if ROOT.name=='校验工具':ROOT=ROOT.parent
BASE=ROOT if ROOT.name=='交付文档' else ROOT/'交付文档'
APP=BASE/'附录'
def load(n):return json.loads((APP/n).read_text(encoding='utf-8-sig'))

def predicate_fixture_check(s):
    unknown=object()
    refs={x['id']:x['predicate'] for x in s['guard_definitions']+s['combination_predicates']}
    def ev(ast,ctx,stack=()):
        op,arg=next(iter(ast.items()))
        if op=='const':return arg
        if op=='var':
            v=ctx
            for k in arg.split('.'):
                if not isinstance(v,dict) or k not in v:return unknown
                v=v[k]
            return v
        if op=='predicate_ref':
            assert arg not in stack and arg in refs
            return ev(refs[arg],ctx,stack+(arg,))
        if op in ('all','any'):
            vs=[ev(x,ctx,stack) for x in arg]
            if op=='all':
                if any(v is False for v in vs):return False
                return True if all(v is True for v in vs) else unknown
            if any(v is True for v in vs):return True
            return False if all(v is False for v in vs) else unknown
        if op=='not':
            v=ev(arg,ctx,stack);return not v if type(v) is bool else unknown
        a,b=[ev(x,ctx,stack) for x in arg]
        if a is unknown or b is unknown:return unknown
        if op=='eq':return type(a)==type(b) and a==b
        if op=='in':return any(type(a)==type(x) and a==x for x in b) if isinstance(b,list) else unknown
        if op=='gte':return a>=b if type(a) in (int,float) and type(b) in (int,float) else unknown
        raise ValueError(op)
    results=[]
    for t in s['test_cases']:
        vals={i:ev(refs[i],t['input']) for i in t['predicate_ids']}
        actual='accept' if all(v is True for v in vals.values()) else 'reject'
        violated=[i for i,v in vals.items() if v is not True]
        expected=t['expected']
        passed=actual==expected['decision'] and sorted(violated)==sorted(expected.get('violated_predicate_ids',[]))
        results.append({'case_id':t['id'],'static_ast_expected_match':passed,'derived_decision':actual,
          'derived_failed_or_indeterminate':violated,'expected':expected})
    return results

def run():
    s=load('状态转换契约.json')
    results=predicate_fixture_check(s)
    print('AST_DESIGN_FIXTURES',len(results),sum(x['static_ast_expected_match'] for x in results))
    for x in results:
        if not x['static_ast_expected_match']:print(json.dumps(x,ensure_ascii=False))
    dump={'validation_type':'static_contract_predicate_fixture_evaluation',
      'scope':'Only evaluate authored AST against synthetic fixture fields; no trusted resolver, live state transition, database, engine or AV runtime was tested.',
      'runtime_status':'not_executed','actual_attestations_issued':0,'results':results}
    (APP/'状态谓词静态校验.json').write_text(json.dumps(dump,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    assert all(x['static_ast_expected_match'] for x in results)

def link_check():
    missing=[]
    for p in BASE.rglob('*.md'):
        text=p.read_text(encoding='utf-8-sig')
        for link in re.findall(r'(?<!!)\[[^\]\n]+\]\(([^)\n]+)\)',text):
            if re.match(r'^(https?|mailto):',link):continue
            path,sep,anchor=link.partition('#');target=(p.parent/path).resolve() if path else p
            if not target.exists():missing.append((str(p.relative_to(BASE)),link,'missing_file'));continue
            if anchor and target.suffix=='.md':
                t=target.read_text(encoding='utf-8-sig');anchors=set(re.findall(r'<a id="([^"]+)"',t))
                for h in re.findall(r'^#+ (.+)$',t,re.M):
                    anchors.add(re.sub(r'[^\w\s-]','',h.lower()).replace(' ','-'))
                if anchor not in anchors:missing.append((str(p.relative_to(BASE)),link,'missing_anchor'))
    print('MISSING_LINKS',len(missing))
    for x in missing[:50]:print(x)
    return missing

def audit_all():
    checks={};errors=[]
    js={p.relative_to(BASE).as_posix():json.loads(p.read_text(encoding='utf-8-sig')) for p in BASE.rglob('*.json')}
    checks['json_parse_count']=len(js)
    d=load('核心数据字典v0.json');s=load('状态转换契约.json');m=load('对象写权限矩阵.json')
    v=load('架构验证目录.json');iv=load('强约束台账.json');ix=load('约束覆盖索引.json');mp=load('术语与范围映射.json')
    checks['core_objects']=len(d['objects']);checks['core_fields']=sum(len(o['fields'])for o in d['objects'])
    checks['writers']=len(m['objects']);checks['dimensions']=len(s['dimensions']);checks['transitions']=len(s['transitions'])
    checks['guards']=len(s['guard_definitions']);checks['combination_predicates']=len(s['combination_predicates'])
    checks['verifications']=len(v['verifications']);checks['invariants']=len(iv['invariants']);checks['indexed_statements']=len(ix['records'])
    def test(ok,msg):
        if not ok:errors.append(msg)
    test(checks['core_objects']==15,'core15');test(checks['core_fields']==251,'fields251')
    test(checks['writers']==47,'writer47');test(checks['dimensions']==7,'dimensions7')
    test(len({o['object']for o in m['objects']})==47,'duplicate_object')
    arch=(BASE/'项目架构设计.md').read_text(encoding='utf-8')
    inventory_section=arch[arch.index('### 5.2'):arch.index('### 5.3')]
    inventory={name for line in inventory_section.splitlines() if line.startswith('|') for name in re.findall(r'\b[A-Z][A-Za-z]+\b',line.split('|')[2])}
    test(inventory=={o['object']for o in m['objects']},'writer inventory differs from architecture5.2')
    test(len({e['id']for e in s['transitions']})==len(s['transitions']),'duplicate_transition_id')
    test(checks['guards']==40 and checks['combination_predicates']==15,'guard/predicate_counts')
    tests={a['verification_ref']:a for a in v['verifications']};invs={a['id']:a for a in iv['invariants']}
    test(set(tests)=={f'AV{i:02d}'for i in range(1,26)},'AV01-25')
    test(set(invs)=={f'INV{i:02d}'for i in range(1,32)},'INV01-31')
    for i,a in invs.items():
        test(bool(a.get('verification_refs'))and bool(a.get('attestation_refs')),i+' empty evidence mapping')
        test(set(a['verification_refs'])<=set(tests),i+' dangling AV')
        for av in a['verification_refs']:test(i in tests[av]['invariant_ids'],i+' asymmetric '+av)
    for a in v['verifications']:
        test(bool(a['pass_fail_criteria']) and bool(a['setup']['environment_profile_refs'])and bool(a['evidence_artifacts']),a['verification_ref']+' missing criteria')
        test(a['estimate_person_days']['min']>0 and a['estimate_person_days']['max']>=a['estimate_person_days']['min'],a['verification_ref']+' estimates')
        test(a['actual']is None and a['status']=='not_executed',a['verification_ref']+' false runtime')
        for slot in a['required_attestation_refs']:test(slot['issued_ref']is None and slot['kind']=='expected_slot','false attestation')
    for r in ix['records']:
        test(set(r['invariant_ids'])<=set(invs),r['statement_id']+' dangling INV')
        wanted=sorted({av for i in r['invariant_ids']for av in invs[i]['verification_refs']})
        test(r['verification_refs']==wanted,r['statement_id']+' wrong AV closure')
        wanted_slots={x['expected_slot']for i in r['invariant_ids']for x in invs[i]['attestation_refs']}
        test({x['expected_slot']for x in r['attestation_refs']}==wanted_slots,r['statement_id']+' wrong slot closure')
        actual=(BASE/r['document']).read_text(encoding='utf-8').splitlines()[r['line']-1]
        test(actual==r['statement'],r['statement_id']+' stale source line')
    test(not ix['unmapped_normative_clauses'],'unmapped clauses')
    for h in ix['document_hashes']:
        test(hashlib.sha256((BASE/h['document']).read_bytes()).hexdigest()==h['sha256'],'stale hash '+h['document'])
    a={(z['domain_id'],c)for z in mp['domain_to_classes']for c in z['technical_class_ids']}
    b={(d,z['class_id'])for z in mp['class_to_domains']for d in z['domain_ids']}
    test(a==b,'mapping not bidirectional');test(len(mp['domain_to_classes'])==40 and len(mp['class_to_domains'])==24,'mapping counts')
    test(len(mp['p0_to_milestones'])==20,'P0 counts')
    for o in d['objects']:
        names=[f['name']for f in o['fields']];test(len(names)==len(set(names)),o['object_name']+' duplicate field')
        test(all(k in names for k in o['primary_key']),o['object_name']+' missing PK')
    ref_types={o['object_name']for o in d['objects']}|{o['interface_name']for o in d['supporting_key_interfaces']}
    for o in d['objects']:
        for f in o['fields']:
            if f.get('reference'):test(f['reference']['target']in ref_types,o['object_name']+'.'+f['name']+' unresolved typed key')
    subject=next(x for x in d['supporting_key_interfaces']if x['interface_name']=='SubjectKey')
    test(subject.get('binding_profile_v0',{}).get('logical_name')=='SubjectKeyRevisionBinding','missing subject revision binding')
    test(subject['professional_kind_mapping']['control_assessment']['v0_admission_policy']=='disabled','control subject cycle')
    invocations={e['id']:e for e in s['transitions']}
    for t in s['transitions']:
        for g in t['guard_ids']:test(g in {x['id']for x in s['guard_definitions']},'dangling guard '+g)
        if t['mutation_mode']=='initialize':test('G39'in t['guard_ids']and 'G00'not in t['guard_ids'],t['id']+' update CAS on initialization')
    for i in ['EXCOR_error_completed','EXCOR_cancelled_completed']:test('G08'in invocations[i]['guard_ids']and 'G09'in invocations[i]['guard_ids'],i+' missing real end guard')
    schema=js['附录/架构契约/结论与授权.schema.json']; samples=js['附录/架构契约/契约样例.json'];original=js['附录/架构契约/结构校验结果.json']
    for name,k in [('结论与授权.schema.json','schema_sha256'),('契约样例.json','samples_sha256')]:
        test(hashlib.sha256((APP/'架构契约'/name).read_bytes()).hexdigest()==original[k],'original artifact changed '+name)
    # Check authored tables/fences, not browser layout.
    for p in BASE.rglob('*.md'):
        fence=False;table=None
        for n,line in enumerate(p.read_text(encoding='utf-8-sig').splitlines(),1):
            if line.startswith(('~~~','```')):fence=not fence;table=None;continue
            if fence:continue
            if line.startswith('|'):
                columns=len(re.split(r'(?<!\\)\|',line))-2
                if table is None:table=columns
                test(columns==table,str(p.relative_to(BASE))+f':{n} table columns')
            else:table=None
        test(not fence,str(p)+' unclosed fence')
    checks['errors']=errors;checks['static_only']=True;checks['runtime_validation']='not_executed'
    print('AUDIT',json.dumps(checks,ensure_ascii=False))
    return checks

if __name__=='__main__':
    run()
    missing=link_check()
    checks=audit_all()
    assert not missing and not checks['errors']
