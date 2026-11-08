import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
// 测试目录与前端应用分别归入tests和apps，导入当前实现而非旧路径副本。
import {scopeKey,bindPage,currentPage,bindSource,currentSource} from '../../apps/frontend/src/security/project-analysis-state.mjs';
const out=path.resolve(process.argv[2]);fs.mkdirSync(out,{recursive:false});
const scope={snapshotId:'snapshot-A',task:'task-A',section:'functions',page:0};
const base={schema:'security-project-analysis-page/1',analysis_id:'analysis-A',section:'functions',page:0,total:1,items:[{id:'function-A',name:'sample',span:null}],has_more:false,
 summary:{task_id:'task-A',analysis_id:'analysis-A',basis:{snapshot_id:'snapshot-A'}}};
const source={schema:'security-project-source/1',analysis_id:'analysis-A',source:{untrusted_source:true,span:{snapshot_id:'snapshot-A'},text:'inert source'}};
const rows=[];
const test=(name,fn)=>{try{fn();rows.push({name,ok:true});}catch(e){rows.push({name,ok:false,error:e.stack});}};
const changed=v=>({...scope,...v}),page=v=>({...structuredClone(base),...v});
test('same_scope_is_visible',()=>assert.equal(currentPage(bindPage(base,scope),scope),base));
test('functions_to_imports_cannot_render_old_rows',()=>assert.equal(currentPage(bindPage(base,scope),changed({section:'imports'})),null));
for(const [field,value]of Object.entries({snapshotId:'snapshot-B',task:'retained-task',section:'contexts',page:1})){
 test('mismatched_'+field,()=>assert.equal(currentPage(bindPage(base,scope),changed({[field]:value})),null));
}
test('late_response_cannot_replace_new_page',()=>{const bound=bindPage(base,scope);assert.equal(currentPage(bound,changed({section:'calls',page:2})),null);});
test('empty_response_means_no_rows_not_stale_rows',()=>assert.equal(currentPage(bindPage(page({items:[],total:0}),scope),scope).items.length,0));
test('wrong_schema_rejected',()=>assert.throws(()=>bindPage(page({schema:'legacy'}),scope)));
test('wrong_server_section_rejected',()=>assert.throws(()=>bindPage(page({section:'imports'}),scope)));
test('wrong_server_page_rejected',()=>assert.throws(()=>bindPage(page({page:1}),scope)));
test('wrong_run_response_rejected',()=>assert.throws(()=>bindPage(page({summary:{...base.summary,task_id:'task-B'}}),scope)));
test('wrong_snapshot_response_rejected',()=>assert.throws(()=>bindPage(page({summary:{...base.summary,basis:{snapshot_id:'snapshot-B'}}}),scope)));
test('wrong_analysis_response_rejected',()=>assert.throws(()=>bindPage(page({analysis_id:'other-analysis'}),scope)));
test('missing_analysis_identity_rejected',()=>assert.throws(()=>bindPage(page({analysis_id:undefined,summary:{...base.summary,analysis_id:undefined}}),scope)));
test('malformed_total_rejected',()=>assert.throws(()=>bindPage(page({total:false}),scope)));
test('missing_import_targets_not_silently_unknown',()=>assert.throws(()=>bindPage(page({section:'imports'}),changed({section:'imports'}))));
test('missing_context_snippets_not_silently_empty',()=>assert.throws(()=>bindPage(page({section:'contexts'}),changed({section:'contexts'}))));
test('missing_plan_conditions_not_silently_empty',()=>assert.throws(()=>bindPage(page({section:'plans'}),changed({section:'plans'}))));
test('scope_delimiters_do_not_collide',()=>assert.notEqual(scopeKey({...scope,snapshotId:'a/b',task:'c'}),scopeKey({...scope,snapshotId:'a',task:'b/c'})));
test('bound_source_visible',()=>assert.equal(currentSource(bindSource(source,scope,'analysis-A'),scope,'analysis-A'),source));
test('late_source_for_old_tab_hidden',()=>assert.equal(currentSource(bindSource(source,scope,'analysis-A'),changed({section:'imports'}),'analysis-A'),null));
test('late_source_for_old_run_hidden',()=>assert.equal(currentSource(bindSource(source,scope,'analysis-A'),changed({task:'task-B'}),'analysis-A'),null));
test('late_source_for_old_analysis_hidden',()=>assert.equal(currentSource(bindSource(source,scope,'analysis-A'),scope,'analysis-B'),null));
test('source_wrong_snapshot_rejected',()=>assert.throws(()=>bindSource({...source,source:{...source.source,span:{snapshot_id:'snapshot-B'}}},scope,'analysis-A')));
test('source_missing_analysis_rejected',()=>assert.throws(()=>bindSource({...source,analysis_id:undefined},scope,undefined)));
test('source_untrusted_marker_required',()=>assert.throws(()=>bindSource({...source,source:{...source.source,untrusted_source:false}},scope,'analysis-A')));
const result={ok:rows.every(r=>r.ok),tests:rows.length,cases:rows,source_execution:false,model_calls:0};
fs.writeFileSync(path.join(out,'result.json'),JSON.stringify(result,null,2));
const xml=s=>s.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('"','&quot;');
fs.writeFileSync(path.join(out,'junit.xml'),'<testsuite name="D112 UI scope" tests="'+rows.length+'" failures="'+rows.filter(r=>!r.ok).length+'">'+rows.map(r=>'<testcase name="'+r.name+'">'+(r.ok?'':'<failure>'+xml(r.error)+'</failure>')+'</testcase>').join('')+'</testsuite>');
console.log(JSON.stringify(result));process.exitCode=result.ok?0:1;
