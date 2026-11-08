// 历史台账分组的离线夹具检查；本文件执行时会导入分组模块并写检查记录，注释维护不执行它。
import assert from 'node:assert/strict';
import {readFile, mkdir, writeFile} from 'node:fs/promises';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
// 本文件迁入tests/verification；原件输出仍绑定项目根runtime，不迁移旧检查记录。
const root = resolve(import.meta.dirname, '../..');
// Import a data URL because the browser module deliberately has no Node package boundary.
const source = await readFile(resolve(root, 'src/product_console/static/ledger.js'), 'utf8');
const {groupInspections, selectInspections, groupProjects, inspectionSummary} = await import(`data:text/javascript;base64,${Buffer.from(source).toString('base64')}`);
const started = new Date().toISOString();
const checks = [];
// 断言成功后才登记passed；失败不会先留下该项通过记录。
function check(name, action) { action(); checks.push({name, passed:true}); }
// 样例ID与批次ID分离：四行样例仍属于同一次方法检查，不应膨胀成四次执行。
const sample = (method, code, number) => ({id:`${method}-${number}`, domain:'security', target:'lab',
  subject_ids:['asset'], executed_at:`2026-10-25T0${number}:00:00Z`, verdict:{normalized_code:code, raw:code},
  presentation:{inspection_id:`batch-${method}`, inspection_title:method, project_key:method, project_name:`${method}靶场`,
    sample_label:['漏洞样例','正常对照样例','修复复测样例','证据不足样例'][number], evidence_grade:'受控实验室 · 未经独立复核'}});
const records = ['SQLi','会话'].flatMap(method=>['finding','no_finding','no_finding','inconclusive'].map((code,i)=>sample(method,code,i)));
for(let i=0;i<7;i++) records.push({id:`run-${i}`,domain:'quality',target:i<4?'InvenTree':'Paperless',subject_ids:['quality'],verdict:{raw:[]},
  presentation:{inspection_id:`run-${i}`,project_key:i<4?'inventree':'paperless',project_name:i<4?'InvenTree':'Paperless',title:'质量观察'}});
records.push({id:'dependencies',domain:'security',target:'InvenTree',subject_ids:['dependencies'],verdict:{raw:{命中:3,未命中:147,无法判定:15}},
  presentation:{inspection_id:'dependency-batch',project_key:'inventree',project_name:'InvenTree',title:'依赖公告匹配'}});
check('sixteen_source_rows_are_ten_inspections',()=>assert.equal(groupInspections(records).length,10));
check('security_nine_source_rows_are_three_inspections',()=>assert.equal(selectInspections(records,{domain:'security'}).length,3));
check('four_samples_remain_one_inspection',()=>assert.equal(groupInspections(records).find(g=>g.id==='batch-SQLi').records.length,4));
check('sample_distribution_preserves_one_two_one',()=>assert.deepEqual(inspectionSummary(groupInspections(records).find(g=>g.id==='batch-SQLi')).counts,{finding:1,no_finding:2,inconclusive:1,unmapped:0}));
check('sample_search_keeps_whole_inspection',()=>assert.equal(selectInspections(records,{query:'修复复测样例'})[0].records.length,4));
check('project_aggregation_shares_quality_and_dependencies',()=>assert.equal(groupProjects(groupInspections(records)).find(g=>g.key==='inventree').inspections.length,5));
// 缺判定的负例必须落unmapped，不能被展示层补成未发现。
check('missing_verdict_does_not_become_no_finding',()=>assert.equal(inspectionSummary({records:[{...records[0],verdict:{}}]}).counts.unmapped,1));
check('distinct_batches_never_merge_same_method_target',()=>assert.equal(groupInspections([records[0],{...records[0],id:'later',presentation:{...records[0].presentation,inspection_id:'later-batch'}}]).length,2));
// 对象筛选只关联到部分样例时，保留总记录数并声明partial。
check('partial_association_is_declared',()=>{
  const changed=records.map((record,i)=>i===0?{...record,subject_ids:[]}:record);
  const group=selectInspections(changed,{subject:'asset'}).find(g=>g.id==='batch-SQLi');
  assert.equal(group.records.length,3);assert.equal(group.totalRecords,4);assert.equal(group.partial,true);
});
check('component_counts_are_not_expanded_to_inspections',()=>assert.equal(inspectionSummary(groupInspections(records).find(g=>g.id==='dependency-batch')).text,'命中 3 / 未命中 147 / 无法判定 15'));
check('unmapped_records_keep_individual_identity',()=>assert.equal(groupInspections([{id:'a'},{id:'b'}]).length,2));
// 这些仅是纯分组语义成绩，不代表浏览器或历史证据完整性已核；结果独占新文件。
const folder=resolve(root,'runtime/d10/ledger-checks',new Date().toISOString().replace(/[-:]/g,'').replace(/\.\d+Z$/,'Z'));
await mkdir(folder,{recursive:true});
const result={schema:'d10-ledger-grouping-checks/v1',started_at:started,finished_at:new Date().toISOString(),passed:true,count:checks.length,checks,
  limits:'Pure grouping semantics against named fixtures; not browser or original-evidence verification.'};
await writeFile(resolve(folder,'result.json'),JSON.stringify(result,null,2)+'\n',{flag:'wx'});
console.log(JSON.stringify({path:resolve(folder,'result.json'),count:checks.length,passed:true}));
