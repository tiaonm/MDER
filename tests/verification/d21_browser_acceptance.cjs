// Actual UI acceptance for D21. Every mutation is an explicit UI action.
// create: one platform handling note, one new approved retest, one comparison,
// and one material follow-up note. readback: GET-only review of that receipt.
const {chromium} = require('C:/Users/hegua/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright');
const fs = require('node:fs/promises');
const path = require('node:path');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const root = path.resolve(__dirname,'..');
const mode = process.argv[2];
const origin = 'http://127.0.0.1:18769';
const importId = 'local-cea63ffa428e5e89b3bb41cefeb654f7';
const projectId = '0dd38570-a37b-514b-abdb-c613c987c050';
const materialId = '489e50fb-a059-47a6-83b1-e713c6622c1c';
const baselineId = 'd18-31173c77b6d044238b60c3c959cce9bb';
const platformDescription = '登记 D20 已实际完成的平台报告生成修订：0.12.0rc2 将 JSON 内源码文本误判为宿主路径，0.12.0rc3 已修正原始文本预检查并保留实际结果包内全部 JSON 解码后的路径校验，rc3 运行已交付报告。本记录说明平台处理，不表示目标源码已修改或业务问题已修复；须以本次新任务和比较核对结果，旧任务及覆盖缺口继续保留。';
const platformRevision = 'D20：0.12.0rc2 → 0.12.0rc3；实施记录/D20_交接.md';
const materialDescription = '尚待补充原件，未验证控制；本次仅登记材料跟进，不改变原候选判断或覆盖缺口。';
const materialRevision = 'D19 工程资产样例材料 v1；原件待补充';
const statusIs = (response,method,pathname) => new URL(response.url()).pathname===pathname && response.request().method()===method;
const followupsIs = (response,subjectId) => statusIs(response,'GET','/api/followups') && new URL(response.url()).searchParams.get('subject_id')===subjectId;
const identities = values => values.map(value=>({id:value.id,sha256:value.sha256})).sort((a,b)=>a.id.localeCompare(b.id));
const same = (left,right) => JSON.stringify(left)===JSON.stringify(right);
const allPass = summary => summary?.total===27 && summary.passed===27 && summary.failed===0 && summary.errors===0 && summary.skipped===0;
const runFacts = run => ({id:run.id,status:run.status,source_sha256:run.source_sha256,evidence_sha256:run.evidence_sha256,report_available:run.report_available,summary:run.summary});

(async()=>{
  const stamp=new Date().toISOString().replace(/[-:.]/g,'')+'-'+crypto.randomBytes(4).toString('hex');
  const folder=path.join(root,'runtime/d21/browser-acceptance',stamp);
  await fs.mkdir(folder,{recursive:true});
  const result={schema:'d21-real-browser-acceptance/v1',mode,started_at:new Date().toISOString(),passed:false,
    browser_engine:'Microsoft Edge via Playwright; clean ephemeral context',import_id:importId,subject_id:projectId,
    material_subject_id:materialId,baseline_job_id:baselineId,checks:[],requests:[],page_errors:[],blocked_requests:[]};
  let browser,page;
  const check=(name,condition)=>{result.checks.push({name,passed:Boolean(condition)});assert(condition,name);};
  async function readResponse(promise,name) {
    const response=await promise;
    check(name,response.status()>=200 && response.status()<300);
    return response.json();
  }
  async function refresh(panel,subjectId) {
    const response=page.waitForResponse(value=>followupsIs(value,subjectId));
    await panel.getByRole('button',{name:'刷新问题与复测',exact:true}).click();
    const data=await readResponse(response,`followups_read_${subjectId}`);
    await panel.locator('.followup-subject[aria-busy="false"]').waitFor();
    return data;
  }
  async function home(subjectId) {
    await page.locator('[data-view="home"]').click();
    const panel=page.locator('#home-view').getByRole('region',{name:'问题、修复与复测',exact:true});
    const select=panel.getByLabel('选择问题与复测对象',{exact:true});
    await select.waitFor();
    if(await select.inputValue()!==subjectId) {
      const response=page.waitForResponse(value=>followupsIs(value,subjectId));
      await select.selectOption(subjectId);
      await readResponse(response,`select_object_${subjectId}`);
      await panel.locator('.followup-subject[aria-busy="false"]').waitFor();
    }
    return {panel,data:await refresh(panel,subjectId)};
  }
  async function saveNote(panel,subjectId,itemId,changeKind,description,revision) {
    const form=panel.getByRole('region',{name:'处理与修复记录',exact:true});
    await form.getByLabel('选择问题或待确认项',{exact:true}).selectOption(itemId);
    await form.getByLabel('处理类型',{exact:true}).selectOption(changeKind);
    await form.getByLabel('处理说明',{exact:true}).fill(description);
    await form.getByLabel('版本或材料引用',{exact:true}).fill(revision);
    const response=page.waitForResponse(value=>statusIs(value,'POST','/api/followups/repairs'));
    await form.getByRole('button',{name:'追加处理记录',exact:true}).click();
    const repair=await readResponse(response,`handling_note_saved_${changeKind}`);
    check(`handling_note_bound_${changeKind}`,repair.subject_id===subjectId && repair.issue.id===itemId && repair.change_kind===changeKind && repair.description===description && repair.revision_ref===revision);
    await form.locator(`[data-repair-id="${repair.id}"]`).waitFor();
    return repair;
  }
  async function executionPanel() {
    await page.locator('[data-view="tests"]').click();
    await page.locator(`[data-local-project-id="${importId}"]`).click();
    const panel=page.locator('#tests-view').getByRole('region',{name:'导入项目的真实测试执行',exact:true});
    await panel.getByRole('button',{name:'刷新测试状态',exact:true}).waitFor();
    return panel;
  }
  async function selectJob(panel,jobId) {
    const response=page.waitForResponse(value=>statusIs(value,'GET','/api/imported-tests'));
    await panel.getByRole('button',{name:'刷新测试状态',exact:true}).click();
    const listed=await readResponse(response,`task_list_read_${jobId}`);
    const ordered=listed.items.filter(item=>item.import_id===importId).sort((a,b)=>String(b.created_at||'').localeCompare(String(a.created_at||'')) || b.id.localeCompare(a.id));
    const index=ordered.findIndex(item=>item.id===jobId);
    check(`task_list_has_${jobId}`,index>=0);
    await page.waitForFunction(count=>document.querySelectorAll('#tests-view .imported-run-job').length===count,ordered.length);
    await panel.locator('.imported-run-job').nth(index).click();
    const detail=panel.getByRole('region',{name:'导入项目测试任务详情',exact:true});
    await detail.waitFor();
    return {job:ordered[index],detail};
  }
  async function verifyComparison(panel,comparison,expectedGaps) {
    check('comparison_is_report_recovery',comparison.analysis.classification==='report_recovered');
    check('comparison_has_exact_runs',comparison.baseline.id===baselineId && comparison.candidate.id===result.job_id);
    check('comparison_has_27_shared_zero_added_removed',comparison.analysis.cases.shared.length===27 && comparison.analysis.cases.added.length===0 && comparison.analysis.cases.removed.length===0);
    check('comparison_keeps_all_gaps',same(identities(comparison.remaining_gaps),expectedGaps));
    check('comparison_sources_current',comparison.evidence_current===true);
    await panel.getByLabel('查看已保存对比',{exact:true}).selectOption(comparison.id);
    const shown=panel.getByRole('region',{name:'保存的复测对比',exact:true});
    await shown.waitFor();
    check('comparison_visible_and_exact',await shown.getAttribute('data-comparison-id')===comparison.id);
    check('all_case_names_displayed',await shown.locator('.followup-case-table tbody tr').count()===27 && (await shown.innerText()).includes(comparison.analysis.cases.shared[0].name));
    check('comparison_gaps_visible',await shown.locator('[data-gap-id]').count()===expectedGaps.length);
    const download=shown.getByRole('link',{name:'下载对比报告',exact:true});
    check('report_download_bound_to_comparison',await download.getAttribute('href')===`/api/followups/comparisons/${comparison.id}/report`);
    const downloaded=page.waitForEvent('download');
    await download.click();
    const receipt=await downloaded;
    const destination=path.join(folder,mode==='readback'?'readback-comparison.md':'comparison.md');
    await receipt.saveAs(destination);
    const report=await fs.readFile(destination,'utf8');
    check('download_contains_original_ids_sha_and_gaps',report.includes(comparison.id) && report.includes(comparison.sha256) && report.includes(baselineId) && report.includes(result.job_id) && comparison.remaining_gaps.every(gap=>report.includes(gap.title)));
    result.report_sha256=crypto.createHash('sha256').update(report).digest('hex');
    await shown.screenshot({path:path.join(folder,mode==='readback'?'readback-comparison.png':'comparison.png')});
  }
  try {
    if(!['create','readback'].includes(mode))throw Error('MODE_MUST_BE_CREATE_OR_READBACK');
    const prior=mode==='readback'?JSON.parse(await fs.readFile(process.argv[3],'utf8')):null;
    if(prior && (prior.schema!==result.schema || prior.mode!=='create' || !prior.passed || prior.subject_id!==projectId || prior.material_subject_id!==materialId || prior.baseline_job_id!==baselineId || !prior.job_id || !prior.repair_id || !prior.comparison_id || !prior.material_repair_id || !prior.material_gap_id))throw Error('INVALID_CREATE_RECEIPT');
    browser=await chromium.launch({channel:'msedge',headless:true});
    const context=await browser.newContext({viewport:{width:1440,height:1000},locale:'zh-CN',timezoneId:'Asia/Shanghai',acceptDownloads:true});
    await context.route('**/*',route=>{
      const request=route.request(), url=new URL(request.url());
      if(url.origin!==origin || (mode==='readback' && !['GET','HEAD'].includes(request.method()))) {
        result.blocked_requests.push({method:request.method(),origin:url.origin,path:url.pathname});
        return route.abort();
      }
      return route.continue();
    });
    page=await context.newPage();page.setDefaultTimeout(20000);
    page.on('pageerror',error=>result.page_errors.push(error.message));
    page.on('response',response=>{const url=new URL(response.url());if(url.pathname.startsWith('/api/'))result.requests.push({method:response.request().method(),path:url.pathname,status:response.status()});});
    await page.goto(origin+'/',{waitUntil:'domcontentloaded'});
    let {panel,data}=await home(projectId);
    const initial=data.catalog;
    check('tutorial_import_is_bound',initial.subject.id===projectId && initial.import_id===importId);
    const oldRun=initial.jobs.find(job=>job.id===baselineId);
    check('old_error_result_preserved',oldRun?.status==='error' && allPass(oldRun.summary) && oldRun.report_available===false && oldRun.evidence_ready===true);
    const issue=initial.issues.find(item=>item.job_id===baselineId && item.kind==='platform_report');
    check('platform_has_report_issue_and_gaps',initial.issues.length===1 && !!issue && initial.gaps.length>0);
    const gapIds=identities(initial.gaps), issueIds=identities(initial.issues);
    result.baseline=runFacts(oldRun);result.issue_id=issue.id;result.issue_sha256=issue.sha256;
    result.project_gaps=gapIds;result.project_issues=issueIds;
    await panel.locator(`[data-issue-id="${issue.id}"]`).waitFor();
    check('issues_and_gaps_visible_separately',await panel.getByRole('region',{name:'平台整理的问题说明',exact:true}).locator('[data-issue-id]').count()===1 && await panel.getByRole('region',{name:'保留的覆盖缺口与待确认项',exact:true}).locator('[data-gap-id]').count()===gapIds.length);
    if(mode==='create') {
      const repair=await saveNote(panel,projectId,issue.id,'platform',platformDescription,platformRevision);
      result.repair_id=repair.id;result.repair_sha256=repair.sha256;
      data=await refresh(panel,projectId);
      check('note_does_not_remove_issue_or_gaps',same(identities(data.catalog.issues),issueIds) && same(identities(data.catalog.gaps),gapIds));
      const entry=panel.getByRole('region',{name:'新复测与前后对比',exact:true});
      await entry.getByLabel('基线运行',{exact:true}).selectOption(baselineId);
      await entry.getByLabel('关联处理记录',{exact:true}).selectOption(repair.id);
      check('retest_is_available_from_confirmed_baseline',data.retest_availability.ready===true && await entry.getByRole('button',{name:'发起新复测',exact:true}).isEnabled());
      const response=page.waitForResponse(value=>statusIs(value,'POST','/api/followups/retests'));
      await entry.getByRole('button',{name:'发起新复测',exact:true}).click();
      const started=await readResponse(response,'new_retest_requested_once_through_ui');
      result.job_id=started.job.id;result.retest_id=started.link.id;
      check('new_retest_is_exact_target_and_new_task',started.job.id!==baselineId && started.job.import_id===importId && started.job.project_id===projectId && started.job.source_sha256===oldRun.source_sha256 && started.link.baseline.id===baselineId && started.link.repair_id===repair.id);
      await panel.getByRole('button',{name:'查看本次复测任务 →',exact:true}).click();
    } else {
      for(const key of ['job_id','retest_id','repair_id','repair_sha256','comparison_id','comparison_sha256','material_repair_id','material_repair_sha256','material_gap_id','material_gap_sha256'])result[key]=prior[key];
      check('same_old_result_after_restart',same(runFacts(oldRun),prior.baseline));
      check('same_project_issues_and_gaps_after_restart',same(issueIds,prior.project_issues) && same(gapIds,prior.project_gaps));
      const repair=data.repairs.find(item=>item.id===prior.repair_id);
      check('same_platform_note_after_restart',repair?.sha256===prior.repair_sha256 && repair.description===platformDescription && repair.revision_ref===platformRevision && repair.evidence_current===true);
      check('same_retest_intent_links_actual_task',data.retests.some(item=>item.intent.id===prior.retest_id && item.job_id===prior.job_id && item.status==='completed'));
      await panel.locator(`[data-repair-id="${prior.repair_id}"]`).waitFor();
    }
    const execution=await executionPanel();
    let selected=await selectJob(execution,result.job_id);
    if(mode==='create') {
      // The existing task panel polls the admitted task; a start receipt is not a result.
      await page.waitForFunction(()=>{const element=document.querySelector('#tests-view [aria-label="导入项目测试任务详情"] > header');return element && ['已完成','测试未通过','执行出错','已停止','执行状态待核实'].some(value=>element.textContent.includes(value));},null,{timeout:90000});
      selected=await selectJob(execution,result.job_id);
    }
    const current=selected.job,detail=selected.detail;
    check('new_task_completed_with_27_pass',current.status==='completed' && allPass(current.summary));
    check('new_task_cleanup_confirmed',current.cleanup?.exit_confirmed===true && current.cleanup?.removed===true && current.cleanup?.responsibility_retained===false);
    check('new_task_report_available',typeof current.report_url==='string' && current.report_url.includes(current.id));
    result.summary=current.summary;result.cleanup=current.cleanup;
    const totalCounts=detail.getByLabel('本次JUnit记录统计',{exact:true});await totalCounts.waitFor();
    check('new_task_ui_displays_27',await totalCounts.locator('strong').nth(4).innerText()==='27');
    const reportResponse=page.waitForResponse(value=>statusIs(value,'GET',`/api/imported-tests/${current.id}/report`));
    await detail.getByRole('button',{name:'查看本次报告',exact:true}).click();
    check('new_task_original_report_readable',(await reportResponse).status()===200);
    await detail.getByRole('region',{name:'本次测试报告',exact:true}).waitFor();
    await detail.screenshot({path:path.join(folder,mode==='readback'?'readback-task.png':'new-task.png')});
    const oldSelection=await selectJob(execution,baselineId);
    check('old_task_in_original_task_list_unchanged',oldSelection.job.status==='error' && allPass(oldSelection.job.summary) && !oldSelection.job.report_url);
    await oldSelection.detail.screenshot({path:path.join(folder,mode==='readback'?'readback-old-task.png':'old-task.png')});
    ({panel,data}=await home(projectId));
    const newRun=data.catalog.jobs.find(job=>job.id===result.job_id);
    check('new_task_evidence_ready_for_comparison',newRun?.evidence_ready===true && newRun.report_available===true && allPass(newRun.summary));
    check('new_task_does_not_remove_old_issue_or_gaps',same(identities(data.catalog.issues),issueIds) && same(identities(data.catalog.gaps),gapIds) && same(runFacts(data.catalog.jobs.find(job=>job.id===baselineId)),result.baseline));
    let comparison;
    if(mode==='create') {
      const entry=panel.getByRole('region',{name:'新复测与前后对比',exact:true});
      await entry.getByLabel('基线运行',{exact:true}).selectOption(baselineId);
      await entry.getByLabel('关联处理记录',{exact:true}).selectOption(result.repair_id);
      await entry.getByLabel('后续运行',{exact:true}).selectOption(result.job_id);
      const response=page.waitForResponse(value=>statusIs(value,'POST','/api/followups/comparisons'));
      await entry.getByRole('button',{name:'保存前后对比',exact:true}).click();
      comparison=await readResponse(response,'comparison_saved_through_ui');
      result.comparison_id=comparison.id;result.comparison_sha256=comparison.sha256;
      await panel.locator(`[data-comparison-id="${comparison.id}"]`).waitFor();
    } else {
      comparison=data.comparisons.find(item=>item.id===prior.comparison_id);
      check('same_comparison_after_restart',comparison?.sha256===prior.comparison_sha256 && comparison.repair_id===prior.repair_id);
    }
    await verifyComparison(panel,comparison,gapIds);
    if(prior)check('same_download_after_restart',result.report_sha256===prior.report_sha256);
    ({panel,data}=await home(materialId));
    const materialGaps=identities(data.catalog.gaps);
    check('material_pending_items_are_separate_from_issues',data.catalog.subject.kind==='asset_group' && data.catalog.issues.length===0 && materialGaps.length>0);
    check('material_has_no_retest_entrance',data.catalog.import_id===null && data.catalog.jobs.length===0 && await panel.getByRole('button',{name:'发起新复测',exact:true}).count()===0);
    check('material_gaps_are_visible',await panel.getByRole('region',{name:'保留的覆盖缺口与待确认项',exact:true}).locator('[data-gap-id]').count()===materialGaps.length);
    result.material_gaps=materialGaps;
    if(mode==='create') {
      const gap=data.catalog.gaps[0];result.material_gap_id=gap.id;result.material_gap_sha256=gap.sha256;
      const repair=await saveNote(panel,materialId,gap.id,'documentation',materialDescription,materialRevision);
      result.material_repair_id=repair.id;result.material_repair_sha256=repair.sha256;
      data=await refresh(panel,materialId);
      check('material_note_preserves_pending_items',same(identities(data.catalog.gaps),materialGaps) && data.catalog.issues.length===0);
    } else {
      check('same_material_gaps_after_restart',same(materialGaps,prior.material_gaps) && data.catalog.gaps.some(item=>item.id===prior.material_gap_id && item.sha256===prior.material_gap_sha256));
      const repair=data.repairs.find(item=>item.id===prior.material_repair_id);
      check('same_material_note_after_restart',repair?.sha256===prior.material_repair_sha256 && repair.issue.id===prior.material_gap_id && repair.description===materialDescription && repair.change_kind==='documentation' && repair.evidence_current===true);
    }
    await panel.locator(`[data-repair-id="${result.material_repair_id}"]`).waitFor();
    await panel.screenshot({path:path.join(folder,mode==='readback'?'readback-material.png':'material-followup.png')});
    if(mode==='create') {
      check('one_retest_post_only',result.requests.filter(item=>item.method==='POST' && item.path==='/api/followups/retests').length===1);
      check('expected_ui_mutations_only',result.requests.filter(item=>item.method==='POST').length===4 && result.requests.filter(item=>item.method==='POST' && item.path==='/api/followups/repairs').length===2 && result.requests.filter(item=>item.method==='POST' && item.path==='/api/followups/comparisons').length===1);
    } else check('readback_did_not_mutate',result.requests.every(item=>['GET','HEAD'].includes(item.method)));
    check('same_origin_and_readback_guards_not_triggered',result.blocked_requests.length===0);
    check('no_page_javascript_errors',result.page_errors.length===0);
    result.passed=true;
  } catch(error) {
    result.error=error.message;
    if(page)try{await page.screenshot({path:path.join(folder,'failure.png'),fullPage:true});}catch(screenshotError){result.screenshot_error=screenshotError.message;}
  } finally {
    if(browser)try{await browser.close();result.browser_closed=true;}catch(error){result.browser_closed=false;result.close_error=error.message;result.passed=false;}
    result.finished_at=new Date().toISOString();
    await fs.writeFile(path.join(folder,'result.json'),JSON.stringify(result,null,2)+'\n',{flag:'wx'});
    console.log(JSON.stringify({passed:result.passed,result:path.join(folder,'result.json'),repair_id:result.repair_id,job_id:result.job_id,comparison_id:result.comparison_id,error:result.error}));
  }
  process.exitCode=result.passed?0:1;
})().catch(error=>{console.error(error.message);process.exitCode=1;});
