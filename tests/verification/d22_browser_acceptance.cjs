// D22 actual browser acceptance: select existing evidence and save one delivery.
// No import, target run, material submission, handling note or retest is created.
const {chromium}=require('C:/Users/hegua/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright');
const fs=require('node:fs/promises');
const path=require('node:path');
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const root=path.resolve(__dirname,'..'),mode=process.argv[2],origin='http://127.0.0.1:18769';
const importId='local-cea63ffa428e5e89b3bb41cefeb654f7';
const projectId='0dd38570-a37b-514b-abdb-c613c987c050';
const jobId='d18-501c189592d74128baea77ed8a051997';
const comparisonId='fc-0b51c656ca1a471cb3eca928dd154404';
const assetId='489e50fb-a059-47a6-83b1-e713c6622c1c';
const planId='mp-5fd07ad44a3e4f17b9fedc87db43c16f';
const title='第7步联合交付 · tutorial质量结果与独立工程材料';
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const digest=value=>crypto.createHash('sha256').update(value).digest('hex');
const statusIs=(response,method,pathname)=>response.request().method()===method && new URL(response.url()).pathname===pathname;
const optionsIs=(response,quality,material)=>{const url=new URL(response.url());return statusIs(response,'GET','/api/joint-deliveries/options') && url.searchParams.get('quality_subject_id')===(quality || null) && url.searchParams.get('material_subject_id')===(material || null);};
const allPass=summary=>summary?.total===27 && summary.passed===27 && summary.failed===0 && summary.errors===0 && summary.skipped===0;
const identities=items=>items.map(item=>({id:item.id,sha256:item.sha256})).sort((a,b)=>a.id.localeCompare(b.id));

(async()=>{
  const stamp=new Date().toISOString().replace(/[-:.]/g,'')+'-'+crypto.randomBytes(4).toString('hex');
  const folder=path.join(root,'runtime/d22/browser-acceptance',stamp);await fs.mkdir(folder,{recursive:true});
  const result={schema:'d22-real-browser-acceptance/v1',mode,started_at:new Date().toISOString(),passed:false,
    browser_engine:'Microsoft Edge via Playwright; clean ephemeral context',import_id:importId,quality_subject_id:projectId,job_id:jobId,comparison_id:comparisonId,
    material_subject_id:assetId,material_plan_id:planId,checks:[],requests:[],blocked_requests:[],page_errors:[]};
  let browser,page;
  const check=(name,value)=>{result.checks.push({name,passed:Boolean(value)});assert(value,name);};
  async function jsonResponse(promise,name){const response=await promise;check(name,response.status()===200);return response.json();}
  async function existingSources(){
    await page.locator('[data-view="tests"]').click();
    await page.locator(`[data-local-project-id="${importId}"]`).click();
    const inspection=page.locator('#tests-view .local-project-inspection');await inspection.waitFor();
    const files=inspection.locator('.local-project-files');await files.locator('summary').click();
    check('existing_import_files_visible',await files.locator('li').count()===22);
    result.source_sha256=(await inspection.locator('.local-project-digest').innerText()).trim();
    check('existing_source_digest_visible',/^[0-9a-f]{64}$/.test(result.source_sha256));
    const planning=inspection.getByRole('region',{name:'项目画像与适用测试计划',exact:true});
    const planningResponse=page.waitForResponse(response=>statusIs(response,'GET',`/api/project-planning/${importId}`));
    await planning.getByRole('button',{name:'刷新画像与计划',exact:true}).click();
    const envelope=await jsonResponse(planningResponse,'existing_planning_read_through_ui');
    check('existing_planning_source_and_revision',envelope.current?.revision===2 && envelope.current.project_id===projectId && envelope.current.source_sha256===result.source_sha256);
    await planning.locator('[aria-label="有来源的项目画像"]').waitFor();
    check('profile_and_applicable_plan_visible',await planning.locator('.planning-facts article').count()>0 && await planning.locator('.planning-scenario').count()===envelope.current.analysis.plan.scenarios.length);
    result.planning_revision=envelope.current.revision;
    await planning.screenshot({path:path.join(folder,mode==='readback'?'readback-profile-plan.png':'profile-plan.png')});
    const execution=inspection.getByRole('region',{name:'导入项目的真实测试执行',exact:true});
    const jobsResponse=page.waitForResponse(response=>statusIs(response,'GET','/api/imported-tests'));
    await execution.getByRole('button',{name:'刷新测试状态',exact:true}).click();
    const tasks=(await jsonResponse(jobsResponse,'existing_tasks_read_through_ui')).items.filter(item=>item.import_id===importId).sort((a,b)=>String(b.created_at||'').localeCompare(String(a.created_at||'')) || b.id.localeCompare(a.id));
    const index=tasks.findIndex(item=>item.id===jobId),job=tasks[index];check('explicit_old_task_exists',index>=0);
    check('old_task_is_completed_27_with_original_report',job.status==='completed' && allPass(job.summary) && job.report_url===`/api/imported-tests/${jobId}/report`);
    check('old_task_cleanup_remains_confirmed',job.cleanup?.exit_confirmed===true && job.cleanup?.removed===true && job.cleanup?.responsibility_retained===false);
    result.existing_summary=job.summary;result.existing_task_ids=tasks.map(item=>item.id).sort();
    await page.waitForFunction(count=>document.querySelectorAll('#tests-view .imported-run-job').length===count,tasks.length);
    await execution.locator('.imported-run-job').nth(index).click();
    const taskDetail=execution.getByRole('region',{name:'导入项目测试任务详情',exact:true});
    const counts=taskDetail.getByLabel('本次JUnit记录统计',{exact:true});await counts.waitFor();
    check('old_task_ui_shows_single_27',await counts.locator('strong').nth(4).innerText()==='27');
    const reportResponse=page.waitForResponse(response=>statusIs(response,'GET',`/api/imported-tests/${jobId}/report`));
    await taskDetail.getByRole('button',{name:'查看本次报告',exact:true}).click();const originalReportResponse=await reportResponse;check('existing_report_readable',originalReportResponse.status()===200);
    const originalReportText=await originalReportResponse.text();result.existing_report_sha256=digest(originalReportText);
    await taskDetail.getByRole('region',{name:'本次测试报告',exact:true}).waitFor();
    await taskDetail.screenshot({path:path.join(folder,mode==='readback'?'readback-existing-run.png':'existing-run.png')});
    const followups=inspection.getByRole('region',{name:'问题、修复与复测',exact:true});
    const followupsResponse=page.waitForResponse(response=>statusIs(response,'GET','/api/followups') && new URL(response.url()).searchParams.get('subject_id')===projectId);
    await followups.getByRole('button',{name:'刷新问题与复测',exact:true}).click();
    const followed=await jsonResponse(followupsResponse,'existing_followups_read_through_ui');
    const evidenceRun=followed.catalog.jobs.find(item=>item.id===jobId);
    check('original_report_and_frozen_evidence_bind_source_and_version',evidenceRun?.evidence_ready===true && evidenceRun.producer_version==='0.13.0rc1' && originalReportText.includes(jobId) && originalReportText.includes(evidenceRun.source_sha256) && evidenceRun.source_refs.some(ref=>ref.path==='runtime/d12/baselines/product-console-0.13.0rc1.json' && /^[0-9a-f]{64}$/.test(ref.sha256)));
    result.execution_producer_version=evidenceRun.producer_version;
    const comparison=followed.comparisons.find(item=>item.id===comparisonId);
    check('original_comparison_bound_and_report_only',comparison?.candidate.id===jobId && comparison.analysis.classification==='report_recovered' && comparison.evidence_current===true);
    check('original_quality_gaps_preserved',followed.catalog.gaps.length===20);
    result.comparison_sha256=comparison.sha256;result.quality_gaps=identities(followed.catalog.gaps);
    await followups.getByLabel('查看已保存对比',{exact:true}).selectOption(comparisonId);
    const compared=followups.getByRole('region',{name:'保存的复测对比',exact:true});await compared.waitFor();
    check('original_comparison_27_rows_visible',await compared.getAttribute('data-comparison-id')===comparisonId && await compared.locator('.followup-case-table tbody tr').count()===27);
    await compared.screenshot({path:path.join(folder,mode==='readback'?'readback-existing-comparison.png':'existing-comparison.png')});
    await page.locator('[data-view="home"]').click();
    const material=page.locator('#home-view').getByRole('region',{name:'独立防御性材料审查',exact:true});
    await material.getByLabel('选择独立资产',{exact:true}).selectOption(assetId);
    const planSelect=material.getByLabel('查看材料审查计划',{exact:true});await planSelect.waitFor();
    // Select an existing plan explicitly; neither candidates nor decisions are submitted.
    await planSelect.selectOption(planId);
    const confirmationsResponse=page.waitForResponse(response=>statusIs(response,'GET',`/api/material-review-plans/${planId}/confirmations`));
    await material.getByRole('button',{name:'刷新报告',exact:true}).click();
    const confirmations=await jsonResponse(confirmationsResponse,'existing_material_decisions_read_through_ui');
    check('one_existing_confirmation_is_available',confirmations.items.length===1 && confirmations.items[0].plan_id===planId);
    result.existing_confirmation_id=confirmations.items[0].id;
    const materialReport=material.locator('[aria-label="材料审查计划与报告"]');await materialReport.waitFor();
    check('original_material_plan_and_two_candidates_visible',await planSelect.inputValue()===planId && await materialReport.locator('.material-review-candidate').count()===2);
    const decisions=materialReport.getByRole('heading',{name:'取舍记录',exact:true}).locator('..');
    await decisions.locator('details summary').click();
    check('original_material_decisions_visible',await decisions.locator('details[open] li').count()===confirmations.items[0].decisions.length);
    await materialReport.screenshot({path:path.join(folder,mode==='readback'?'readback-existing-material.png':'existing-material.png')});
  }
  async function chooseSubject(panel,label,id,quality,material){
    const response=page.waitForResponse(value=>optionsIs(value,quality,material));
    await panel.getByLabel(label,{exact:true}).selectOption(id);
    const options=await jsonResponse(response,'delivery_options_read_through_ui');
    await panel.locator('xpath=self::*[@aria-busy="false"]').waitFor();
    return options;
  }
  async function preview(panel){
    const response=page.waitForResponse(value=>statusIs(value,'POST','/api/joint-deliveries/preview'));
    await panel.getByRole('button',{name:'生成交付预览',exact:true}).click();
    const projection=await jsonResponse(response,'delivery_preview_generated_through_ui');
    await panel.getByRole('region',{name:'联合交付预览',exact:true}).waitFor();
    await panel.locator('xpath=self::*[@aria-busy="false"]').waitFor();
    return projection;
  }
  async function verifyProjection(shown,projection){
    check('two_objects_are_not_claimed_as_same_target',projection.relation.kind==='separate_objects' && projection.relation.same_target_verified===false && (await shown.innerText()).includes(projection.relation.explanation));
    check('quality_single_run_and_original_producer',projection.quality.run.id===jobId && allPass(projection.quality.run.summary) && projection.quality.run.producer_version===result.execution_producer_version && projection.quality.run.source_sha256===result.source_sha256);
    check('comparison_is_existing_report_recovery',projection.quality.comparison.id===comparisonId && projection.quality.comparison.sha256===result.comparison_sha256 && projection.quality.comparison.analysis.classification==='report_recovered');
    check('original_plan_and_material_confirmation_bound',projection.quality.planning.revision===result.planning_revision && projection.material.plan.id===planId && projection.material.confirmation.id===result.confirmation_id);
    check('20_quality_and_8_material_gaps_preserved',projection.quality.gaps.length===20 && projection.material.gaps.length===8 && same(identities(projection.quality.gaps),result.quality_gaps));
    result.material_gaps=identities(projection.material.gaps);
    const quality=shown.getByRole('region',{name:'交付中的质量结果',exact:true}),material=shown.getByRole('region',{name:'交付中的材料审查',exact:true});
    const counts=quality.getByLabel('选定运行的JUnit统计',{exact:true});
    check('single_run_27_displayed_without_accumulation',await counts.locator('dd').nth(4).innerText()==='27');
    check('material_two_candidates_displayed',await material.locator('[data-joint-candidate-id]').count()===2);
    check('all_28_gaps_are_retained_in_separate_sections',await quality.locator('[data-joint-gap-id]').count()===20 && await material.locator('[data-joint-gap-id]').count()===8);
    check('processing_notes_are_not_replaced_by_delivery',await quality.locator('[data-joint-repair-id]').count()===projection.quality.repairs.length && await material.locator('[data-joint-repair-id]').count()===projection.material.repairs.length);
    check('evidence_scope_warning_visible',(await material.innerText()).includes('不能视为控制有效') && (await shown.innerText()).includes('不启动目标执行'));
  }
  async function downloadSaved(shown,record){
    result.downloads={};
    for(const [kind,label,filename] of [['report','下载交付报告','report.html'],['package','下载交付包','package.zip']]){
      const link=shown.getByRole('link',{name:label,exact:true});
      check(`${kind}_link_bound_to_record`,await link.getAttribute('href')===`/api/joint-deliveries/${record.id}/${kind}`);
      const event=page.waitForEvent('download');await link.click();const download=await event;
      const file=path.join(folder,filename);await download.saveAs(file);const bytes=await fs.readFile(file);
      result.downloads[kind]={bytes:bytes.length,sha256:digest(bytes)};
      result[`${kind}_sha256`]=result.downloads[kind].sha256;
      check(`${kind}_download_matches_saved_bytes`,bytes.length>0 && result.downloads[kind].sha256===record[`${kind}_sha256`]);
      if(kind==='report'){
        const html=bytes.toString('utf8');
        check('downloaded_report_contains_exact_source_ids',html.includes(record.id) && html.includes(jobId) && html.includes(comparisonId) && html.includes(planId) && html.includes(result.confirmation_id));
        check('downloaded_report_explains_relation_and_limits',html.includes(record.projection.relation.explanation) && html.includes('不合成总分') && html.includes('没有新增目标执行'));
      }else check('downloaded_package_has_zip_signature',bytes[0]===0x50 && bytes[1]===0x4b);
    }
  }
  try{
    if(!['create','readback'].includes(mode))throw Error('MODE_MUST_BE_CREATE_OR_READBACK');
    const prior=mode==='readback'?JSON.parse(await fs.readFile(process.argv[3],'utf8')):null;
    if(prior && (!prior.passed || prior.schema!==result.schema || prior.mode!=='create' || prior.job_id!==jobId || prior.material_plan_id!==planId || !/^jd-[0-9a-f]{32}$/.test(prior.delivery_id || '') || !prior.confirmation_id))throw Error('INVALID_CREATE_RECEIPT');
    browser=await chromium.launch({channel:'msedge',headless:true});
    const context=await browser.newContext({viewport:{width:1440,height:1000},locale:'zh-CN',timezoneId:'Asia/Shanghai',acceptDownloads:true});
    await context.route('**/*',route=>{
      const request=route.request(),url=new URL(request.url());
      const allowed=['GET','HEAD'].includes(request.method()) || (mode==='create' && request.method()==='POST' && ['/api/joint-deliveries/preview','/api/joint-deliveries'].includes(url.pathname));
      if(url.origin!==origin || !allowed){result.blocked_requests.push({method:request.method(),origin:url.origin,path:url.pathname});return route.abort();}
      return route.continue();
    });
    page=await context.newPage();page.setDefaultTimeout(20000);
    page.on('pageerror',error=>result.page_errors.push(error.message));
    page.on('response',response=>{const url=new URL(response.url());if(url.pathname.startsWith('/api/'))result.requests.push({method:response.request().method(),path:url.pathname,status:response.status()});});
    await page.goto(origin+'/',{waitUntil:'domcontentloaded'});
    await existingSources();
    const panel=page.locator('#home-view').getByRole('region',{name:'联合交付',exact:true});await panel.waitFor();
    const historyResponse=page.waitForResponse(response=>statusIs(response,'GET','/api/joint-deliveries'));
    await panel.getByRole('button',{name:'刷新联合交付历史',exact:true}).click();
    const initialHistory=await jsonResponse(historyResponse,'delivery_history_read_through_ui');
    result.initial_delivery_ids=initialHistory.items.map(item=>item.id).sort();
    let record;
    if(mode==='create'){
      check('neither_source_is_chosen_automatically',await panel.getByLabel('联合交付质量项目',{exact:true}).inputValue()==='' && await panel.getByLabel('联合交付材料资产',{exact:true}).inputValue()==='');
      await chooseSubject(panel,'联合交付质量项目',projectId,projectId,null);
      check('run_is_not_selected_automatically',await panel.getByLabel('联合交付质量运行',{exact:true}).inputValue()==='');
      await panel.getByLabel('联合交付质量运行',{exact:true}).selectOption(jobId);
      await panel.getByLabel('联合交付复测比较',{exact:true}).selectOption(comparisonId);
      const qualityOnly=await preview(panel);
      check('quality_only_preview_preserves_missing_material_side',qualityOnly.relation.kind==='quality_only' && qualityOnly.quality.run.id===jobId && qualityOnly.material===null && qualityOnly.missing.some(item=>item.id==='material_not_selected'));
      await panel.getByRole('region',{name:'联合交付预览',exact:true}).screenshot({path:path.join(folder,'quality-only-preview.png')});
      await panel.getByLabel('联合交付质量项目',{exact:true}).selectOption('');
      await panel.locator('xpath=self::*[@aria-busy="false"]').waitFor();
      const materialOptions=await chooseSubject(panel,'联合交付材料资产',assetId,null,assetId);
      const selectedPlan=materialOptions.material.plans.find(item=>item.plan.id===planId);
      check('explicit_material_plan_has_one_confirmation',!!selectedPlan && selectedPlan.confirmations.length===1 && selectedPlan.confirmations[0].id===result.existing_confirmation_id);
      result.confirmation_id=selectedPlan.confirmations[0].id;result.confirmation_sha256=selectedPlan.confirmations[0].integrity_sha256;result.material_plan_sha256=selectedPlan.plan.integrity_sha256;
      check('material_plan_is_not_selected_automatically',await panel.getByLabel('联合交付材料计划',{exact:true}).inputValue()==='');
      await panel.getByLabel('联合交付材料计划',{exact:true}).selectOption(planId);
      await panel.getByLabel('联合交付取舍记录',{exact:true}).selectOption(result.confirmation_id);
      const materialOnly=await preview(panel);
      check('material_only_preview_preserves_missing_quality_side',materialOnly.relation.kind==='material_only' && materialOnly.quality===null && materialOnly.material.plan.id===planId && materialOnly.missing.some(item=>item.id==='quality_not_selected'));
      await panel.getByRole('region',{name:'联合交付预览',exact:true}).screenshot({path:path.join(folder,'material-only-preview.png')});
      await chooseSubject(panel,'联合交付质量项目',projectId,projectId,assetId);
      await panel.getByLabel('联合交付质量运行',{exact:true}).selectOption(jobId);
      await panel.getByLabel('联合交付复测比较',{exact:true}).selectOption(comparisonId);
      const both=await preview(panel);result.projection_sha256=both.sha256;
      const shown=panel.getByRole('region',{name:'联合交付预览',exact:true});await verifyProjection(shown,both);
      const save=shown.getByRole('button',{name:'保存联合交付',exact:true});check('preview_requires_title_and_review_before_save',await save.isDisabled());
      await shown.getByLabel('联合交付标题',{exact:true}).fill(title);
      await shown.getByLabel('我已核对本次所选来源、适用范围与保留缺口',{exact:true}).check();
      await shown.screenshot({path:path.join(folder,'both-sides-preview.png')});
      const savedResponse=page.waitForResponse(response=>statusIs(response,'POST','/api/joint-deliveries'));
      await save.click();record=await jsonResponse(savedResponse,'one_delivery_saved_through_ui');
      result.delivery_id=record.id;result.delivery_sha256=record.sha256;result.delivery_content_sha256=record.content_sha256;result.delivery_producer_version=record.producer_version;
      check('saved_record_matches_reviewed_preview',record.projection.sha256===both.sha256 && record.title===title && record.source_current===true && !result.initial_delivery_ids.includes(record.id));
    }else{
      result.confirmation_id=prior.confirmation_id;result.confirmation_sha256=prior.confirmation_sha256;result.material_plan_sha256=prior.material_plan_sha256;
      result.delivery_id=prior.delivery_id;result.delivery_sha256=prior.delivery_sha256;result.delivery_content_sha256=prior.delivery_content_sha256;result.delivery_producer_version=prior.delivery_producer_version;result.projection_sha256=prior.projection_sha256;
      check('original_source_and_task_set_unchanged_after_restart',result.source_sha256===prior.source_sha256 && result.comparison_sha256===prior.comparison_sha256 && result.existing_confirmation_id===prior.confirmation_id && same(result.existing_task_ids,prior.existing_task_ids));
      check('same_delivery_listed_after_restart',initialHistory.items.some(item=>item.id===prior.delivery_id && item.sha256===prior.delivery_sha256));
      const detailResponse=page.waitForResponse(response=>statusIs(response,'GET',`/api/joint-deliveries/${prior.delivery_id}`));
      await panel.getByLabel('查看已保存联合交付',{exact:true}).selectOption(prior.delivery_id);
      record=await jsonResponse(detailResponse,'same_delivery_detail_read_after_restart');
      check('same_record_projection_and_artifact_digests_after_restart',record.sha256===prior.delivery_sha256 && record.content_sha256===prior.delivery_content_sha256 && record.projection.sha256===prior.projection_sha256 && record.source_current===true && record.report_sha256===prior.downloads.report.sha256 && record.package_sha256===prior.downloads.package.sha256);
    }
    const saved=panel.getByRole('region',{name:'已保存的联合交付',exact:true});await saved.waitFor();
    check('exact_saved_delivery_visible',await saved.getAttribute('data-joint-delivery-id')===record.id);
    await verifyProjection(saved,record.projection);
    check('execution_and_delivery_versions_are_separate',(await saved.innerText()).includes('测试执行版本') && (await saved.innerText()).includes('交付生成版本') && record.producer_version!==record.projection.quality.run.producer_version);
    await downloadSaved(saved,record);
    if(prior)check('download_bytes_identical_after_restart',same(result.downloads,prior.downloads));
    await saved.screenshot({path:path.join(folder,mode==='readback'?'readback-joint-delivery.png':'joint-delivery.png')});
    const refreshedResponse=page.waitForResponse(response=>statusIs(response,'GET','/api/joint-deliveries'));
    await panel.getByRole('button',{name:'刷新联合交付历史',exact:true}).click();
    const finalHistory=await jsonResponse(refreshedResponse,'saved_delivery_history_refreshed');
    check('delivery_history_contains_exact_record',finalHistory.items.some(item=>item.id===record.id && item.sha256===record.sha256));
    if(mode==='create'){
      check('exactly_one_new_delivery_record',finalHistory.items.length===initialHistory.items.length+1);
      const posts=result.requests.filter(item=>item.method==='POST');
      check('only_three_previews_and_one_delivery_save',posts.length===4 && posts.filter(item=>item.path==='/api/joint-deliveries/preview').length===3 && posts.filter(item=>item.path==='/api/joint-deliveries').length===1);
    }else check('restart_readback_has_no_mutations',result.requests.every(item=>['GET','HEAD'].includes(item.method)));
    check('no_other_origin_or_mutation_requested',result.blocked_requests.length===0);
    check('no_page_javascript_errors',result.page_errors.length===0);result.passed=true;
  }catch(error){result.error=error.message;if(page)try{await page.screenshot({path:path.join(folder,'failure.png'),fullPage:true});}catch(problem){result.screenshot_error=problem.message;}}
  finally{
    if(browser)try{await browser.close();result.browser_closed=true;}catch(error){result.browser_closed=false;result.close_error=error.message;result.passed=false;}
    result.finished_at=new Date().toISOString();await fs.writeFile(path.join(folder,'result.json'),JSON.stringify(result,null,2)+'\n',{flag:'wx'});
    console.log(JSON.stringify({passed:result.passed,result:path.join(folder,'result.json'),delivery_id:result.delivery_id,error:result.error}));
  }
  process.exitCode=result.passed?0:1;
})().catch(error=>{console.error(error.message);process.exitCode=1;});
