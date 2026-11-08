// Stage 6 real Edge UI acceptance. No task admission/import/application requests.
const {chromium}=require('C:/Users/hegua/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright');
const fs=require('node:fs/promises'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const root=path.resolve(__dirname,'..'),origin='http://127.0.0.1:18769';
const PY='ss-b844c3a01af25dd99a4519ab35f753fd';
const digest=raw=>crypto.createHash('sha256').update(raw).digest('hex');
const matching=(response,method,pathname)=>response.request().method()===method && new URL(response.url()).pathname===pathname;

(async()=>{
  const folder=path.resolve(process.argv[2]),label=process.argv[3]||'browser-01';
  assert(folder.startsWith(path.join(root,'runtime/d28/acceptance')+path.sep));assert(/^browser-\d{2}$/.test(label));
  const out=path.join(folder,label);await fs.mkdir(out,{recursive:false});
  const seeds=JSON.parse(await fs.readFile(path.join(folder,'calibrations/result.json'),'utf8')).items;
  const reviewSeed=JSON.parse(await fs.readFile(path.join(folder,'api/result.json'),'utf8'));
  const sast=seeds.find(row=>row.dataset_id==='sast-baseline-v1');
  const result={schema:'d28-real-browser/v1',passed:false,started_at:new Date().toISOString(),checks:[],requests:[],blocked:[],page_errors:[],console_errors:[],
    source:'Installed Edge/Playwright; cua_repl kernel assets unavailable',engine_tasks_started:0};
  let browser,page;
  const check=(name,value)=>{result.checks.push({name,passed:Boolean(value)});console.log(JSON.stringify({check:name,passed:Boolean(value)}));assert(value,name);};
  try{
    browser=await chromium.launch({channel:'msedge',headless:true});
    const context=await browser.newContext({viewport:{width:1440,height:1000},locale:'zh-CN',timezoneId:'Asia/Shanghai',acceptDownloads:true});
    await context.route('**/*',route=>{
      const request=route.request(),url=new URL(request.url());let allowed=url.origin===origin && request.method()==='GET';
      if(url.origin===origin && request.method()==='POST'){
        const body=request.postDataJSON();
        allowed=url.pathname===`/api/security/v1/calibration/datasets/${sast.dataset_id}/evaluate` && body.task_id===sast.task_id;
        allowed=allowed || (url.pathname===`/api/security/v1/projects/${sast.snapshot_id}/findings/${reviewSeed.issue_id}/reviews`
          && body.origin==='automated_acceptance' && body.reason.startsWith('阶段6UI验收'));
      }
      if(!allowed){result.blocked.push({path:url.pathname,method:request.method()});return route.abort();}
      return route.continue();
    });
    page=await context.newPage();page.setDefaultTimeout(60000);
    page.on('pageerror',error=>result.page_errors.push(error.message));
    page.on('console',message=>{if(message.type()==='error')result.console_errors.push(message.text());});
    page.on('response',response=>{const url=new URL(response.url());if(url.pathname.startsWith('/api/'))result.requests.push({path:url.pathname,method:response.request().method(),status:response.status()});});
    const projectsResponse=page.waitForResponse(response=>matching(response,'GET','/api/security/v1/projects'));
    const catalogResponse=page.waitForResponse(response=>matching(response,'GET','/api/security/v1/calibration/catalog'));
    await page.goto(origin+'/security',{waitUntil:'domcontentloaded'});
    const projects=await (await projectsResponse).json(),catalog=await (await catalogResponse).json();
    await page.locator('.sec-project:not(.sec-calibration-project)').first().waitFor();
    const center=page.getByRole('region',{name:'准确性与覆盖评价',exact:true});
    await page.locator('.calibration-center[aria-busy="false"]').waitFor();
    check('current_candidate_version',(await page.locator('.sec-workbench').innerText()).includes('0.19.0rc2'));
    check('actual_projects_separate_from_two_calibration_sources',await page.locator('.sec-project:not(.sec-calibration-project)').count()===3 && projects.items.filter(row=>row.calibration).length===2);
    check('two_fixed_dataset_cards',await center.locator('.calibration-dataset').count()===2 && catalog.items.length===2);
    const dataset=catalog.items.find(row=>row.id===sast.dataset_id);
    const card=center.locator('.calibration-dataset').filter({has:page.getByRole('heading',{name:dataset.name,exact:true})});
    await card.getByLabel('校准运行 '+sast.dataset_id,{exact:true}).selectOption(sast.task_id);
    const evaluationResponse=page.waitForResponse(response=>matching(response,'POST',`/api/security/v1/calibration/datasets/${sast.dataset_id}/evaluate`));
    await card.getByRole('button',{name:'从原结果生成评价（不运行引擎）',exact:true}).click();
    const response=await evaluationResponse;check('ui_evaluation_append_response',response.status()===200);
    const evaluation=await response.json();result.evaluation_id=evaluation.id;
    const report=center.locator('.calibration-report');await report.waitFor();
    check('self_models_and_upstream_scores_not_merged',evaluation.overall_accuracy===null && await report.locator('.calibration-metrics').count()===2);
    check('real_upstream_five_misses_are_visible',(await report.innerText()).includes('FN 5') && evaluation.groups.find(row=>row.id==='owasp-upstream-labels').counts.FN===5);
    await report.getByLabel('对照分类筛选',{exact:true}).selectOption('FN');
    check('miss_filter_shows_five_units',await report.locator('tbody tr').count()===5);
    const first=report.locator('tbody tr').first();await first.locator('summary').click();
    const caseId=evaluation.cases.find(row=>row.classification==='FN').case.id;
    const caseResponse=page.waitForResponse(response=>matching(response,'GET',`/api/security/v1/calibration/evaluations/${evaluation.id}/cases/${caseId}`));
    await first.getByRole('button',{name:'核对该单元来源',exact:true}).click();
    const sourceEvidence=await (await caseResponse).json();await first.locator('.case-source-context').waitFor();
    check('missing_observation_still_has_bound_source_evidence',sourceEvidence.source.available && sourceEvidence.case.id===caseId && (await first.innerText()).includes(sourceEvidence.source.sha256));
    const sourceDownload=page.waitForEvent('download');await first.getByRole('link',{name:'下载该单元来源文件',exact:true}).click();
    const downloaded=await sourceDownload;const savedSource=path.join(out,'missed-case-source.py');await downloaded.saveAs(savedSource);
    check('miss_source_download_sha256',digest(await fs.readFile(savedSource))===sourceEvidence.source.sha256);
    const reportDownload=page.waitForEvent('download');await report.getByRole('button',{name:'下载评价JSON',exact:true}).click();
    const download=await reportDownload;const saved=path.join(out,'evaluation.json');await download.saveAs(saved);
    check('evaluation_json_matches_retained_report',JSON.stringify(JSON.parse(await fs.readFile(saved,'utf8')))===JSON.stringify(evaluation));
    await center.screenshot({path:path.join(out,'evaluation-and-miss-evidence.png')});
    // Actual project gets an explanation, not fabricated complete ground truth.
    const real=projects.items.find(row=>row.id===PY);
    const selectedResponse=page.waitForResponse(response=>matching(response,'GET',`/api/security/v1/projects/${PY}/findings`));
    await page.locator('.sec-project:not(.sec-calibration-project)').filter({has:page.locator('code',{hasText:real.source_sha256.slice(0,16)})}).click();await selectedResponse;
    const findings=page.locator('.finding-workbench');await page.locator('.finding-workbench[aria-busy="false"]').waitFor();
    await findings.getByLabel('引擎',{exact:true}).selectOption('semgrep-ce');
    const filteredResponse=page.waitForResponse(response=>matching(response,'GET',`/api/security/v1/projects/${PY}/findings`)&&new URL(response.url()).searchParams.get('engine')==='semgrep-ce');
    await findings.getByRole('button',{name:'应用筛选',exact:true}).click();const filtered=await (await filteredResponse).json();
    await page.locator('.finding-workbench[aria-busy="false"]').waitFor();
    check('old_source_findings_preserved',filtered.total===4 && filtered.occurrence_total===8);
    const realAssessment=page.waitForResponse(response=>matching(response,'GET',`/api/security/v1/projects/${PY}/findings/${filtered.items[0].id}/assessment`));
    await findings.getByRole('button',{name:'定位证据与历史',exact:true}).first().click();
    const realDetails=await (await realAssessment).json();
    const opinion=findings.getByRole('region',{name:'问题解释与复核意见',exact:true});await opinion.getByRole('heading',{name:/平台解释/}).waitFor();
    check('platform_supplies_reason_false_positive_conditions_and_remediation',(await opinion.innerText()).includes('可能误报或不适用的条件')&&(await opinion.innerText()).includes('改进建议'));
    check('actual_project_metrics_unknown',realDetails.accuracy.precision===null && realDetails.accuracy.recall===null && (await opinion.innerText()).includes('没有完整可靠预期'));
    check('no_automated_opinion_pollution_of_actual_project',realDetails.occurrences.every(row=>row.reviews.length===0));
    await opinion.screenshot({path:path.join(out,'actual-project-explanation.png')});
    // Review writes are restricted to the dedicated calibration source.
    const sourceResponse=page.waitForResponse(response=>matching(response,'GET',`/api/security/v1/projects/${sast.snapshot_id}/findings`));
    await card.getByRole('button',{name:'查看校准来源与执行入口',exact:true}).click();await sourceResponse;
    await page.locator('.finding-workbench[aria-busy="false"]').waitFor();
    // Stable group IDs are in the response, not hidden DOM state.
    const calibrationListingResponse=page.waitForResponse(response=>matching(response,'GET',`/api/security/v1/projects/${sast.snapshot_id}/findings`));
    await findings.getByRole('button',{name:'只读刷新结果',exact:true}).click();
    const calibrationListing=await (await calibrationListingResponse).json();await page.locator('.finding-workbench[aria-busy="false"]').waitFor();
    const index=calibrationListing.items.findIndex(row=>row.id===reviewSeed.issue_id);assert(index>=0);
    const selectedAssessment=page.waitForResponse(response=>matching(response,'GET',`/api/security/v1/projects/${sast.snapshot_id}/findings/${reviewSeed.issue_id}/assessment`));
    await findings.getByRole('button',{name:'定位证据与历史',exact:true}).nth(index).click();await selectedAssessment;
    const review=findings.getByRole('region',{name:'问题解释与复核意见',exact:true});
    await review.getByLabel('意见来源',{exact:true}).selectOption('automated_acceptance');
    await review.getByLabel('复核意见',{exact:true}).selectOption('needs_context');
    const literal='阶段6UI验收 <b>literal marker</b>，仅校准记录，不作项目结论。';
    await review.getByLabel('复核理由',{exact:true}).fill(literal);
    await review.getByLabel('依据说明',{exact:true}).fill('核对来源与历史追加；原观察和冻结标签不变。');
    const reviewResponse=page.waitForResponse(response=>matching(response,'POST',`/api/security/v1/projects/${sast.snapshot_id}/findings/${reviewSeed.issue_id}/reviews`));
    await review.getByRole('button',{name:'追加复核意见',exact:true}).click();
    const reviewReply=await reviewResponse;check('ui_review_append_response',reviewReply.status()===200);
    const appended=await reviewReply.json();result.review_id=appended.id;
    await review.getByRole('status').waitFor();
    await review.locator('.review-history article').nth(3).waitFor({state:'attached'});
    await review.locator('.review-history > summary').click();
    check('all_four_review_revisions_retained',await review.locator('.review-history article').count()===4 && appended.revision===4 && appended.origin==='automated_acceptance');
    check('review_text_is_not_interpreted_as_html',(await review.innerText()).includes(literal)&&await review.locator('b').count()===0);
    await review.screenshot({path:path.join(out,'append-only-review-history.png')});
    await page.setViewportSize({width:390,height:844});
    result.mobile=await page.evaluate(()=>({width:innerWidth,scroll:document.documentElement.scrollWidth}));
    check('mobile_no_body_horizontal_overflow',result.mobile.width===390&&result.mobile.scroll===390);
    await page.screenshot({path:path.join(out,'mobile-first-fold.png')});
    check('no_javascript_errors',result.page_errors.length===0);
    check('no_console_errors',result.console_errors.length===0);
    check('no_unapproved_network_or_engine_requests',result.blocked.length===0);
    check('browser_api_responses_ok',result.requests.every(row=>row.status===200));
    result.passed=true;
  }catch(error){result.error=String(error.stack||error);if(page)try{await page.screenshot({path:path.join(out,'failure.png'),fullPage:true});}catch{}}
  finally{if(browser)await browser.close();result.finished_at=new Date().toISOString();await fs.writeFile(path.join(out,'result.json'),JSON.stringify(result,null,2));}
  console.log(JSON.stringify({passed:result.passed,checks:result.checks.length,error:result.error,folder:out}));if(!result.passed)process.exitCode=1;
})();
