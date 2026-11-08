// Actual Edge UI regression, writes only calibration repair/comparison records.
const {chromium}=require('C:/Users/hegua/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright');
const fs=require('node:fs/promises'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const {isDeepStrictEqual}=require('node:util');
const root=path.resolve(__dirname,'..'),origin='http://127.0.0.1:18769';
const sha=raw=>crypto.createHash('sha256').update(raw).digest('hex');
const match=(r,method,p)=>r.request().method()===method&&new URL(r.url()).pathname===p;
(async()=>{
 const folder=path.resolve(process.argv[2]),label=process.argv[3]||'browser-01';
 assert(folder.startsWith(path.join(root,'runtime/d29/acceptance')+path.sep));assert(/^browser-\d{2}$/.test(label));
 const out=path.join(folder,label);await fs.mkdir(out,{recursive:false});
 const pair=JSON.parse(await fs.readFile(path.join(folder,'api/result.json'),'utf8')).pairs[0];
 const failed=JSON.parse(await fs.readFile(path.join(folder,'failed-comparison/result.json'),'utf8'));
 const result={schema:'d29-real-browser/v1',passed:false,started_at:new Date().toISOString(),checks:[],blocked:[],requests:[],page_errors:[],console_errors:[],engine_tasks_started:0};
 const check=(name,value)=>{result.checks.push({name,passed:Boolean(value)});console.log(JSON.stringify({check:name,passed:Boolean(value)}));assert(value,name);};
 let browser,page,allowedRepair=null;
 try{
  browser=await chromium.launch({channel:'msedge',headless:true});const context=await browser.newContext({viewport:{width:1440,height:1000},locale:'zh-CN',timezoneId:'Asia/Shanghai',acceptDownloads:true});
  await context.route('**/*',route=>{
   const request=route.request(),url=new URL(request.url());let allowed=url.origin===origin&&request.method()==='GET';
   if(url.origin===origin&&request.method()==='POST'){
    const body=request.postDataJSON();allowed=url.pathname==='/api/security/v1/'+pair.path&&body.origin==='automated_acceptance'&&body.target_snapshot_id===pair.target_snapshot_id&&body.summary.startsWith('阶段7UI验收');
    allowed=allowed||url.pathname===`/api/security/v1/repairs/${allowedRepair}/compare`&&body.target_task_id===pair.target_task_id;
   }
   if(!allowed){result.blocked.push({path:url.pathname,method:request.method()});return route.abort();}return route.continue();
  });
  page=await context.newPage();page.setDefaultTimeout(60000);page.on('pageerror',e=>result.page_errors.push(e.message));page.on('console',m=>{if(m.type()==='error')result.console_errors.push(m.text());});
  page.on('response',r=>{const u=new URL(r.url());if(u.pathname.startsWith('/api/'))result.requests.push({path:u.pathname,method:r.request().method(),status:r.status()});});
  const listing=page.waitForResponse(r=>match(r,'GET','/api/security/v1/projects'));
  const catalogPromise=page.waitForResponse(r=>match(r,'GET','/api/security/v1/calibration/catalog'));
  await page.goto(origin+'/security',{waitUntil:'domcontentloaded'});const projects=await(await listing).json(),catalog=await(await catalogPromise).json();
  await page.locator('.calibration-center[aria-busy="false"]').waitFor();
  check('stage7_candidate_visible',(await page.locator('.sec-heading').innerText()).includes('阶段7')&&(await page.locator('.sec-workbench').innerText()).includes('0.20.0rc1'));
  check('actual_projects_separate_from_four_calibration_sources',projects.items.length===7&&projects.items.filter(x=>x.calibration).length===4&&await page.locator('.sec-project:not(.sec-calibration-project)').count()===3);
  const data=catalog.items.find(x=>x.id==='sast-baseline-v1');const card=page.locator('.calibration-dataset').filter({has:page.getByRole('heading',{name:data.name,exact:true})});
  const findingResponse=page.waitForResponse(r=>match(r,'GET',`/api/security/v1/projects/${pair.old_snapshot_id}/findings`));await card.getByRole('button',{name:'查看校准来源与执行入口',exact:true}).click();
  const findings=await(await findingResponse).json();await page.locator('.finding-workbench[aria-busy="false"]').waitFor();
  check('old_source_still_has_all_nine_observations',findings.occurrence_total===9);
  const index=findings.items.findIndex(x=>x.id===pair.issue_id);assert(index>=0);
  const initialContext=page.waitForResponse(r=>match(r,'GET','/api/security/v1/'+pair.path));
  await page.getByRole('button',{name:'定位证据与历史',exact:true}).nth(index).click();const initial=await(await initialContext).json();
  const previous=initial.repairs.filter(row=>row.base.id===pair.occurrence_id);result.previous_repair_revisions=previous.length;
  const work=page.getByRole('region',{name:'修复记录与复测对比',exact:true});await work.locator('.repair-history').waitFor();
  await page.locator('.repair-workbench[aria-busy="false"]').waitFor();
  check('all_original_repair_revisions_visible',[1,2,3].every(revision=>previous.some(row=>row.revision===revision))&&await work.locator('.repair-history article').count()===previous.length);
  await work.getByLabel('明确关联的新源码',{exact:true}).selectOption(pair.target_snapshot_id);
  await work.getByLabel('处理状态',{exact:true}).selectOption('applied');await work.getByLabel('处理记录来源',{exact:true}).selectOption('automated_acceptance');
  const literal='阶段7UI验收 <b>literal marker</b>：独立校准字节已经导入，不证明部署。';
  await work.getByLabel('处理说明',{exact:true}).fill(literal);await work.getByLabel('处理依据',{exact:true}).fill('保留旧来源和规则版本；本条仅验证追加机制。');
  const appended=page.waitForResponse(r=>match(r,'POST','/api/security/v1/'+pair.path));await work.getByRole('button',{name:'追加处理记录',exact:true}).click();
  const response=await appended;check('repair_append_http_ok',response.status()===200);const saved=await response.json();allowedRepair=saved.id;result.repair_id=saved.id;
  await work.locator('.repair-history article').nth(previous.length).waitFor({state:'attached'});await page.locator('.repair-workbench[aria-busy="false"]').waitFor();
  check('all_revisions_and_origin_retained',saved.revision===previous.length+1&&saved.origin==='automated_acceptance'&&await work.locator('.repair-history article').count()===previous.length+1);
  await work.locator('.repair-history > summary').click();check('repair_text_not_interpreted_as_html',(await work.innerText()).includes(literal)&&await work.locator('b').count()===0);
  const history=work.locator('.repair-history article').first();
  for(const [kind,text,expected] of [['base','下载该记录旧文件',saved.base.source.sha256],['target','下载该记录新文件',saved.target_source.sha256]]){
   const downloaded=page.waitForEvent('download');await history.getByRole('link',{name:text,exact:true}).click();const file=await downloaded;const destination=path.join(out,kind+'-source.py');await file.saveAs(destination);
   check(kind+'_source_download_sha',sha(await fs.readFile(destination))===expected);
  }
  check('old_and_new_source_bytes_are_different',saved.base.source.sha256!==saved.target_source.sha256);
  await work.getByLabel('新来源的独立运行',{exact:true}).selectOption(pair.target_task_id);
  const compareResponse=page.waitForResponse(r=>match(r,'POST',`/api/security/v1/repairs/${saved.id}/compare`));
  await work.getByRole('button',{name:'保存本次观察对比（不运行引擎）',exact:true}).click();const compare=await compareResponse;check('comparison_append_http_ok',compare.status()===200);
  const report=await compare.json();result.comparison_id=report.id;await page.locator('.repair-workbench[aria-busy="false"]').waitFor();
  const view=work.getByRole('article',{name:'复测对比报告',exact:true});await view.locator('code',{hasText:report.id}).waitFor();
  check('absence_does_not_confirm_fix',report.delta.focus.status==='not_observed'&&report.fixed_confirmed===false&&(await view.innerText()).includes('没有自动确认修复'));
  check('all_other_eight_observations_still_present',report.delta.counts.still_observed===8&&report.delta.counts.not_observed===1&&report.delta.counts.newly_observed===0&&report.delta.counts.incomparable===0);
  await view.getByLabel('比较分类筛选',{exact:true}).selectOption('not_observed');check('filter_retains_one_omitted_candidate',await view.locator('tbody tr').count()===1&&(await view.locator('tbody').innerText()).includes('PY.DJANGO.DEBUG-001'));
  const reportDownload=page.waitForEvent('download');await view.getByRole('button',{name:'下载本次对比JSON',exact:true}).click();const file=await reportDownload;const savedReport=path.join(out,'comparison.json');await file.saveAs(savedReport);
  check('download_matches_immutable_comparison',isDeepStrictEqual(JSON.parse(await fs.readFile(savedReport,'utf8')),report));
  await view.screenshot({path:path.join(out,'source-bound-comparison.png')});
  await work.getByLabel('保存的比较历史',{exact:true}).selectOption(failed.comparison_id);
  check('real_failed_attempt_is_incomparable',(await work.getByRole('article',{name:'复测对比报告',exact:true}).innerText()).includes('无法比较'));
  await work.getByLabel('保存的比较历史',{exact:true}).selectOption(pair.comparison_id);
  check('prior_comparison_remains_bound_to_revision_two',(await work.getByRole('article',{name:'复测对比报告',exact:true}).innerText()).includes('处理记录第2版'));
  const actual=projects.items.find(x=>x.id==='ss-b844c3a01af25dd99a4519ab35f753fd');
  const realResponse=page.waitForResponse(r=>match(r,'GET',`/api/security/v1/projects/${actual.id}/findings`));
  await page.locator('.sec-project:not(.sec-calibration-project)').filter({has:page.locator('code',{hasText:actual.source_sha256.slice(0,16)})}).click();await realResponse;await page.locator('.finding-workbench[aria-busy="false"]').waitFor();
  const realContext=page.waitForResponse(r=>r.request().method()==='GET'&&new URL(r.url()).pathname.startsWith(`/api/security/v1/projects/${actual.id}/findings/`)&&new URL(r.url()).pathname.endsWith('/repairs'));
  await page.getByRole('button',{name:'定位证据与历史',exact:true}).first().click();const rc=await(await realContext).json();await page.locator('.repair-workbench[aria-busy="false"]').waitFor();
  check('actual_project_not_polluted_by_calibration_records',rc.repairs.length===0&&rc.comparisons.length===0&&rc.targets.length===3&&rc.targets.every(x=>!x.calibration));
  await page.setViewportSize({width:390,height:844});result.mobile=await page.evaluate(()=>({width:innerWidth,scroll:document.documentElement.scrollWidth}));
  check('mobile_no_body_horizontal_overflow',result.mobile.width===390&&result.mobile.scroll===390);await page.screenshot({path:path.join(out,'mobile-first-fold.png')});
  check('no_javascript_errors',result.page_errors.length===0);check('no_console_errors',result.console_errors.length===0);check('no_unapproved_requests',result.blocked.length===0);check('all_browser_api_requests_ok',result.requests.every(x=>x.status===200));result.passed=true;
 }catch(error){result.error=String(error.stack||error);if(page)try{await page.screenshot({path:path.join(out,'failure.png'),fullPage:true});}catch{}}
 finally{if(browser)await browser.close();result.finished_at=new Date().toISOString();await fs.writeFile(path.join(out,'result.json'),JSON.stringify(result,null,2));}
 console.log(JSON.stringify({passed:result.passed,checks:result.checks.length,error:result.error}));if(!result.passed)process.exitCode=1;
})();
