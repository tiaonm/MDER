// Actual UI acceptance for the approved imported project; mutations are UI actions.
const {chromium} = require('C:/Users/hegua/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright');
const fs = require('node:fs/promises');
const path = require('node:path');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const root = path.resolve(__dirname,'..');
const mode = process.argv[2];
const origin = 'http://127.0.0.1:18769';
const importId = 'local-cea63ffa428e5e89b3bb41cefeb654f7';
const statusIs = (response,method,pathname) => new URL(response.url()).pathname === pathname && response.request().method() === method;
const checkSummary = (summary,total) => summary && summary.total === total && summary.passed === total && summary.failed === 0 && summary.errors === 0 && summary.skipped === 0;

(async () => {
  const stamp = new Date().toISOString().replace(/[-:.]/g,'')+'-'+crypto.randomBytes(4).toString('hex');
  const folder = path.join(root,'runtime/d20/browser-acceptance',stamp);
  await fs.mkdir(folder,{recursive:true});
  const result = {schema:'d20-real-browser-acceptance/v1',mode,started_at:new Date().toISOString(),passed:false,
    browser_engine:'Microsoft Edge via Playwright; clean ephemeral context',import_id:importId,checks:[],requests:[],page_errors:[]};
  let browser;
  const check = (name,condition) => {result.checks.push({name,passed:Boolean(condition)});assert(condition,name);};
  try {
    if (!['create','readback'].includes(mode)) throw Error('MODE_MUST_BE_CREATE_OR_READBACK');
    const prior = mode === 'readback' ? JSON.parse(await fs.readFile(process.argv[3],'utf8')) : null;
    if (prior && (!prior.passed || prior.import_id !== importId || !prior.plan_id || !prior.confirmation_id || !prior.job_id)) throw Error('INVALID_CREATE_RECEIPT');
    browser = await chromium.launch({channel:'msedge',headless:true});
    const context = await browser.newContext({viewport:{width:1440,height:1000},locale:'zh-CN',timezoneId:'Asia/Shanghai',acceptDownloads:true});
    await context.route('**/*',route => new URL(route.request().url()).origin === origin ? route.continue() : route.abort());
    const page = await context.newPage();
    page.setDefaultTimeout(20000);
    page.on('pageerror',error => result.page_errors.push(error.message));
    page.on('response',response => {const u = new URL(response.url()); if (u.pathname.startsWith('/api/')) result.requests.push({method:response.request().method(),path:u.pathname,status:response.status()});});
    await page.goto(origin+'/',{waitUntil:'domcontentloaded'});
    await page.locator('[data-view="tests"]').click();
    const imported = page.locator(`[data-local-project-id="${importId}"]`);
    await imported.waitFor();
    await imported.click();
    const panel = page.getByRole('region',{name:'有依据的补充测试',exact:true});
    const execution = page.getByRole('region',{name:'导入项目的真实测试执行',exact:true});
    await panel.getByRole('heading',{name:'有依据的补充测试',exact:true}).waitFor();
    const listResponse = page.waitForResponse(response => statusIs(response,'GET','/api/supplemental-tests') && new URL(response.url()).searchParams.get('import_id') === importId);
    await panel.getByRole('button',{name:'刷新补充测试',exact:true}).click();
    const listedResponse = await listResponse;
    check('selected_import_response_ok',listedResponse.status()===200);
    const initial = await listedResponse.json();
    check('ready_and_target_bound',initial.ready===true && initial.current_binding?.import_id===importId);
    await execution.getByRole('button',{name:'刷新测试状态',exact:true}).waitFor();
    let plan, confirmation, job;
    if (mode === 'create') {
      const runsBefore = result.requests.filter(item => item.method==='POST' && item.path==='/api/imported-tests').length;
      const generated = page.waitForResponse(response => statusIs(response,'POST','/api/supplemental-tests'));
      await panel.getByRole('button',{name:'生成有依据的补充测试',exact:true}).click();
      const generatedResponse = await generated;
      check('plan_created_through_ui',generatedResponse.status()===200 || generatedResponse.status()===201);
      const generation = await generatedResponse.json(); plan = generation.plan;
      check('plan_has_three_cases',Array.isArray(plan?.cases) && plan.cases.length===3);
      check('plan_bound_to_current_input',plan.binding?.import_id===importId && plan.binding?.source_sha256===initial.current_binding.source_sha256 && plan.binding?.plan_sha256===initial.current_binding.plan_sha256 && plan.binding?.environment_sha256===initial.current_binding.environment_sha256);
      check('plan_sha_valid',/^[0-9a-f]{64}$/.test(plan.sha256));
      result.plan_id=plan.id; result.plan_sha256=plan.sha256; result.source_sha256=plan.binding.source_sha256;
      await panel.getByText('补充测试计划已保存；尚未执行。',{exact:true}).waitFor();
      const report = panel.getByRole('region',{name:'补充测试计划',exact:true});
      await report.waitFor();
      check('generate_did_not_start_task',result.requests.filter(item=>item.method==='POST' && item.path==='/api/imported-tests').length===runsBefore);
      const cases = report.locator('.supplemental-case');
      check('three_cases_visible',await cases.count()===3);
      for (let i=0;i<plan.cases.length;i++) {
        const row=cases.nth(i), value=plan.cases[i];
        await row.locator('details summary').click();
        const text=await row.innerText();
        check(`case_${i+1}_explanation_visible`,text.includes(value.title) && text.includes(value.reason) && text.includes(value.expected) && text.includes('执行条件') && text.includes('范围与缺口'));
        check(`case_${i+1}_source_visible`,Array.isArray(value.source_refs) && value.source_refs.length>0 && value.source_refs.every(ref=>text.includes(ref.path) && text.includes(ref.sha256) && Number.isInteger(ref.line_start) && text.includes(`第 ${ref.line_start}`) && (typeof ref.quote !== 'string' || !ref.quote.trim() || text.includes(ref.quote.trim()))));
      }
      check('overall_gaps_visible',(await report.innerText()).includes('本计划范围与覆盖缺口'));
      await panel.screenshot({path:path.join(folder,'supplemental-plan.png')});
      const confirmed = page.waitForResponse(response => statusIs(response,'POST',`/api/supplemental-tests/${plan.id}/confirm`));
      await panel.getByRole('button',{name:'确认采用全部补充场景',exact:true}).click();
      const confirmedResponse = await confirmed;
      check('confirmation_saved_through_ui',confirmedResponse.status()===200 || confirmedResponse.status()===201);
      confirmation=(await confirmedResponse.json()).confirmation;
      check('confirmation_bound_to_exact_plan',confirmation?.plan_id===plan.id && confirmation.plan_sha256===plan.sha256 && typeof confirmation.id==='string');
      result.confirmation_id=confirmation.id;
      await panel.getByText('已保存对全部补充场景的采用确认；尚未执行。',{exact:true}).waitFor();
      check('confirm_did_not_start_task',result.requests.filter(item=>item.method==='POST' && item.path==='/api/imported-tests').length===runsBefore);
      const runButton = panel.getByRole('button',{name:'运行原有测试与补充场景',exact:true});
      await runButton.waitFor();
      await page.waitForFunction(() => {const button=[...document.querySelectorAll('button')].find(x=>x.textContent.trim()==='运行原有测试与补充场景'); return button && !button.disabled;});
      check('run_available_only_after_confirmation',await runButton.isEnabled());
      const started = page.waitForResponse(response => statusIs(response,'POST','/api/imported-tests'),{timeout:30000});
      await runButton.click();
      const startedResponse = await started;
      check('test_task_started_through_ui',startedResponse.status()===200 || startedResponse.status()===201 || startedResponse.status()===202);
      job=await startedResponse.json(); result.job_id=job.id;
      check('task_source_and_plan_bound',job.import_id===importId && job.source_sha256===plan.binding.source_sha256 && job.supplemental_plan_id===plan.id);
    } else {
      const picked=initial.items.find(item=>item.plan?.id===prior.plan_id);
      check('same_plan_available_after_restart',!!picked && picked.plan.sha256===prior.plan_sha256);
      check('same_confirmation_available_after_restart',picked.confirmations.some(item=>item.id===prior.confirmation_id && item.plan_sha256===prior.plan_sha256));
      plan=picked.plan;confirmation=picked.confirmations.find(item=>item.id===prior.confirmation_id);
      result.plan_id=plan.id;result.plan_sha256=plan.sha256;result.confirmation_id=confirmation.id;result.job_id=prior.job_id;
      await panel.getByLabel('查看补充测试计划',{exact:true}).selectOption(plan.id);
      const report=panel.getByRole('region',{name:'补充测试计划',exact:true});
      await report.waitFor();
      check('same_plan_and_confirmation_visible',await panel.getByLabel('查看补充测试计划',{exact:true}).inputValue()===plan.id && (await report.innerText()).includes('已确认采用'));
      check('three_cases_and_gaps_visible_after_restart',await report.locator('.supplemental-case').count()===3 && (await report.innerText()).includes('本计划范围与覆盖缺口'));
      await panel.screenshot({path:path.join(folder,'restart-plan.png')});
    }
    // Select the exact task first, including when a newer task exists after restart.
    const selectedList = page.waitForResponse(response => statusIs(response,'GET','/api/imported-tests'));
    await execution.getByRole('button',{name:'刷新测试状态',exact:true}).click();
    const selectedResponse = await selectedList;
    check('selected_task_list_readable',selectedResponse.status()===200);
    const selectedRecords=(await selectedResponse.json()).items;
    const selectedOrder=selectedRecords.filter(item=>item.import_id===importId).sort((a,b)=>String(b.created_at||'').localeCompare(String(a.created_at||'')) || String(b.id).localeCompare(String(a.id)));
    const selectedIndex=selectedOrder.findIndex(item=>item.id===result.job_id);
    check('selected_task_id_in_list',selectedIndex>=0);
    await page.waitForFunction(expected=>document.querySelectorAll('.imported-run-job').length===expected,selectedOrder.length);
    await execution.locator('.imported-run-job').nth(selectedIndex).click();
    // The page polls the real task; do not infer a result from the start response.
    await page.waitForFunction(() => {const e=document.querySelector('[aria-label="导入项目测试任务详情"] [aria-label="本次JUnit记录统计"]'); return e && [...e.querySelectorAll('strong')].some(x=>x.textContent.trim()==='27');},null,{timeout:90000});
    await page.waitForFunction(() => {const e=document.querySelector('[aria-label="导入项目测试任务详情"] > header'); return e && ['已完成','测试未通过','执行出错','已停止','执行状态待核实'].some(text=>e.textContent.includes(text));},null,{timeout:45000});
    const refreshed = page.waitForResponse(response => statusIs(response,'GET','/api/imported-tests'));
    await execution.getByRole('button',{name:'刷新测试状态',exact:true}).click();
    const refreshedResponse=await refreshed;
    check('real_task_readback_ok',refreshedResponse.status()===200);
    const records=(await refreshedResponse.json()).items;
    const current=records.find(item=>item.id===result.job_id);
    check('same_job_bound_and_completed',current?.import_id===importId && current.supplemental_plan_id===plan.id && current.status==='completed');
    check('total_junit_27_pass',checkSummary(current.summary,27));
    check('supplemental_junit_3_pass',checkSummary(current.supplemental_summary,3));
    check('cleanup_record_confirmed',current.cleanup?.exit_confirmed===true && current.cleanup?.removed===true && current.cleanup?.responsibility_retained===false);
    result.summary=current.summary;result.supplemental_summary=current.supplemental_summary;result.cleanup=current.cleanup;
    // Select exactly the corresponding UI row; rows and API values use the same ordering.
    const ordered=records.filter(item=>item.import_id===importId).sort((a,b)=>String(b.created_at||'').localeCompare(String(a.created_at||'')) || String(b.id).localeCompare(String(a.id)));
    const rowIndex=ordered.findIndex(item=>item.id===result.job_id);
    check('task_list_contains_same_id',rowIndex>=0);
    await execution.locator('.imported-run-job').nth(rowIndex).click();
    const detail=execution.getByRole('region',{name:'导入项目测试任务详情',exact:true});
    const totalCounts=detail.getByLabel('本次JUnit记录统计',{exact:true});
    const supplementalCounts=detail.getByLabel('补充场景JUnit记录统计',{exact:true});
    await totalCounts.waitFor(); await supplementalCounts.waitFor();
    check('ui_shows_total_27',await totalCounts.locator('strong').nth(4).innerText()==='27');
    check('ui_shows_supplemental_3',await supplementalCounts.locator('strong').nth(4).innerText()==='3');
    check('ui_shows_exit_and_removal',(await detail.innerText()).includes('已确认退出') && (await detail.innerText()).includes('已确认移除'));
    const reportURL=`/api/imported-tests/${encodeURIComponent(result.job_id)}/report`;
    const logsURL=`/api/imported-tests/${encodeURIComponent(result.job_id)}/logs`;
    const reportWait=page.waitForResponse(response=>statusIs(response,'GET',reportURL));
    await detail.getByRole('button',{name:'查看本次报告',exact:true}).click();
    check('report_loaded_from_task',(await reportWait).status()===200);
    const preview=detail.getByRole('region',{name:'本次测试报告',exact:true});
    await preview.waitFor();
    check('report_visible',(await preview.locator('pre').innerText()).trim().length>0);
    const logsWait=page.waitForResponse(response=>statusIs(response,'GET',logsURL));
    await detail.getByRole('button',{name:'查看本次日志',exact:true}).click();
    check('logs_loaded_from_task',(await logsWait).status()===200);
    const logs=detail.getByRole('region',{name:'本次执行日志',exact:true});
    await logs.waitFor();
    check('logs_visible',(await logs.locator('pre').innerText()).trim().length>0);
    const junit=detail.getByRole('link',{name:'下载JUnit',exact:true}), bundle=detail.getByRole('link',{name:'下载结果包',exact:true});
    check('download_paths_bound_to_task',await junit.getAttribute('href')===`/api/imported-tests/${encodeURIComponent(result.job_id)}/junit` && await bundle.getAttribute('href')===`/api/imported-tests/${encodeURIComponent(result.job_id)}/package`);
    if(mode==='create') {
      for(const [link,name] of [[junit,'junit.xml'],[bundle,'result.zip']]) {
        const event=page.waitForEvent('download'); await link.click(); const download=await event;
        await download.saveAs(path.join(folder,name)); check(`${name}_downloaded`,(await fs.stat(path.join(folder,name))).size>0);
      }
    }
    await detail.screenshot({path:path.join(folder,mode==='readback'?'restart-task.png':'task-result.png')});
    check('no_page_javascript_errors',result.page_errors.length===0);
    result.passed=true;
  } catch(error) {result.error=error.message;}
  finally {
    if(browser) {await browser.close();result.browser_closed=true;}
    result.finished_at=new Date().toISOString();
    await fs.writeFile(path.join(folder,'result.json'),JSON.stringify(result,null,2)+'\n',{flag:'wx'});
    console.log(JSON.stringify({passed:result.passed,result:path.join(folder,'result.json'),plan_id:result.plan_id,job_id:result.job_id,error:result.error}));
  }
  process.exitCode=result.passed?0:1;
})().catch(error=>{console.error(error.message);process.exitCode=1;});
