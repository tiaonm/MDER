// Real Edge UI acceptance, existing evidence only. Every non-GET is blocked.
const {chromium}=require('C:/Users/hegua/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright');
const fs=require('node:fs/promises');
const path=require('node:path');
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const root=path.resolve(__dirname,'..'), origin='http://127.0.0.1:18769';
const PY='ss-b844c3a01af25dd99a4519ab35f753fd', OLD='ss-1d67a7ee6043573ca565a23f91374271', NODE='ss-6cc7dd5e85b952358c6890e4be87da6f';
const digest=raw=>crypto.createHash('sha256').update(raw).digest('hex');
const matches=(response,pathname)=>response.request().method()==='GET' && new URL(response.url()).pathname===pathname;

(async()=>{
  const folder=path.resolve(process.argv[2]);
  assert(folder.startsWith(path.join(root,'runtime','d27','acceptance')+path.sep),'Evidence folder scope');
  const label=process.argv[3] || 'browser';assert(/^browser(?:-\d{2})?$/.test(label));
  const out=path.join(folder,label);await fs.mkdir(out,{recursive:false});
  const result={schema:'d27-real-browser-acceptance/v1',started_at:new Date().toISOString(),passed:false,
    engine:'Installed Microsoft Edge / Playwright, clean context',checks:[],requests:[],page_errors:[],console_errors:[],blocked_requests:[],
    primary_tool_issue:'cua_repl initialization failed: missing kernel assets path; no browser actions executed there',
    new_detection_tasks:false};
  let browser,page;
  const check=(name,condition)=>{result.checks.push({name,passed:Boolean(condition)});console.log(JSON.stringify({check:name,passed:Boolean(condition)}));assert(condition,name);};
  try {
    browser=await chromium.launch({channel:'msedge',headless:true});
    const context=await browser.newContext({viewport:{width:1440,height:1000},locale:'zh-CN',timezoneId:'Asia/Shanghai',acceptDownloads:true});
    await context.route('**/*',route=>{
      const request=route.request(), url=new URL(request.url());
      if(url.origin!==origin || request.method()!=='GET'){
        result.blocked_requests.push({url:request.url(),method:request.method()});return route.abort();
      }
      return route.continue();
    });
    page=await context.newPage();page.setDefaultTimeout(60000);
    page.on('pageerror',error=>result.page_errors.push(error.message));
    page.on('console',message=>{if(message.type()==='error') result.console_errors.push(message.text());});
    page.on('response',response=>{const url=new URL(response.url());if(url.pathname.startsWith('/api/')) result.requests.push({path:url.pathname,search:url.search,method:response.request().method(),status:response.status()});});
    const projectResponse=page.waitForResponse(response=>matches(response,'/api/security/v1/projects'));
    await page.goto(origin+'/security',{waitUntil:'domcontentloaded'});
    const projects=await (await projectResponse).json();
    await page.locator('.sec-project').first().waitFor();
    check('three_existing_sources_rendered',projects.items.length===3 && await page.locator('.sec-project').count()===3);
    check('candidate_version_visible',(await page.locator('.sec-workbench').innerText()).includes('0.18.0rc4'));
    const panel=()=>page.locator('.finding-workbench');
    async function select(sid){
      const row=projects.items.find(item=>item.id===sid);assert(row);
      const pending=page.waitForResponse(response=>matches(response,`/api/security/v1/projects/${sid}/findings`) && !new URL(response.url()).searchParams.has('engine'));
      const button=page.locator('.sec-project').filter({has:page.locator('code',{hasText:row.source_sha256.slice(0,16)})});
      assert.equal(await button.count(),1);await button.click();
      const response=await pending;check('source_'+sid+'_response',response.status()===200);
      const value=await response.json();
      await panel().locator('.finding-table, .finding-pagination').first().waitFor();
      await page.locator('.finding-workbench[aria-busy="false"]').waitFor();
      check('source_'+sid+'_bound',(await panel().innerText()).includes(sid));
      return value;
    }
    async function apply(sid, expected={}){
      const pending=page.waitForResponse(response=>{
        if(!matches(response,`/api/security/v1/projects/${sid}/findings`))return false;
        const q=new URL(response.url()).searchParams;
        return Object.entries(expected).every(([key,value])=>q.get(key)===value);
      });
      await panel().getByRole('button',{name:'应用筛选',exact:true}).click();
      const response=await pending;check('filter_response_ok_'+result.checks.length,response.status()===200);
      const value=await response.json();await page.locator('.finding-workbench[aria-busy="false"]').waitFor();return value;
    }
    const initial=await select(PY);
    check('history_total_not_only_latest',initial.occurrence_total===500 && initial.total===496);
    await panel().getByLabel('引擎',{exact:true}).selectOption('semgrep-ce');
    const sast=await apply(PY,{engine:'semgrep-ce'});
    check('semgrep_four_groups_eight_observations',sast.total===4 && sast.occurrence_total===8 && await panel().locator('tbody tr').count()===4);
    const severity=sast.items[0].severity;
    await panel().getByLabel('提示等级',{exact:true}).selectOption(severity);
    const severityResult=await apply(PY,{engine:'semgrep-ce',severity});
    check('severity_filter_uses_rule_hint',severityResult.total===sast.items.filter(item=>item.severity===severity).length && severityResult.items.every(item=>item.severity===severity));
    await panel().getByLabel('提示等级',{exact:true}).selectOption('');
    await panel().getByLabel('编号、组件、文件或说明',{exact:true}).fill('settings.py');
    const found=await apply(PY,{engine:'semgrep-ce',q:'settings.py'});
    check('keyword_finds_source_position',found.total===1 && found.items[0].code==='PY.DJANGO.DEBUG-001');
    const pendingDetail=page.waitForResponse(response=>matches(response,`/api/security/v1/projects/${PY}/findings/${found.items[0].id}`));
    await panel().getByRole('button',{name:'定位证据与历史',exact:true}).click();
    const detail=await (await pendingDetail).json();await panel().locator('.finding-detail').waitFor();
    check('line_context_and_history_visible',detail.occurrences.length===2 && (await panel().locator('.finding-source').innerText()).includes('DEBUG = True'));
    const older=detail.occurrences.at(-1);
    await panel().locator('.finding-detail select').selectOption(older.id);
    // Some original rc3 requests did not record an execution profile. The
    // frozen oracle requires unknown to stay unknown, not the string "null".
    const profileText=older.execution_profile || '非容器方法或旧原件未记录';
    await panel().locator('.finding-detail dd').filter({hasText:profileText}).first().waitFor();
    result.history_selection={task_id:older.task_id,execution_profile:older.execution_profile,displayed_profile:profileText};
    check('old_observation_switch_visible',await panel().locator('.finding-detail select').inputValue()===older.id && (await panel().locator('.finding-detail').innerText()).includes(profileText));
    const rawDownload=page.waitForEvent('download');await panel().getByRole('link',{name:'原工具JSON',exact:true}).click();
    const raw=await rawDownload;const rawPath=path.join(out,'older-semgrep-stdout.json');await raw.saveAs(rawPath);
    check('raw_tool_download_digest',digest(await fs.readFile(rawPath))===older.raw_ref.sha256);
    const sourceDownload=page.waitForEvent('download');await panel().getByRole('link',{name:'下载已核对的来源文件',exact:true}).click();
    const source=await sourceDownload;const sourcePath=path.join(out,'settings-source.py');await source.saveAs(sourcePath);
    check('source_download_digest',digest(await fs.readFile(sourcePath))===older.source.sha256);
    const jsonDownload=page.waitForEvent('download');await panel().getByRole('button',{name:'下载本页JSON',exact:true}).click();
    const json=await jsonDownload;const jsonPath=path.join(out,'filtered-page.json');await json.saveAs(jsonPath);
    const saved=JSON.parse(await fs.readFile(jsonPath,'utf8'));
    check('filtered_json_download_scope',saved.total===1 && saved.filters.q==='settings.py' && saved.snapshot.id===PY && saved.runs.length===6);
    await panel().screenshot({path:path.join(out,'pygoat-evidence.png')});
    const pendingReset=page.waitForResponse(response=>matches(response,`/api/security/v1/projects/${PY}/findings`) && !new URL(response.url()).searchParams.has('q'));
    await panel().getByRole('button',{name:'重置筛选',exact:true}).click();await pendingReset;
    await page.locator('.finding-workbench[aria-busy="false"]').waitFor();
    const pendingPage=page.waitForResponse(response=>matches(response,`/api/security/v1/projects/${PY}/findings`) && new URL(response.url()).searchParams.get('page')==='1');
    await panel().getByRole('button',{name:'下一页',exact:true}).click();
    const second=await (await pendingPage).json();await page.locator('.finding-workbench[aria-busy="false"]').waitFor();
    check('pagination_renders_next_page',second.filters.page===1 && second.total===496 && await panel().locator('tbody tr').count()===50);
    await panel().getByLabel('原运行',{exact:true}).selectOption('st-1bd5d42dfa8f5c6e8e5250c9bae73250');
    const cancelled=await apply(PY,{run:'st-1bd5d42dfa8f5c6e8e5250c9bae73250'});
    await panel().locator('.finding-runs > summary').click();
    const cancelledCard=panel().locator('.finding-runs .sec-task').filter({has:page.locator('code',{hasText:'st-1bd5d42dfa8f5c6e8e5250c9bae73250'})});
    check('cancelled_stdout_not_promoted_in_ui',cancelled.total===0 && (await cancelledCard.innerText()).includes('观察数未判定，不能记0'));
    const old=await select(OLD);
    check('old_node_osv_results_remain',old.occurrence_total===308 && old.total===308 && old.runs.length===3);
    const node=await select(NODE);
    check('new_node_does_not_inherit_old_osv',node.total===0 && (await panel().innerText()).includes('当前快照没有此方法的已提交任务'));
    await panel().locator('.finding-runs > summary').click();
    // The number of error spans is not the number of error objects. Use the
    // actual retained per-run array, while still requiring PartialParsing.
    const parserRun=node.runs.find(run=>run.tool_errors?.length);
    assert(parserRun && parserRun.tool_errors.some(error=>error.type==='PartialParsing' || (Array.isArray(error.type) && error.type[0]==='PartialParsing')));
    result.parser_gap_counts=node.runs.map(run=>({id:run.id,errors:run.tool_errors.length}));
    const parseSummary=panel().getByText(`工具报告的解析事项（${parserRun.tool_errors.length}）`,{exact:true}).first();await parseSummary.click();
    check('jquery_partial_parsing_is_visible',await panel().locator('pre').filter({hasText:'PartialParsing'}).first().isVisible());
    await panel().screenshot({path:path.join(out,'nodegoat-gaps.png')});
    await page.setViewportSize({width:390,height:844});
    const dimensions=await page.evaluate(()=>({width:innerWidth,scroll:document.documentElement.scrollWidth}));
    result.mobile_dimensions=dimensions;
    check('mobile_has_no_body_horizontal_overflow',dimensions.scroll<=dimensions.width);
    await page.screenshot({path:path.join(out,'mobile-source-and-results.png'),fullPage:true});
    check('no_javascript_page_errors',result.page_errors.length===0);
    check('no_browser_console_errors',result.console_errors.length===0);
    check('no_engine_or_mutation_requests',result.blocked_requests.length===0 && result.requests.every(row=>row.method==='GET'));
    check('no_failed_api_responses',result.requests.every(row=>row.status===200));
    result.passed=true;
  }catch(error){result.error=String(error.stack||error);if(page)try{await page.screenshot({path:path.join(out,'failure.png'),fullPage:true});}catch{}}
  finally{if(browser)await browser.close();result.finished_at=new Date().toISOString();await fs.writeFile(path.join(out,'result.json'),JSON.stringify(result,null,2));}
  console.log(JSON.stringify({passed:result.passed,checks:result.checks.length,error:result.error,folder:out}));
  if(!result.passed)process.exitCode=1;
})();
