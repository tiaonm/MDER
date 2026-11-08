// Real local UI acceptance in a clean Edge session, with explicit engineering materials.
const {chromium} = require('C:/Users/hegua/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright');
const fs = require('node:fs/promises');
const path = require('node:path');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const {isDeepStrictEqual}=require('node:util');
const root = path.resolve(__dirname,'..');
const mode = process.argv[2] || 'inspect';
const fixturePath = path.join(root,'verification/d19_live_fixture.json');
const hash = value => crypto.createHash('sha256').update(value).digest('hex');
(async () => {
  const stamp = new Date().toISOString().replace(/[-:.]/g,'')+'-'+crypto.randomBytes(4).toString('hex');
  const folder=path.join(root,'runtime/d19/browser-acceptance',stamp);
  await fs.mkdir(folder,{recursive:true});
  const fixture=JSON.parse(await fs.readFile(fixturePath,'utf8'));
  const result={schema:'d19-real-browser-acceptance/v1',mode,started_at:new Date().toISOString(),passed:false,
    browser_engine:'Microsoft Edge via Playwright; clean ephemeral context',engineering_materials:true,checks:[],requests:[],page_errors:[]};
  let browser;
  const check=(name,condition) => {result.checks.push({name,passed:Boolean(condition)});assert(condition,name);};
  try {
    browser=await chromium.launch({channel:'msedge',headless:true});
    const context=await browser.newContext({viewport:{width:1440,height:1000},locale:'zh-CN',timezoneId:'Asia/Shanghai'});
    await context.route('**/*',route => new URL(route.request().url()).origin==='http://127.0.0.1:18769' ? route.continue() : route.abort());
    const page=await context.newPage();
    page.setDefaultTimeout(15000);
    page.on('pageerror',error=>result.page_errors.push(error.message));
    page.on('response',response=>{
      const u=new URL(response.url());
      if(u.pathname.startsWith('/api/'))result.requests.push({method:response.request().method(),path:u.pathname,status:response.status()});
    });
    await page.goto('http://127.0.0.1:18769/',{waitUntil:'domcontentloaded'});
    const section=page.getByRole('region',{name:'独立防御性材料审查',exact:true});
    await section.getByRole('heading',{name:'独立材料审查与报告',exact:true}).waitFor();
    if(mode==='inspect') {
      result.visible_buttons=(await page.locator('button:visible').allTextContents()).map(x=>x.trim()).slice(0,25);
      await page.screenshot({path:path.join(folder,'initial.png')});
      check('material_entry_visible',await section.isVisible());
    } else if(mode==='create') {
      await section.getByRole('button',{name:'管理项目与资产',exact:true}).click();
      await page.locator('#new-subject').click();
      await page.locator('#subject-kind').selectOption('asset_group');
      for(const [id,key] of [['subject-name','name'],['subject-revision','revision'],['subject-target','target'],['subject-profile','profile'],['subject-identity','identity_ref'],['subject-notes','notes']]) {
        await page.locator('#'+id).fill(fixture.subject[key]);
      }
      const createdResponse=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/subjects'&&r.request().method()==='POST');
      await page.getByRole('button',{name:'保存登记',exact:true}).click();
      const response=await createdResponse;
      check('registration_saved_through_ui',response.status()===201);
      const asset=await response.json();
      result.asset_id=asset.id;
      await page.locator('#subject-dialog').waitFor({state:'hidden'});
      // The actual navigation element is part of the shipped app.
      await page.locator('[data-view="home"]').click();
      await page.getByRole('button',{name:'刷新工作台',exact:true}).click();
      await section.getByLabel('选择独立资产',{exact:true}).selectOption(asset.id);
      for(let i=0;i<fixture.materials.length;i++) {
        const material=fixture.materials[i];
        await section.getByRole('button',{name:'＋ 添加材料',exact:true}).click();
        const sourceFile=path.join(folder,'materials',material.name);
        await fs.mkdir(path.dirname(sourceFile),{recursive:true});
        await fs.writeFile(sourceFile,Buffer.from(material.content,'utf8'),{flag:'wx'});
        await section.getByLabel(`材料 ${i+1} 文件`,{exact:true}).setInputFiles(sourceFile);
        await section.getByLabel(`材料 ${i+1} 正文`,{exact:true}).waitFor();
        await page.waitForFunction(({label,expected})=>document.querySelector(`[aria-label="${label}"]`)?.value===expected,{label:`材料 ${i+1} 正文`,expected:material.content.replace(/\r\n/g,'\n')});
        check('file_name_'+i,await section.getByLabel(`材料 ${i+1} 名称`,{exact:true}).inputValue()===material.name);
        await section.getByLabel(`材料 ${i+1} 来源`,{exact:true}).fill(material.source);
        await section.getByLabel(`材料 ${i+1} 版本`,{exact:true}).fill(material.version);
      }
      const planResponse=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/material-review-plans'&&r.request().method()==='POST');
      await section.getByRole('button',{name:'提交材料并生成候选计划',exact:true}).click();
      const saved=await planResponse;
      check('plan_saved_through_ui',saved.status()===201);
      const plan=await saved.json();
      result.plan_id=plan.id;result.plan_sha256=plan.integrity_sha256;
      check('file_bytes_preserved_after_browser_decode',isDeepStrictEqual(plan.materials,fixture.materials));
      check('candidate_set_matches_material',JSON.stringify(plan.analysis.candidates.map(c=>c.id).sort())===JSON.stringify([...fixture.candidate_ids].sort()));
      const report=section.getByRole('article',{name:'材料审查计划与报告'});
      await report.waitFor();
      for(const decision of fixture.decisions) {
        const title=plan.analysis.candidates.find(c=>c.id===decision.candidate_id).title;
        await report.getByLabel(title+' 计划取舍',{exact:true}).selectOption(decision.choice);
        await report.getByLabel(title+' 取舍说明',{exact:true}).fill(decision.note);
      }
      const confirmResponse=page.waitForResponse(r=>new URL(r.url()).pathname===`/api/material-review-plans/${plan.id}/confirm`&&r.request().method()==='POST');
      await report.getByRole('button',{name:'确认本次计划取舍',exact:true}).click();
      const confirmed=await confirmResponse;
      check('choices_saved_through_ui',confirmed.status()===201);
      const confirmation=await confirmed.json();
      result.confirmation_id=confirmation.id;
      check('confirmation_exactly_preserves_choices',isDeepStrictEqual(confirmation.decisions,fixture.decisions));
      await section.getByText('计划取舍已保存；材料缺口和核实状态保持不变。',{exact:true}).waitFor();
      await report.locator('details').filter({hasText:'项取舍'}).locator('summary').click();
      check('confirmed_choices_visible',(await report.innerText()).includes('工程验收：纳入待核计划')&&(await report.innerText()).includes('工程验收：等待恢复材料'));
      check('gaps_still_visible',(await report.innerText()).includes('覆盖缺口')&&(await report.innerText()).includes('实际状态'));
      await report.locator('.material-review-candidate').first().locator('details').first().locator('summary').click();
      await report.locator('.material-review-candidate').first().screenshot({path:path.join(folder,'candidate.png')});
      await report.screenshot({path:path.join(folder,'report.png')});
      result.analysis_sha256=hash(JSON.stringify(plan.analysis));
    } else if(mode==='readback') {
      const receipt=JSON.parse(await fs.readFile(process.argv[3],'utf8'));
      result.asset_id=receipt.asset_id;result.plan_id=receipt.plan_id;
      await section.getByLabel('选择独立资产',{exact:true}).selectOption(receipt.asset_id);
      const report=section.getByRole('article',{name:'材料审查计划与报告'});
      await report.waitFor();
      check('saved_plan_selected_after_restart',await section.getByLabel('查看材料审查计划',{exact:true}).inputValue()===receipt.plan_id);
      await report.locator('details').filter({hasText:'项取舍'}).locator('summary').click();
      const text=await report.innerText();
      check('choices_visible_after_restart',fixture.decisions.every(d=>text.includes(d.note)));
      check('gaps_visible_after_restart',text.includes('覆盖缺口')&&text.includes('待确认'));
      await report.screenshot({path:path.join(folder,'restart-report.png')});
    } else throw Error('UNKNOWN_MODE');
    check('no_page_javascript_errors',result.page_errors.length===0);
    result.passed=true;
  } catch(error) {
    result.error=error.message;
  } finally {
    if(browser) {await browser.close(); result.browser_closed=true;}
    result.finished_at=new Date().toISOString();
    await fs.writeFile(path.join(folder,'result.json'),JSON.stringify(result,null,2)+'\n',{flag:'wx'});
    console.log(JSON.stringify({passed:result.passed,result:path.join(folder,'result.json'),asset_id:result.asset_id,error:result.error}));
  }
  process.exitCode=result.passed?0:1;
})().catch(e=>{console.error(e.message);process.exitCode=1;});
