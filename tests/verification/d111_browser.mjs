import {createRequire} from 'node:module';
import fs from 'node:fs/promises';
import path from 'node:path';
const require=createRequire(import.meta.url);
const {chromium}=require('C:/Users/hegua/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright');
const folder=path.resolve(process.argv[2]);
const target=JSON.parse(await fs.readFile(path.join(folder,'browser-target.json'),'utf8'));
const checks=[],errors=[];let browser;
try {
  browser=await chromium.launch({channel:'msedge',headless:true,args:['--disable-background-networking']});
  const page=await browser.newPage({viewport:{width:1440,height:1000}});
  page.on('pageerror',e=>errors.push(e.message));
  await page.goto(target.origin+'/security',{waitUntil:'networkidle',timeout:60000});
  await page.getByRole('button').filter({hasText:target.project_name}).click();
  const native=page.getByRole('region',{name:'原生源码风险分析'});await native.waitFor();
  // The region skeleton appears before asynchronous readiness/material checks.
  // Wait for the actual plan; do not grade a loading placeholder as a version.
  await native.getByText('确认本次源码、规则/函数模型与本地受限环境；风险候选仍需复核。').waitFor({timeout:30000});
  await fs.writeFile(path.join(folder,'native-panel.txt'),await native.innerText());
  checks.push({name:'new_pack_version_visible',ok:(await native.innerText()).includes('0.1.3-rc3')});
  checks.push({name:'nosql_and_template_plan_visible',ok:(await native.innerText()).includes('查询结构或查询代码接收外部输入') && (await native.innerText()).includes('模板正文接收外部输入') && (await native.innerText()).includes('模板配置明确关闭自动转义')});
  checks.push({name:'no_automatic_check',ok:await native.getByRole('button',{name:'开始原生源码分析'}).isDisabled()});
  await page.screenshot({path:path.join(folder,'rule-version.png'),fullPage:false,animations:'disabled',timeout:45000});
  await page.getByRole('combobox',{name:'引擎',exact:true}).selectOption('native-sast');
  await page.getByRole('combobox',{name:'原运行',exact:true}).selectOption(target.old_task);
  await page.getByRole('button',{name:'应用筛选'}).click();
  await page.getByRole('button',{name:'定位证据与历史'}).first().click();
  const assessment=page.getByRole('region',{name:'问题解释与复核意见'});await assessment.waitFor({timeout:30000});
  const history=assessment.locator('details.review-history');await history.locator('summary').click();
  await assessment.getByText('源码依据复核（非独立人工验收）',{exact:false}).first().waitFor();
  checks.push({name:'source_review_origin_visible',ok:(await assessment.innerText()).includes('源码依据复核（非独立人工验收）')});
  checks.push({name:'retained_not_confirmed',ok:(await assessment.innerText()).includes('保留候选意见')});
  checks.push({name:'old_source_context_visible',ok:await page.locator('.finding-source').count()>0});
  checks.push({name:'no_page_errors',ok:errors.length===0,errors});
  await assessment.getByText('源码依据复核（非独立人工验收）',{exact:false}).first().scrollIntoViewIfNeeded();
  await page.screenshot({path:path.join(folder,'source-review.png'),fullPage:false,animations:'disabled',timeout:45000});
  await fs.writeFile(path.join(folder,'browser-result.json'),JSON.stringify({ok:checks.every(r=>r.ok),checks},null,2));
  if(!checks.every(r=>r.ok))process.exitCode=1;
}catch(e){
  await fs.writeFile(path.join(folder,'browser-result.json'),JSON.stringify({ok:false,checks,error:String(e),errors},null,2));process.exitCode=1;
}finally{if(browser)await browser.close();}
