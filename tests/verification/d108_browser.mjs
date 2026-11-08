import {createRequire} from 'node:module';
import fs from 'node:fs/promises';
import path from 'node:path';
const require=createRequire(import.meta.url);
const {chromium}=require('C:/Users/hegua/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright');
const folder=path.resolve(process.argv[2]);
const target=JSON.parse(await fs.readFile(path.join(folder,'browser-target.json'),'utf8'));
let browser;
const checks=[],errors=[];
try {
  browser=await chromium.launch({channel:'msedge',headless:true,args:['--disable-background-networking']});
  const page=await browser.newPage({viewport:{width:1440,height:1000}});
  page.on('pageerror',e=>errors.push(e.message));
  // All task/form actions remain explicit. This browser check only selects
  // existing sources, filters, evidence and a non-executing rule selection.
  await page.goto(target.origin+'/security',{waitUntil:'networkidle',timeout:60000});
  await page.getByRole('button').filter({hasText:'D108 规则/函数模型正负对照'}).click();
  const panel=page.getByRole('region',{name:'原生源码风险分析'});
  await panel.waitFor({timeout:30000});
  await panel.getByText('确认本次源码、规则/函数模型与本地受限环境；风险候选仍需复核。').waitFor();
  checks.push({name:'explicit_start_disabled_without_confirmation',ok:await panel.getByRole('button',{name:'开始原生源码分析'}).isDisabled()});
  const boxes=panel.getByRole('group',{name:'显式选择本次规则（选择不启动）'}).getByRole('checkbox');
  const n=await boxes.count();
  checks.push({name:'eight_rule_controls',ok:n===8});
  // Selection GET/POST never creates a new run.
  await boxes.first().uncheck();
  await page.waitForTimeout(500);
  checks.push({name:'uncheck_explicit_selection',ok:!(await boxes.first().isChecked())});
  await page.getByRole('combobox',{name:'引擎',exact:true}).selectOption('native-sast');
  await page.getByRole('button',{name:'应用筛选'}).click();
  await page.getByRole('button',{name:'定位证据与历史'}).first().click();
  const evidence=page.getByRole('region',{name:'原生静态证据路径'});
  await evidence.waitFor({timeout:30000});
  checks.push({name:'native_static_evidence_rendered',ok:await evidence.isVisible()});
  checks.push({name:'model_identity_visible',ok:(await evidence.innerText()).includes('函数模型摘要')});
  checks.push({name:'source_context_visible',ok:await page.locator('.finding-source').count()>0});
  checks.push({name:'no_react_page_errors',ok:errors.length===0,errors});
  await page.screenshot({path:path.join(folder,'native-platform.png'),fullPage:true});
  await fs.writeFile(path.join(folder,'browser-result.json'),JSON.stringify({ok:checks.every(c=>c.ok),checks},null,2));
  if(!checks.every(c=>c.ok))process.exitCode=1;
} catch(e) {
  await fs.writeFile(path.join(folder,'browser-result.json'),JSON.stringify({ok:false,checks,error:String(e),errors},null,2));
  process.exitCode=1;
} finally {
  if(browser)await browser.close();
  await fs.writeFile(path.join(folder,'browser.done'),'closed\n');
}
