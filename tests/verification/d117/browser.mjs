// 读取真实外部参考记录与实验发布历史；不代替用户审核或点击正式发布。
import {createRequire} from 'node:module';
import fs from 'node:fs/promises';
import path from 'node:path';
const require=createRequire(import.meta.url),{chromium}=require('C:/Users/hegua/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright');
const dir=path.resolve(process.argv[2]),target=JSON.parse(await fs.readFile(path.join(dir,'browser-target.json'),'utf8'));
let browser;const checks=[],posts=[],errors=[];
function check(name,ok){checks.push({name,ok:!!ok});if(!ok)throw Error(name);}
try{
  browser=await chromium.launch({channel:'msedge',headless:true,args:['--disable-background-networking']});
  const page=await browser.newPage({viewport:{width:1440,height:1000}});
  page.on('pageerror',e=>errors.push(e.message));page.on('request',r=>{if(r.method()==='POST')posts.push(r.url());});
  await page.goto(target.origin+'/security',{waitUntil:'networkidle',timeout:60000});
  await page.getByRole('button').filter({hasText:target.project_name}).click();
  const rules=page.getByRole('region',{name:'经验转规则与发布'});await rules.waitFor({timeout:60000});
  await rules.getByRole('combobox',{name:'规则草稿'}).selectOption(target.draft_id);
  const external=rules.getByRole('region',{name:'外部评估资料'});await external.waitFor();
  await external.getByRole('combobox',{name:'外部资料准确版本'}).selectOption(target.dataset_version);
  check('real_external_source_record_visible',(await external.innerText()).includes('CodeQL'));
  check('delegation_not_human_truth',(await external.innerText()).includes('delegated_source_review_not_independent_operator'));
  check('unknown_oracle_visible',(await external.innerText()).includes('待'));
  check('explicit_local_json_import',await external.getByLabel('外部资料JSON').count()===1);
  check('review_history_readonly',(await external.innerText()).includes('版本历史'));
  // 仅选择已有外部评估，不点击评估/发布；页面读取不消费模型或新增运行。
  const evalSelect=rules.getByRole('combobox',{name:'外部评估资料版本'});
  if(await evalSelect.count())await evalSelect.selectOption(target.dataset_version);
  check('production_unqualified_button_disabled',await rules.getByRole('button',{name:'正式发布尚未开放：等待外部独立评估'}).isDisabled());
  check('published_source_evidence_visible',(await rules.innerText()).includes('introduction/apis.py'));
  check('no_automatic_post',posts.length===0);
  await external.scrollIntoViewIfNeeded();await page.screenshot({path:path.join(dir,'external-workbench.png'),fullPage:false});
  await page.setViewportSize({width:800,height:900});
  check('narrow_no_overflow',await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));
  check('no_page_error',errors.length===0);
  await fs.writeFile(path.join(dir,'browser-result.json'),JSON.stringify({ok:true,checks,errors,posts},null,2));
}catch(e){await fs.writeFile(path.join(dir,'browser-result.json'),JSON.stringify({ok:false,checks,errors,posts,error:String(e)},null,2));process.exitCode=1;}
finally{if(browser)await browser.close();}
