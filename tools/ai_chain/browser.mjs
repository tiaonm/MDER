// 只读取本轮真实AI/经验/规则试用；不点击外发、审核或发布，避免页面验收重复计费。
import {createRequire} from 'node:module';
import fs from 'node:fs/promises';
import path from 'node:path';
const require=createRequire(import.meta.url);
const {chromium}=require('C:/Users/hegua/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright');
const out=path.resolve(process.argv[2]);
const target=JSON.parse(await fs.readFile(path.join(out,'browser-target.json'),'utf8'));
const checks=[],errors=[],posts=[];
let browser;
function check(name,ok){checks.push({name,passed:!!ok});if(!ok)throw Error(name);}
try{
  browser=await chromium.launch({channel:'msedge',headless:true,args:['--disable-background-networking']});
  const page=await browser.newPage({viewport:{width:1440,height:1000}});
  page.on('pageerror',e=>errors.push(e.message));
  page.on('request',r=>{if(r.method()==='POST')posts.push(r.url());});
  await page.goto(target.origin+'/security',{waitUntil:'networkidle',timeout:60000});
  await page.getByRole('button').filter({hasText:target.project_name}).click();
  const ai=page.getByRole('region',{name:'AI审查与经验'});
  await ai.getByRole('combobox',{name:'AI运行历史'}).selectOption(target.ai_job_id,{timeout:60000});
  await ai.getByRole('heading',{name:'已完成（仍为候选）',exact:true}).waitFor({timeout:60000});
  const aiText=await ai.innerText();
  check('actual_ai_job_visible',aiText.includes(target.ai_job_id));
  check('actual_ai_evidence_path_visible',aiText.includes('introduction/apis.py'));
  await ai.locator('summary').filter({hasText:/^经验库/}).click();
  const experience=ai.locator('.ai-experience').filter({hasText:target.ai_job_id});
  check('versioned_experience_visible',await experience.count()===1&&
    (await experience.innerText()).includes('第2版')&&(await experience.innerText()).includes('委托源码复核'));
  await ai.scrollIntoViewIfNeeded();
  await page.screenshot({path:path.join(out,'ai-experience.png'),animations:'disabled'});
  const rules=page.getByRole('region',{name:'经验转规则与发布'});
  await rules.getByRole('combobox',{name:'规则草稿'}).selectOption(target.draft_id);
  check('actual_draft_visible',(await rules.innerText()).includes(target.draft_id));
  check('real_trial_candidates_visible',await rules.locator('.rule-run figure').count()>0);
  check('source_location_visible',(await rules.innerText()).includes('introduction/apis.py'));
  if(target.release_id){
    check('actual_experimental_release_visible',(await rules.innerText()).includes(target.release_id));
    check('actual_published_rule_run_visible',(await rules.innerText()).includes(target.release_run_id));
  }
  check('production_gate_visible',await rules.getByRole('button',{name:'正式发布尚未开放：等待外部独立评估'}).isDisabled());
  await rules.scrollIntoViewIfNeeded();
  await page.screenshot({path:path.join(out,'rule-trial.png'),animations:'disabled'});
  await page.setViewportSize({width:800,height:900});
  check('narrow_viewport_no_overflow',await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));
  check('opening_history_has_no_writes',posts.length===0);
  check('no_browser_page_errors',errors.length===0);
  await fs.writeFile(path.join(out,'browser-result.json'),JSON.stringify({passed:true,checks,errors,posts},null,2));
}catch(error){
  await fs.writeFile(path.join(out,'browser-result.json'),JSON.stringify({passed:false,checks,errors,posts,error:String(error)},null,2));
  process.exitCode=1;
}finally{
  // 只关闭本脚本新建的headless实例，不触碰用户已有Edge/Codex窗口。
  if(browser)await browser.close();
}
