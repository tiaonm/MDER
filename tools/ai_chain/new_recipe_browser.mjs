// 新配方只读展示与方法切换门，不触发模型/规则执行，不复跑D148流程。
import {createRequire} from 'node:module';
import fs from 'node:fs/promises';
import path from 'node:path';
const require=createRequire(import.meta.url);
const {chromium}=require('C:/Users/hegua/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright');
const out=path.resolve(process.argv[2]);const target=JSON.parse(await fs.readFile(path.join(out,'browser-target.json'),'utf8'));
const checks=[],errors=[],posts=[];let browser;
function check(name,ok){checks.push({name,passed:!!ok});if(!ok)throw Error(name);}
try{
  browser=await chromium.launch({channel:'msedge',headless:true,args:['--disable-background-networking']});
  const page=await browser.newPage({viewport:{width:1440,height:1000}});
  page.on('pageerror',e=>errors.push(e.message));page.on('request',r=>{if(r.method()==='POST')posts.push(r.url());});
  await page.goto(target.origin+'/security',{waitUntil:'networkidle',timeout:60000});
  await page.getByRole('button').filter({hasText:target.project_name}).click();
  const panel=page.getByRole('region',{name:'经验转规则与发布'});
  const methods=panel.getByRole('combobox',{name:'当前规则配方'});
  await methods.selectOption(target.recipe_id,{timeout:60000});
  check('new_method_explicit_option',await methods.inputValue()===target.recipe_id);
  await panel.getByRole('combobox',{name:'规则草稿'}).selectOption(target.draft_id);
  check('new_draft_identity_visible',(await panel.innerText()).includes(target.draft_id));
  check('new_deserialization_evidence_visible',(await panel.innerText()).includes('introduction/views.py:211')&&
    (await panel.innerText()).includes('introduction/views.py:551'));
  check('new_method_not_legacy_hardcoded_twelve',!(await panel.innerText()).includes('内置12例'));
  check('production_not_auto_enabled',await panel.getByRole('checkbox',{name:'确认准确版本正式发布'}).isDisabled());
  await panel.scrollIntoViewIfNeeded();await page.screenshot({path:path.join(out,'new-deserialization-recipe.png'),animations:'disabled'});
  await methods.selectOption('python-request-code-write/0.1.0-rc1');
  check('method_switch_clears_draft',await panel.getByRole('combobox',{name:'规则草稿'}).inputValue()==='');
  check('method_switch_clears_experience',await panel.getByRole('combobox',{name:'规则来源经验'}).inputValue()==='');
  await page.setViewportSize({width:800,height:900});
  check('narrow_no_horizontal_overflow',await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));
  check('read_and_switch_no_execution_posts',posts.length===0);check('no_page_errors',errors.length===0);
  await fs.writeFile(path.join(out,'browser-result.json'),JSON.stringify({passed:true,checks,errors,posts},null,2));
}catch(error){
  await fs.writeFile(path.join(out,'browser-result.json'),JSON.stringify({passed:false,checks,errors,posts,error:String(error)},null,2));process.exitCode=1;
}finally{if(browser)await browser.close();}
