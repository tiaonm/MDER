// D150仅检查新版材料/限制展示和方法隔离；整个页面检查禁止POST，不派发模型或旧链。
import {createRequire} from 'node:module';
import fs from 'node:fs/promises';
import path from 'node:path';
const require=createRequire(import.meta.url);
const {chromium}=require('C:/Users/hegua/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright');
const out=path.resolve(process.argv[2]),target=JSON.parse(await fs.readFile(path.join(out,'browser-target.json'),'utf8'));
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
  check('explicit_v2_selected',await methods.inputValue()===target.recipe_id);
  await panel.getByRole('combobox',{name:'规则草稿'}).selectOption(target.draft_id);
  // 外部评价与内部语料是不同分组；显式切到本次资料再核准确评价ID。
  await panel.getByRole('combobox',{name:'外部评估资料版本'}).selectOption(target.dataset_version);
  check('v2_draft_identity',(await panel.innerText()).includes(target.draft_id));
  check('new_input_role_visible',(await panel.innerText()).includes('dependency_files'));
  check('new_limits_not_hidden',(await panel.innerText()).includes('其他语义限制'));
  check('declared_not_installed_visible',(await panel.innerText()).includes('不证明已安装'));
  check('development_evidence_preserved',(await panel.innerText()).includes('introduction/views.py:211')&&
    (await panel.innerText()).includes('introduction/views.py:551'));
  check('independent_evaluation_identity',(await panel.innerText()).includes(target.evaluation_id));
  check('no_automatic_production',await panel.getByRole('checkbox',{name:'确认准确版本正式发布'}).isDisabled());
  await panel.scrollIntoViewIfNeeded();await page.screenshot({path:path.join(out,'deserialization-v2.png'),animations:'disabled'});
  await methods.selectOption('python-request-deserialization/0.1.0-rc1');
  check('v1_switch_clears_draft',await panel.getByRole('combobox',{name:'规则草稿'}).inputValue()==='');
  check('v1_does_not_accept_new_materials',!(await panel.innerText()).includes('此版本另可提供 dependency_files'));
  await page.setViewportSize({width:800,height:900});
  check('narrow_layout',await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));
  check('no_execution_posts',posts.length===0);check('no_page_errors',errors.length===0);
  await fs.writeFile(path.join(out,'browser-result.json'),JSON.stringify({passed:true,checks,errors,posts},null,2));
}catch(error){
  await fs.writeFile(path.join(out,'browser-result.json'),JSON.stringify({passed:false,checks,errors,posts,error:String(error)},null,2));process.exitCode=1;
}finally{if(browser)await browser.close();}
