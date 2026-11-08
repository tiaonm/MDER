// 只展示真实留存的草稿/评估/试用；本轮不代替用户点击发布按钮。
import {createRequire} from 'node:module';
import fs from 'node:fs/promises';
import path from 'node:path';
const require=createRequire(import.meta.url);
const {chromium}=require('C:/Users/hegua/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright');
const dir=path.resolve(process.argv[2]),target=JSON.parse(await fs.readFile(path.join(dir,'browser-target.json'),'utf8'));
let browser;const checks=[],errors=[],posts=[];
function check(name,ok){checks.push({name,ok:!!ok});if(!ok)throw Error(name);}
try{
  browser=await chromium.launch({channel:'msedge',headless:true,args:['--disable-background-networking']});
  const page=await browser.newPage({viewport:{width:1440,height:1000}});
  page.on('pageerror',e=>errors.push(e.message));page.on('request',r=>{if(r.method()==='POST')posts.push(r.url());});
  await page.goto(target.origin+'/security',{waitUntil:'networkidle',timeout:60000});
  await page.getByRole('button').filter({hasText:target.project_name}).click();
  const rules=page.getByRole('region',{name:'经验转规则与发布'});await rules.waitFor({timeout:60000});
  await rules.getByRole('combobox',{name:'规则草稿'}).selectOption(target.draft_id);
  check('draft_selection_visible',(await rules.innerText()).includes(target.draft_id));
  check('evaluation_shows_internal_boundary',(await rules.innerText()).includes('外部'));
  check('formal_publication_disabled',await rules.getByRole('button',{name:'正式发布尚未开放：等待外部独立评估'}).isDisabled());
  check('experimental_publication_unconfirmed',await rules.getByRole('button',{name:'确认发布到实验通道'}).isDisabled());
  check('actual_trial_candidates_visible',await rules.locator('.rule-run figure').count()>0);
  check('source_location_visible',(await rules.innerText()).includes('introduction/apis.py'));
  check('no_model_or_publication_posts',posts.length===0);
  await rules.scrollIntoViewIfNeeded();await page.screenshot({path:path.join(dir,'rule-workbench.png'),fullPage:false});
  await page.setViewportSize({width:800,height:900});
  check('narrow_viewport_no_overflow',await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));
  check('no_page_errors',errors.length===0);
  await fs.writeFile(path.join(dir,'browser-result.json'),JSON.stringify({ok:true,checks,errors,posts},null,2));
}catch(e){await fs.writeFile(path.join(dir,'browser-result.json'),JSON.stringify({ok:false,checks,errors,posts,error:String(e)},null,2));process.exitCode=1;}
finally{if(browser)await browser.close();}
