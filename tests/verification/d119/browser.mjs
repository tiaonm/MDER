// D119 I2纯核页面：只点击准备/资料预检；不运行引擎、目标、AI或正式发布。
import {createRequire} from 'node:module';
import fs from 'node:fs/promises';
import path from 'node:path';
const require=createRequire(import.meta.url);
const {chromium}=require('C:/Users/hegua/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright');
const out=path.resolve(process.argv[2]),target=JSON.parse(await fs.readFile(path.join(out,'browser-target.json'),'utf8'));
let browser;const checks=[],posts=[],errors=[];
function check(name,okay){checks.push({name,ok:!!okay});if(!okay)throw Error(name);}
try{
  browser=await chromium.launch({channel:'msedge',headless:true,args:['--disable-background-networking']});
  const page=await browser.newPage({viewport:{width:1440,height:1000}});
  page.on('pageerror',e=>errors.push(e.message));
  page.on('request',r=>{if(r.method()==='POST')posts.push(r.url());});
  await page.goto(target.origin+'/security',{waitUntil:'networkidle',timeout:60000});
  await page.getByRole('button').filter({hasText:target.project_name}).click();
  const panel=page.getByRole('region',{name:'自研引擎平台接入',exact:true});
  await panel.waitFor({timeout:60000});
  await panel.getByLabel('引擎接入运行版本').waitFor({timeout:60000});
  check('real_engine_bridge_visible',(await panel.innerText()).includes('版本、问题证据与经验回流'));
  check('e_increment_not_native_pass',(await panel.innerText()).includes('原生验收待完成'));
  check('reading_does_not_dispatch',posts.length===0);
  await panel.getByLabel('引擎接入运行版本').selectOption(target.task_id);
  await panel.getByRole('button',{name:'定位本条静态证据'}).first().waitFor({timeout:60000});
  await panel.getByRole('button',{name:'定位本条静态证据'}).first().click();
  const evidence=panel.getByRole('article',{name:'当前候选证据'});
  await evidence.waitFor({timeout:60000});
  check('actual_candidate_evidence',(await evidence.innerText()).includes('原始结果SHA256'));
  check('source_fragment_displayed',await evidence.locator('pre').count()>=1);
  check('candidate_read_still_no_post',posts.length===0);
  await panel.getByLabel('引擎评价资料JSON').setInputFiles(target.dataset_path);
  const preflight=panel.getByRole('button',{name:'预检评价资料（不运行引擎）'});
  await preflight.waitFor();await preflight.click();
  await panel.getByText('资料结构预检回执：10份文件、13个登记案例。').waitFor({timeout:60000});
  check('reference_preflight_not_formal',(await panel.innerText()).includes('不具正式发布资格'));
  check('only_explicit_preflight_post',posts.length===1&&posts[0].endsWith('/evaluation-preview'));
  await panel.getByLabel('我确认仅准备当前来源与版本的材料，不运行检查').check();
  await panel.getByRole('button',{name:'仅准备接入材料',exact:true}).click();
  await panel.getByRole('button',{name:'下载本次准备回执'}).waitFor({timeout:60000});
  check('explicit_prepare_only',posts.length===2&&posts[1].endsWith('/prepare'));
  check('no_execution_post',posts.every(url=>url.endsWith('/prepare')||url.endsWith('/evaluation-preview')));
  // 界面将内部枚举翻译为明确中文；核用户可见来源，不要求把内部枚举原样暴露。
  const kernel=panel.getByRole('region',{name:'E纯核经验草稿',exact:true});
  await kernel.getByLabel('纯核草稿经验版本').selectOption(target.experience_version);
  await kernel.getByLabel('纯核草稿机制').selectOption('sql-query-structure');
  await kernel.getByRole('checkbox').check();
  await kernel.getByRole('button',{name:'生成引擎草稿（不执行）'}).click();
  // 原始枚举已由真实HTTP主组核对；页面按产品约定显示中文分类和原因。
  await kernel.getByRole('heading',{name:'需人工实现或映射审核',exact:true}).waitFor({timeout:60000});
  check('real_private_kernel_manual_visible',(await kernel.innerText()).includes('当前源码经验尚无获准的机制映射'));
  check('kernel_post_not_run_or_publish',posts.length===3&&posts[2].endsWith('/kernel-drafts'));
  check('experience_provenance_visible',(await panel.innerText()).includes('委托源码复核'));
  await panel.scrollIntoViewIfNeeded();await page.screenshot({path:path.join(out,'engine-platform.png'),fullPage:false});
  await page.setViewportSize({width:800,height:900});
  check('narrow_no_horizontal_overflow',await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));
  check('no_browser_exception',errors.length===0);
  await fs.writeFile(path.join(out,'browser-result.json'),JSON.stringify({ok:true,checks,posts,errors},null,2));
}catch(e){await fs.writeFile(path.join(out,'browser-result.json'),JSON.stringify({ok:false,checks,posts,errors,error:String(e)},null,2));process.exitCode=1;}
finally{if(browser)await browser.close();}
