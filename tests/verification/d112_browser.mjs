import {createRequire} from 'node:module';
import fs from 'node:fs/promises';
import path from 'node:path';
const require=createRequire(import.meta.url);
const {chromium}=require('C:/Users/hegua/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright');
const dir=path.resolve(process.argv[2]),target=JSON.parse(await fs.readFile(path.join(dir,'browser-target.json'),'utf8'));
const checks=[],errors=[];let browser;
try{
 browser=await chromium.launch({channel:'msedge',headless:true,args:['--disable-background-networking']});
 const page=await browser.newPage({viewport:{width:1440,height:1000}});
 page.on('pageerror',e=>errors.push(e.message));
 await page.goto(target.origin+'/security',{waitUntil:'networkidle',timeout:60000});
 await page.getByRole('button').filter({hasText:target.project_name}).click();
 const panel=page.getByRole('region',{name:'项目地图与分析计划'});
 await panel.getByRole('navigation',{name:'项目分析分区'}).waitFor({timeout:30000});
 const before=await page.request.get(target.origin+'/api/security/v1/tasks');const beforeIDs=(await before.json()).items.map(r=>r.id).sort();
 const nav=panel.getByRole('navigation',{name:'项目分析分区'});
 await panel.getByRole('heading',{name:/SQL查询/}).first().waitFor();
 checks.push({name:'source_based_plan_with_reasons',ok:(await panel.innerText()).includes('预期依据')&&(await panel.innerText()).includes('单位')});
 for(const label of ['文件地图','入口与符号','模块导入','调用与跨文件关系','覆盖缺口','AI上下文准备']){
   await nav.getByRole('button',{name:new RegExp('^'+label)}).click();
   await panel.locator('.project-analysis-rows article').first().waitFor({timeout:30000});
   checks.push({name:'view_'+label,ok:await panel.locator('.project-analysis-rows article').count()>0});
   if(label==='调用与跨文件关系'){
     await panel.getByRole('button',{name:/^定位 /}).first().click();
     await panel.getByRole('heading',{name:'核对源码引用'}).waitFor();
     checks.push({name:'precise_source_navigation',ok:(await panel.locator('.project-source').innerText()).includes('未外发')});
   }
   if(label==='AI上下文准备'){
     await panel.locator('.project-analysis-rows details summary').first().click();
     checks.push({name:'local_context_confirmation',ok:(await panel.innerText()).includes('不会自动发给AI')&&(await panel.innerText()).includes('不可信')});
   }
 }
 await panel.scrollIntoViewIfNeeded();
 await fs.writeFile(path.join(dir,'project-map.txt'),await panel.innerText());
 await page.screenshot({path:path.join(dir,'project-context.png'),fullPage:false,animations:'disabled'});
 const d=await page.request.get(target.origin+'/api/security/v1/projects/'+target.snapshot_id+'/analysis/'+target.new_task+'/download');
 const doc=await d.json();checks.push({name:'export_is_local_bound_context',ok:doc.dispatch_allowed===false&&doc.model_calls===0&&doc.snapshot_id===target.snapshot_id});
 const after=await page.request.get(target.origin+'/api/security/v1/tasks');
 checks.push({name:'navigation_never_dispatches',ok:JSON.stringify(beforeIDs)===JSON.stringify((await after.json()).items.map(r=>r.id).sort())});
 await page.getByRole('combobox',{name:'引擎',exact:true}).selectOption('native-sast');
 await page.getByRole('combobox',{name:'原运行',exact:true}).selectOption(target.old_task);
 await page.getByRole('button',{name:'应用筛选'}).click();
 await page.getByRole('button',{name:'定位证据与历史'}).first().click();
 await page.locator('.finding-source').first().waitFor({timeout:30000});
 checks.push({name:'old_results_source_still_visible',ok:true});
 await page.setViewportSize({width:800,height:900});
 await panel.scrollIntoViewIfNeeded();
 checks.push({name:'no_narrow_viewport_horizontal_overflow',ok:await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2)});
 checks.push({name:'no_page_errors',ok:errors.length===0,errors});
 await fs.writeFile(path.join(dir,'browser-result.json'),JSON.stringify({ok:checks.every(r=>r.ok),checks},null,2));
 if(!checks.every(r=>r.ok))process.exitCode=1;
}catch(e){await fs.writeFile(path.join(dir,'browser-result.json'),JSON.stringify({ok:false,checks,error:String(e),errors},null,2));process.exitCode=1;}
finally{if(browser)await browser.close();}
