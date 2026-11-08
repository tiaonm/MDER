import {createRequire}from'node:module';
import fs from'node:fs/promises';
import path from'node:path';
const require=createRequire(import.meta.url);
const{chromium}=require('C:/Users/hegua/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright');
const dir=path.resolve(process.argv[2]),target=JSON.parse(await fs.readFile(path.join(dir,'browser-target.json'),'utf8'));
const checks=[],errors=[],releases=[];let browser;
const check=(name,ok,detail=null)=>{checks.push({name,ok:!!ok,detail});if(!ok)throw new Error(name+': '+JSON.stringify(detail));};
try{
 browser=await chromium.launch({channel:'msedge',headless:true,args:['--disable-background-networking']});
 const page=await browser.newPage({viewport:{width:1440,height:1000}});
 page.on('pageerror',e=>errors.push({message:e.message,stack:e.stack}));
 await page.goto(target.origin+'/security',{waitUntil:'networkidle',timeout:60000});
 await page.getByRole('button').filter({hasText:target.project_name}).click();
 const panel=page.getByRole('region',{name:'项目地图与分析计划'}),nav=panel.getByRole('navigation',{name:'项目分析分区'});
 const rows=panel.locator('.project-analysis-rows');
 const shown=async(section,p=0)=>panel.locator('.project-analysis-rows[data-section="'+section+'"][data-page="'+p+'"][data-task="'+target.new_task+'"]').waitFor({timeout:30000});
 const tab=async(title,section)=>{await nav.getByRole('button',{name:new RegExp('^'+title)}).click();await shown(section);};
 const tasks=async()=>{const r=await page.request.get(target.origin+'/api/security/v1/tasks');return(await r.json()).items.map(r=>r.id).sort();};
 const before=await tasks();
 await shown('plans');check('plan_reasons_and_basis',(await panel.innerText()).includes('预期依据'));
 for(const[title,section]of[['文件地图','files'],['入口与符号','functions'],['模块导入','imports'],['调用与跨文件关系','calls'],['覆盖缺口','gaps'],['AI上下文准备','contexts']]){
   await tab(title,section);check('render_'+section,await rows.locator('article').count()>0);
 }
 const api=target.origin+'/api/security/v1/projects/'+target.snapshot_id+'/analysis/'+target.new_task;
 async function hold(url){
   let announce,release,finish,routeError,consumed=false;
   const captured=new Promise(r=>{announce=r;}),gate=new Promise(r=>{release=r;}),done=new Promise(r=>{finish=r;});releases.push(release);
   const handler=async route=>{
     if(consumed){await route.continue();return;}consumed=true;
     try{const response=await route.fetch();announce();await gate;await route.fulfill({response});}
     catch(e){routeError=e;announce();}
     finally{finish();}
   };
   await page.route(url,handler);
   return{captured,release,remove:async()=>{await done;await page.unroute(url,handler);if(routeError)throw routeError;}};
 }
 async function captured(promise){
   let timer;try{await Promise.race([promise,new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error('real response not intercepted')),30000);})]);}finally{clearTimeout(timer);}
 }
 // Hold ACTUAL server replies; no synthetic facts or new task registrations.
 await tab('入口与符号','functions');
 const imports=await hold(api+'/imports/0');
 await nav.getByRole('button',{name:/^模块导入/}).click();await captured(imports.captured);
 check('no_old_function_rows_while_imports_pending',await rows.count()===0&&await panel.getByRole('status').count()>0);
 await tab('调用与跨文件关系','calls');imports.release();await imports.remove();
 check('late_imports_cannot_replace_calls',await rows.getAttribute('data-section')==='calls');
 const next=await hold(api+'/calls/1');
 await panel.getByRole('button',{name:'下一页',exact:true}).click();await captured(next.captured);
 check('no_old_page_rows_while_next_page_pending',await rows.count()===0);
 next.release();await shown('calls',1);await next.remove();check('actual_page_one',await rows.getAttribute('data-page')==='1');
 await panel.getByRole('button',{name:'上一页',exact:true}).click();await shown('calls');
 const oldSource=await hold(api+'/source/*');
 await panel.getByRole('button',{name:/^定位 /}).first().click();await captured(oldSource.captured);
 await tab('覆盖缺口','gaps');oldSource.release();await oldSource.remove();
 check('late_source_from_previous_tab_hidden',await panel.locator('.project-source').count()===0);
 await tab('调用与跨文件关系','calls');
 await panel.getByRole('button',{name:/^定位 /}).first().click();
 await panel.getByRole('heading',{name:'核对源码引用'}).waitFor({timeout:30000});
 check('precise_source_and_hash_visible',(await panel.locator('.project-source').innerText()).includes('来源SHA256'));
 await tab('AI上下文准备','contexts');
 await panel.locator('.project-analysis-rows details summary').first().click();
 check('context_is_local_and_untrusted',(await panel.innerText()).includes('不会自动发给AI')&&(await panel.innerText()).includes('不可信'));
 check('selected_retained_map_is_bound',await panel.getByRole('combobox',{name:'保留版本'}).inputValue()===target.new_task);
 await panel.scrollIntoViewIfNeeded();await page.screenshot({path:path.join(dir,'project-context.png'),fullPage:false,animations:'disabled'});
 await fs.writeFile(path.join(dir,'project-map.txt'),await panel.innerText());
 const exported=await page.request.get(api+'/download'),document=await exported.json();
 check('export_keeps_snapshot_and_no_dispatch',document.snapshot_id===target.snapshot_id&&document.model_calls===0&&document.dispatch_allowed===false);
 await panel.getByRole('button',{name:'刷新地图'}).click();await shown('contexts');
 check('refresh_does_not_change_run',await rows.getAttribute('data-task')===target.new_task);
 await page.getByRole('combobox',{name:'引擎',exact:true}).selectOption('native-sast');
 await page.getByRole('combobox',{name:'原运行',exact:true}).selectOption(target.old_task);
 await page.getByRole('button',{name:'应用筛选'}).click();
 await page.getByRole('button',{name:'定位证据与历史'}).first().click();
 await page.locator('.finding-source').first().waitFor({timeout:30000});
 check('actual_legacy_result_still_readable',true);
 await page.setViewportSize({width:800,height:900});await panel.scrollIntoViewIfNeeded();
 check('narrow_viewport_does_not_overflow',await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2),
   await page.evaluate(()=>({scroll:document.documentElement.scrollWidth,width:innerWidth})));
 check('no_navigation_task_dispatch',JSON.stringify(before)===JSON.stringify(await tasks()));
 check('no_page_errors',errors.length===0,errors);
 await fs.writeFile(path.join(dir,'browser-result.json'),JSON.stringify({ok:true,checks,errors,uses_actual_retained_results:true,new_native_runs:0},null,2));
}catch(e){
 await fs.writeFile(path.join(dir,'browser-result.json'),JSON.stringify({ok:false,checks,error:String(e),errors},null,2));process.exitCode=1;
}finally{for(const release of releases)release();if(browser)await browser.close();}
