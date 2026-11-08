// 用真实同源页面对照两项目的已完成任务；不点击任何执行、AI或规则发布入口。
import {createRequire} from 'node:module';
import fs from 'node:fs/promises';
import path from 'node:path';
const require=createRequire(import.meta.url);
const {chromium}=require('C:/Users/hegua/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright');
const out=path.resolve(process.argv[2]),target=JSON.parse(await fs.readFile(path.join(out,'browser-target.json'),'utf8'));
const checks=[],posts=[],errors=[];let browser,passed=false;
const layoutOnly=process.argv.includes('--layout-only');
function check(name,okay){checks.push({name,ok:Boolean(okay)});if(!okay)throw Error(name);}
try{
  browser=await chromium.launch({channel:'msedge',headless:true,args:['--disable-background-networking']});
  const page=await browser.newPage({viewport:{width:1440,height:1000}});
  page.on('pageerror',error=>errors.push(error.message));
  page.on('request',request=>{if(request.method()==='POST')posts.push(new URL(request.url()).pathname);});
  for(const group of target.groups){
    await page.setViewportSize({width:1440,height:1000});
    const before=posts.length;
    await page.goto(target.origin+'/security',{waitUntil:'networkidle',timeout:60000});
    await page.getByRole('button').filter({hasText:group.project_name}).click();
    const panel=page.getByRole('region',{name:'自研引擎平台接入',exact:true});
    const select=panel.getByLabel('引擎接入运行版本');await select.waitFor({timeout:60000});
    await select.selectOption(group.task_id);
    await panel.getByRole('button',{name:'定位本条静态证据'}).first().waitFor({timeout:60000});
    if(layoutOnly){
      await page.setViewportSize({width:390,height:844});await page.waitForTimeout(300);
      const overflow=await page.evaluate(()=>({viewport:innerWidth,width:document.documentElement.scrollWidth,
        elements:[...document.querySelectorAll('body *')].filter(e=>{
          if(e.getBoundingClientRect().right<=innerWidth+1)return false;
          for(let p=e.parentElement;p;p=p.parentElement){
            if(p.tagName==='HTML'||p.tagName==='BODY')continue;
            if(['auto','scroll','hidden','clip'].includes(getComputedStyle(p).overflowX)&&p.getBoundingClientRect().right<=innerWidth+1)return false;
          }return true;
        }).map(e=>({tag:e.tagName,cls:e.className,parent:e.parentElement?.className,left:e.getBoundingClientRect().left,
          right:e.getBoundingClientRect().right,width:e.getBoundingClientRect().width,text:e.textContent.slice(0,90)})).slice(0,40)}));
      await fs.writeFile(path.join(out,group.name.toLowerCase()+'-overflow.json'),JSON.stringify(overflow,null,2));
      const textOverflow=await page.evaluate(()=>[...document.querySelectorAll('body *')]
        .filter(e=>e.scrollWidth>e.clientWidth+1&&getComputedStyle(e).overflowX==='visible'&&!e.closest('table'))
        .map(e=>({tag:e.tagName,cls:e.className,scroll:e.scrollWidth,client:e.clientWidth,white:getComputedStyle(e).whiteSpace,
          text:e.textContent.slice(0,110)})).slice(-30));
      await fs.writeFile(path.join(out,group.name.toLowerCase()+'-text-overflow.json'),JSON.stringify(textOverflow,null,2));
      await page.screenshot({path:path.join(out,group.name.toLowerCase()+'-narrow.png'),fullPage:true});
      continue;
    }
    const section=panel.getByRole('region',{name:'已完成任务效果对照',exact:true});
    const action=section.getByRole('button',{name:'保存本次真实任务对照',exact:true});
    check(group.name+'_GET_no_POST',posts.length===before);
    check(group.name+'_no_material_cannot_submit',await action.isDisabled());
    await panel.getByLabel('引擎评价资料JSON').setInputFiles(group.dataset_path);
    check(group.name+'_file_only_no_POST',posts.length===before);
    check(group.name+'_requires_confirmation',await action.isDisabled());
    await section.getByRole('checkbox').check();
    await action.click();
    const record=section.getByRole('article',{name:'当前任务逐例效果结果',exact:true});
    await record.waitFor({timeout:60000});
    check(group.name+'_real_record_shown',(await record.innerText()).includes(group.task_id));
    check(group.name+'_unknown_not_clean',(await record.innerText()).includes('处理或依据不足，未知：'+group.expected_cases));
    check(group.name+'_no_false_independent_metric',(await record.innerText()).includes('无独立准确率结论'));
    check(group.name+'_actual_result_pointers',await record.locator('code').filter({hasText:'/observations/'}).count()>=1);
    const href=await record.getByRole('link',{name:'下载这份准确任务对照原件'}).getAttribute('href');
    const response=await page.request.get(target.origin+href);check(group.name+'_exact_download_available',response.ok());
    await page.screenshot({path:path.join(out,group.name.toLowerCase()+'-evaluation.png'),fullPage:true});
    // 更换文件立即清旧结果并撤销确认，不能沿用上个文件成绩。
    await panel.getByLabel('引擎评价资料JSON').setInputFiles([]);
    await record.waitFor({state:'detached',timeout:10000});
    check(group.name+'_changed_material_hides_old_result',await action.isDisabled());
  }
  check('only_explicit_evaluation_POSTs',posts.length===(layoutOnly?0:2)&&posts.every(p=>p.endsWith('/engine-integration/evaluations')));
  check('no_browser_exceptions',errors.length===0);
  await page.setViewportSize({width:390,height:844});
  if(!layoutOnly)check('narrow_page_no_overflow',await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
  passed=true;
}catch(error){errors.push({name:error.name,message:error.message,stack:error.stack});}
finally{
  if(browser)await browser.close();
  await fs.writeFile(path.join(out,'browser-result.json'),JSON.stringify({passed,checks,posts,errors},null,2)+'\n');
}
process.exitCode=passed?0:1;
