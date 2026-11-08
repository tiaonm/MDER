// 真实页面只选版本和定位已完成任务证据；不点击运行、不调用目标或AI。
import {createRequire} from 'node:module';
import fs from 'node:fs/promises';
import path from 'node:path';
const require=createRequire(import.meta.url);
const {chromium}=require('C:/Users/hegua/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright');
const out=path.resolve(process.argv[2]);
const target=JSON.parse(await fs.readFile(path.join(out,'browser-target.json'),'utf8'));
let browser;const checks=[],posts=[],errors=[];
function check(name,ok){checks.push({name,ok:!!ok});if(!ok)throw Error(name);}
try{
  browser=await chromium.launch({channel:'msedge',headless:true,args:['--disable-background-networking']});
  const page=await browser.newPage({viewport:{width:1440,height:1000}});
  page.on('pageerror',e=>errors.push(e.message));
  page.on('request',r=>{if(r.method()==='POST')posts.push(r.url());});
  for(const row of target.rows){
    await page.goto(target.origin+'/security',{waitUntil:'networkidle',timeout:60000});
    await page.getByRole('button').filter({hasText:row.project_name}).click();
    const panel=page.getByRole('region',{name:'原生源码风险分析',exact:true});
    await panel.getByLabel('原生引擎版本').waitFor({timeout:60000});
    await panel.getByRole('option',{name:'I2 三机制开发包（工程候选）',exact:true}).waitFor({state:'attached',timeout:60000});
    check('default_version_'+row.case_id,await panel.getByLabel('原生引擎版本').inputValue()==='');
    await panel.getByLabel('原生引擎版本').selectOption('e0007-i2');
    await panel.getByText(/e-development-mechanisms\/0.1.0-rc1/).waitFor({timeout:60000});
    check('new_package_visible_'+row.case_id,(await panel.innerText()).includes('17条记录'));
    check('explicit_confirmation_required_'+row.case_id,await panel.getByRole('button',{name:'按I2候选生成地图、计划并分析',exact:true}).isDisabled());
    if(target.preflight_only){
      // 没有实际原生结果就不找候选，更不能用界面就绪冒充证据通过。
      await panel.scrollIntoViewIfNeeded();
      await page.screenshot({path:path.join(out,row.case_id+'-preflight.png'),fullPage:false});
      continue;
    }
    const bridge=page.getByRole('region',{name:'自研引擎平台接入',exact:true});
    await bridge.getByLabel('引擎接入运行版本').selectOption(row.task_id);
    await bridge.getByRole('button',{name:'定位本条静态证据'}).first().waitFor({timeout:60000});
    await bridge.getByRole('button',{name:'定位本条静态证据'}).first().click();
    const evidence=bridge.getByRole('article',{name:'当前候选证据'});
    await evidence.waitFor({timeout:60000});
    check('exact_static_evidence_'+row.case_id,(await evidence.innerText()).includes('原始结果SHA256'));
    check('actual_source_fragment_'+row.case_id,await evidence.locator('pre').count()>0);
    await bridge.scrollIntoViewIfNeeded();
    await page.screenshot({path:path.join(out,row.case_id+'.png'),fullPage:false});
  }
  check('only_explicit_selection_posts',posts.length===2&&posts.every(url=>url.endsWith('/native-selection')));
  check('no_new_task_AI_or_publish',!posts.some(url=>url.endsWith('/tasks')||url.includes('/ai/')||url.includes('/releases')));
  await page.setViewportSize({width:800,height:900});
  check('narrow_no_overflow',await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));
  check('no_browser_exception',errors.length===0);
  await fs.writeFile(path.join(out,'browser-result.json'),JSON.stringify({ok:true,checks,posts,errors},null,2));
}catch(e){await fs.writeFile(path.join(out,'browser-result.json'),JSON.stringify({ok:false,checks,posts,errors,error:String(e)},null,2));process.exitCode=1;}
finally{if(browser)await browser.close();}
