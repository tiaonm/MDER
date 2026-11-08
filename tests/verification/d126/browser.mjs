// I3真实项目页面验收：只选版本、读准确任务/证据，不点击运行、AI或发布。
import {createRequire} from 'node:module';
import fs from 'node:fs/promises';
import path from 'node:path';
const require=createRequire(import.meta.url);
const {chromium}=require('C:/Users/hegua/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright');
const out=path.resolve(process.argv[2]),target=JSON.parse(await fs.readFile(path.join(out,'browser-target.json'),'utf8'));
const checks=[],posts=[],errors=[];let browser;
function check(name,okay){checks.push({name,ok:Boolean(okay)});if(!okay)throw Error(name);}
try{
  browser=await chromium.launch({channel:'msedge',headless:true,args:['--disable-background-networking']});
  const page=await browser.newPage({viewport:{width:1440,height:1000}});
  page.on('pageerror',error=>errors.push(error.message));
  page.on('request',request=>{if(request.method()==='POST')posts.push(new URL(request.url()).pathname);});
  for(const row of target.rows){
    const suffix=row.snapshot_id;
    await page.goto(target.origin+'/security',{waitUntil:'domcontentloaded',timeout:60000});
    await page.getByRole('button').filter({hasText:row.project_name}).click();
    const panel=page.getByRole('region',{name:'原生源码风险分析',exact:true});
    const select=panel.getByLabel('原生引擎版本');await select.waitFor({timeout:60000});
    await select.locator('option[value='+JSON.stringify(target.revision)+']').waitFor({state:'attached',timeout:60000});
    check('default_D112_not_switched_'+suffix,await select.inputValue()==='');
    check('compatibility_profile_not_user_choice_'+suffix,await select.locator('option[value$="-compat"]').count()===0);
    const oldSelection=page.waitForResponse(response=>response.request().method()==='POST'&&new URL(response.url()).pathname.endsWith('/native-selection'));
    await select.selectOption('e0007-i2');
    const oldResponse=await oldSelection,oldReady=await oldResponse.json();
    check('I2_keeps_original_workspace_boundary_'+suffix,oldResponse.ok()&&oldReady.ready===false&&
      oldReady.tool.rule_pack==='e-development-mechanisms/0.1.0-rc1'&&
      Array.isArray(oldReady.tool.engineering_workspaces)&&!oldReady.tool.engineering_workspaces.includes(target.workspace));
    await select.selectOption(target.revision);
    await panel.getByText(/e-development-mechanisms\/0.2.0-rc1/).first().waitFor({timeout:60000});
    const text=await panel.innerText();
    check('I3_exact_package_visible_'+suffix,text.includes('46条记录')&&text.includes('native-i3-adapter/0.1.0-rc1'));
    check('I3_strict_source_and_gap_notice_'+suffix,text.includes('I3要求有依据的框架入口角色')&&text.includes('动态或未建模关系继续保留缺口'));
    check('I3_explicit_confirmation_still_required_'+suffix,await panel.getByRole('button',{name:'按I3候选生成地图、计划并分析',exact:true}).isDisabled());
    const bridge=page.getByRole('region',{name:'自研引擎平台接入',exact:true});
    await bridge.getByLabel('引擎接入运行版本').selectOption(row.task_id);
    await bridge.getByText(row.task_id,{exact:true}).first().waitFor({timeout:60000});
    check('exact_completed_I3_result_identity_'+suffix,(await bridge.innerText()).includes(row.result_sha256));
    const map=page.getByRole('region',{name:'项目地图与分析计划',exact:true});
    await map.getByText(/e-development-mechanisms\/0.2.0-rc1/).first().waitFor({timeout:60000});
    check('real_map_coverage_visible_'+suffix,(await map.innerText()).includes('覆盖缺口'));
    if(row.candidate_count>0){
      const locate=bridge.getByRole('button',{name:'定位本条静态证据'}).first();
      await locate.waitFor({timeout:60000});await locate.click();
      const evidence=bridge.getByRole('article',{name:'当前候选证据'});await evidence.waitFor({timeout:60000});
      check('actual_static_evidence_'+suffix,(await evidence.innerText()).includes(row.result_sha256));
      check('actual_bound_source_fragment_'+suffix,await evidence.locator('pre').count()>0);
    }else{
      check('zero_candidate_not_safety_statement_'+suffix,(await bridge.innerText()).includes('不据此宣布安全'));
    }
    await bridge.scrollIntoViewIfNeeded();
    await page.screenshot({path:path.join(out,suffix+'-I3.png'),fullPage:false});
  }
  check('only_explicit_version_selection_posts',posts.length===target.rows.length*2&&posts.every(p=>p.endsWith('/native-selection')));
  check('no_new_task_AI_or_rule_publication',!posts.some(p=>p.endsWith('/tasks')||p.includes('/ai/')||p.includes('/release')));
  await page.setViewportSize({width:390,height:844});
  check('narrow_no_global_overflow',await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
  check('no_browser_exceptions',errors.length===0);
  await fs.writeFile(path.join(out,'browser-result.json'),JSON.stringify({ok:true,checks,posts,errors},null,2)+'\n');
}catch(error){
  await fs.writeFile(path.join(out,'browser-result.json'),JSON.stringify({ok:false,checks,posts,errors,
    error:{name:error.name,message:error.message,stack:error.stack}},null,2)+'\n');process.exitCode=1;
}finally{if(browser)await browser.close();}
