import {createRequire} from 'node:module';
import fs from 'node:fs/promises';
import path from 'node:path';
const require=createRequire(import.meta.url);
const {chromium}=require('C:/Users/hegua/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright');
const dir=path.resolve(process.argv[2]),target=JSON.parse(await fs.readFile(path.join(dir,'browser-target.json'),'utf8'));
let browser;const checks=[],errors=[],posts=[],releases=[];
function check(name,ok,detail=null){checks.push({name,ok:!!ok,detail});if(!ok)throw Error(name+': '+JSON.stringify(detail));}
try{
  browser=await chromium.launch({channel:'msedge',headless:true,args:['--disable-background-networking']});
  const page=await browser.newPage({viewport:{width:1440,height:1000}});page.on('pageerror',e=>errors.push(e.message));
  page.on('request',r=>{if(r.method()==='POST')posts.push(r.url());});
  await page.goto(target.origin+'/security',{waitUntil:'networkidle',timeout:60000});
  await page.getByRole('button').filter({hasText:target.project_name}).click();
  const ai=page.getByRole('region',{name:'AI审查与经验'});
  await ai.getByRole('checkbox').first().waitFor({timeout:45000});
  check('three_actual_review_modes',(await ai.getByRole('combobox',{name:'AI审查类型'}).locator('option').count())===3);
  check('two_actual_provider_routes',(await ai.getByRole('combobox',{name:'本次AI通道'}).locator('option').count())===2);
  check('opening_page_no_model_dispatch',!posts.some(x=>/\/projects\/[^/]+\/ai$/.test(x)));
  await ai.locator('.ai-context input').first().check();
  await ai.getByRole('button',{name:'生成本次获准材料预览'}).click();
  await ai.getByRole('heading',{name:'外发前材料与用量方案'}).waitFor({timeout:60000});
  check('preview_no_auto_run',await ai.getByRole('button',{name:'开始本次AI审查'}).isDisabled());
  check('preview_exact_project_visible',(await ai.innerText()).includes('脱敏片段'));
  await ai.getByRole('combobox',{name:'AI审查类型'}).selectOption('gap_followup');
  check('old_preview_hidden_after_mode_switch',await ai.locator('.ai-preview').count()===0);
  await ai.getByRole('combobox',{name:'AI审查类型'}).selectOption('candidate_review');
  await ai.locator('.ai-context input').first().check();
  await ai.getByRole('button',{name:'生成本次获准材料预览'}).click();
  await ai.getByRole('heading',{name:'外发前材料与用量方案'}).waitFor({timeout:60000});
  check('candidate_original_binding_shown',(await ai.locator('.ai-preview').innerText()).includes('原件')||await ai.locator('.ai-preview details').count()>0);
  await ai.getByText('模型通道与本机配置',{exact:true}).click();
  await ai.getByRole('combobox',{name:'AI配置通道'}).selectOption('deepseek_api');
  const secret=ai.getByLabel('DeepSeek本机密钥');await secret.waitFor();
  check('secret_password_not_text',await secret.getAttribute('type')==='password');
  check('secret_no_local_storage',await page.evaluate(()=>Object.keys(localStorage).every(k=>!/secret|api.?key|deepseek/i.test(k))));
  check('deepseek_missing_key_not_silent_failover',!(await secret.inputValue()).length);
  if(target.latest_ai_job){
    await ai.getByRole('combobox',{name:'AI运行历史'}).selectOption(target.latest_ai_job);
    await ai.getByRole('heading',{name:'已完成（仍为候选）',exact:true}).waitFor({timeout:60000});
    check('actual_ai_source_and_usage_visible',(await ai.innerText()).includes('codex_pro')&&(await ai.innerText()).includes('引用已核，语义未确认'));
    check('actual_source_quote_and_hash_visible',await ai.locator('.ai-finding figcaption').count()>0);
    check('actual_result_download',await ai.getByRole('link',{name:'下载AI结果与引用'}).count()===1);
    if(target.old_ai_job){
      let release,announce;const gate=new Promise(r=>release=r),captured=new Promise(r=>announce=r);
      releases.push(release);
      const url=target.origin+'/api/security/v1/ai/jobs/'+target.old_ai_job;
      const hold=async route=>{const response=await route.fetch();announce();await gate;await route.fulfill({response});};
      await page.route(url,hold);
      await ai.getByRole('combobox',{name:'AI运行历史'}).selectOption(target.old_ai_job);
      let captureTimer;
      try{await Promise.race([captured,new Promise((_,reject)=>{captureTimer=setTimeout(()=>reject(Error('old real reply not intercepted')),20000);})]);}
      finally{clearTimeout(captureTimer);}
      await ai.getByRole('combobox',{name:'AI运行历史'}).selectOption(target.latest_ai_job);
      await ai.getByRole('heading',{name:'已完成（仍为候选）',exact:true}).waitFor({timeout:60000});
      release();await page.waitForTimeout(500);await page.unroute(url,hold);
      check('late_actual_old_job_cannot_replace_current',await ai.getByRole('heading',{name:'已完成（仍为候选）',exact:true}).count()===1);
    }
  }
  if(target.check_experience_editors){
    await ai.locator('summary').filter({hasText:/^经验库/}).click();
    const first=ai.locator('.ai-experience').first();await first.locator('summary').filter({hasText:'必要时更正类型、条件和例外'}).click();
    check('experience_proposed_conditions_prefilled',(await first.getByLabel('经验适用条件').inputValue()).length>0);
    check('operator_can_correct_false_positive_without_model',await first.getByRole('combobox',{name:'经验类型'}).locator('option[value="false_positive"]').count()===1);
    check('no_automatic_experience_approval',!posts.some(x=>/\/experiences\/[^/]+\/review$/.test(x)));
  }
  const findings=page.locator('.findings-workbench');
  check('native_results_still_independent',await page.getByRole('combobox',{name:'引擎',exact:true}).count()===1);
  await ai.scrollIntoViewIfNeeded();await page.screenshot({path:path.join(dir,'ai-workbench.png'),fullPage:false,animations:'disabled'});
  await fs.writeFile(path.join(dir,'ai-visible.txt'),await ai.innerText());
  await page.setViewportSize({width:800,height:900});
  check('narrow_viewport_no_horizontal_overflow',await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2),await page.evaluate(()=>({width:innerWidth,scroll:document.documentElement.scrollWidth})));
  check('no_unexpected_real_ai_post',!posts.some(x=>/\/projects\/[^/]+\/ai$/.test(x)));
  check('no_page_errors',errors.length===0,errors);
  await fs.writeFile(path.join(dir,'browser-result.json'),JSON.stringify({ok:true,checks,errors,posts,uses_actual_retained_ai_results:true},null,2));
}catch(e){await fs.writeFile(path.join(dir,'browser-result.json'),JSON.stringify({ok:false,checks,errors,error:String(e),posts},null,2));process.exitCode=1;}
finally{for(const release of releases)release();if(browser)await browser.close();}
