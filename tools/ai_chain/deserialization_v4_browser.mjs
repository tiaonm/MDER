// D153真实页面只读验收：准确新版本、E复用和类型证据分开展示，不派发任何分析或发布。
import {createRequire} from 'node:module';
import fs from 'node:fs/promises';
import path from 'node:path';
const require=createRequire(import.meta.url);
const {chromium}=require('C:/Users/hegua/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright');
const out=path.resolve(process.argv[2]);
const target=JSON.parse(await fs.readFile(path.join(out,'browser-target.json'),'utf8'));
const checks=[],errors=[],posts=[];let browser;
function check(name,ok){checks.push({name,passed:!!ok});if(!ok)throw Error(name);}
try{
  browser=await chromium.launch({channel:'msedge',headless:true,args:['--disable-background-networking']});
  const page=await browser.newPage({viewport:{width:1440,height:1000}});
  page.on('pageerror',e=>errors.push(e.message));
  page.on('request',r=>{if(r.method()==='POST')posts.push(r.url());});
  await page.goto(target.origin+'/security',{waitUntil:'networkidle',timeout:60000});
  await page.getByRole('button').filter({hasText:target.project_name}).click();
  const panel=page.getByRole('region',{name:'经验转规则与发布'});
  const methods=panel.getByRole('combobox',{name:'当前规则配方'});
  await methods.selectOption(target.recipe_id,{timeout:60000});
  check('explicit_v4_selected',await methods.inputValue()===target.recipe_id);
  const drafts=panel.getByRole('combobox',{name:'规则草稿'});
  await drafts.selectOption(target.draft_id);
  check('exact_new_draft_selected',await drafts.inputValue()===target.draft_id);
  check('internal_evaluation_not_mislabelled_unseen',await panel.getByRole('combobox',{name:'外部评估资料版本'}).inputValue()==='');
  const evaluated=panel.locator('.rule-evaluation');
  await evaluated.waitFor({state:'visible'});
  const evaluationText=await evaluated.innerText();
  check('actual_internal_evaluation_identity',evaluationText.includes(target.evaluation_id));
  // 读取真实评价JSON而非依赖缩进/转义字符串；数量来自本轮准确冻结语料。
  const evaluationValue=JSON.parse(await evaluated.locator('pre').innerText());
  check('actual_frozen_internal_cases',evaluationValue.counts.total===target.internal_total&&evaluationValue.counts.passed===target.internal_total);
  check('no_automatic_production',await panel.getByRole('checkbox',{name:'确认准确版本正式发布'}).isDisabled());
  const run=panel.locator('.rule-run').filter({hasText:target.trial_id});
  await run.waitFor({state:'visible'});
  const runText=await run.innerText();
  check('actual_e_boundary_reuse_visible',runText.includes('本次实际复用E参数绑定与返回摘要'));
  check('native_acceptance_not_implied',runText.includes('原生解析器未运行，不代表完整E引擎或E21通过'));
  check('actual_e_dependency_and_receipts_available',await run.locator('summary').filter({hasText:'E摘要依赖、实际版本与调用证据'}).count()===1);
  // 合法零证明不能当证据丢失；未知仍在其他覆盖缺口中，不能以空数组声称全类型已知。
  check('type_proofs_separate_from_alerts',await run.locator('summary').filter({hasText:'类型与确定异常证明（不是漏洞告警）'}).count()===1);
  check('known_pygoat_evidence_retained',runText.includes('introduction/views.py:211')&&runText.includes('introduction/views.py:551'));
  check('target_minor_declaration_visible',await run.locator('summary').filter({hasText:'Python次版本声明与适用条件（不证明部署）'}).count()===1);
  check('explicit_runtime_material_role',(await panel.innerText()).includes('此版本另支持 .python-version'));
  check('other_limits_not_hidden',runText.includes('其他语义限制')&&runText.includes('不证明已安装'));
  await panel.getByText('草稿原件、经验版本与适用边界',{exact:true}).click();
  check('new_approved_experience_bound',(await panel.innerText()).includes(target.experience_version));
  await run.scrollIntoViewIfNeeded();
  await page.screenshot({path:path.join(out,'deserialization-v4.png'),animations:'disabled'});
  // 切版本不复用旧草稿和确认。这里仅选择，不点击任何执行按钮。
  await methods.selectOption('python-request-deserialization/0.2.0-rc1');
  check('v2_switch_clears_draft',await drafts.inputValue()==='');
  check('v2_dependency_materials_still_available',(await panel.innerText()).includes('此版本另可提供 dependency_files'));
  await methods.selectOption('python-request-deserialization/0.1.0-rc1');
  check('v1_does_not_accept_new_dependency_role',!(await panel.innerText()).includes('此版本另可提供 dependency_files'));
  await page.setViewportSize({width:800,height:900});
  check('narrow_layout',await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));
  check('no_execution_posts',posts.length===0);check('no_page_errors',errors.length===0);
  await fs.writeFile(path.join(out,'browser-result.json'),JSON.stringify({passed:true,checks,errors,posts},null,2));
}catch(error){
  await fs.writeFile(path.join(out,'browser-result.json'),JSON.stringify({passed:false,checks,errors,posts,error:String(error)},null,2));
  process.exitCode=1;
}finally{if(browser)await browser.close();}
