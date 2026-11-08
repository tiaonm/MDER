// Read-only geometry diagnostics for the observed narrow-screen overflow.
const {chromium}=require('C:/Users/hegua/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright');
const fs=require('node:fs/promises'),path=require('node:path');
(async()=>{
  const out=process.argv[2],browser=await chromium.launch({channel:'msedge',headless:true});
  try{
    const context=await browser.newContext({viewport:{width:390,height:844},locale:'zh-CN',timezoneId:'Asia/Shanghai'});
    await context.route('**/*',route=>new URL(route.request().url()).origin==='http://127.0.0.1:18769' && route.request().method()==='GET' ? route.continue() : route.abort());
    const page=await context.newPage();await page.goto('http://127.0.0.1:18769/security');
    await page.locator('.sec-project').filter({has:page.locator('code',{hasText:'c23b2c886cc45152'})}).click();
    await page.locator('.finding-workbench[aria-busy="false"] .finding-pagination').waitFor();
    await page.locator('.sec-details').waitFor();
    await page.locator('.sec-osv input[type="checkbox"]').waitFor();
    const data=await page.evaluate(()=>{
      const describe=element=>{
        const rect=element.getBoundingClientRect(),style=getComputedStyle(element);
        return {tag:element.tagName,class:element.className,left:rect.left,right:rect.right,width:rect.width,scroll:element.scrollWidth,client:element.clientWidth,
          minWidth:style.minWidth,display:style.display,overflowX:style.overflowX,grid:style.gridTemplateColumns,text:element.innerText?.slice(0,140)};
      };
      return {viewport:innerWidth,body:document.documentElement.scrollWidth,
        containers:[...document.querySelectorAll('.sec-project-layout,.sec-project-layout>div,.sec-details,.finding-workbench,.sec-card')].map(describe),
        outside:[...document.querySelectorAll('body *')].filter(element=>element.getBoundingClientRect().right>innerWidth+1).slice(0,120).map(describe)};
    });
    await fs.writeFile(out,JSON.stringify(data,null,2),{flag:'wx'});console.log(JSON.stringify(data.containers));
  }finally{await browser.close();}
})();
