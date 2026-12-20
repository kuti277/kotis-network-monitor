const {chromium}=require('playwright');(async()=>{const b=await chromium.launch();const p=await b.newPage();await p.goto('file://'+process.cwd()+'/handout.html');
await p.pdf({path:'Kotis-Handout.pdf',format:'A4',printBackground:true,displayHeaderFooter:true,margin:{top:'16mm',bottom:'18mm',left:'15mm',right:'15mm'},
headerTemplate:'<div></div>',footerTemplate:'<div style="width:100%;font-size:9px;color:#777;text-align:center;font-family:Arial">קותיס מערכות הגנה מתקדמות · עמוד <span class="pageNumber"></span> מתוך <span class="totalPages"></span></div>'});await b.close()})()
