// 시안 화면 캡처 + 첫 화면(스크롤 없이)에 무엇이 들어오는지 측정. 사용: node shoot.js  (playwright 필요)
const {chromium}=require('playwright');const path=require('path');
const dir=path.resolve(__dirname,'..'),url='file://'+dir+'/mockups.html';
const states=['problem','none','inconclusive','multi','big','har'];
(async()=>{const b=await chromium.launch();const out=[];
 await Promise.all(['A','B','C'].map(async v=>{const p=await b.newPage({viewport:{width:1440,height:900},deviceScaleFactor:2});
  const err=[];p.on('pageerror',e=>err.push(e.message));p.on('request',r=>{if(!r.url().startsWith('file:'))err.push('외부 요청 '+r.url())});
  for(const s of states){await p.goto('about:blank');await p.goto(`${url}?shot#${v}/${s}`);
   await p.screenshot({path:`${dir}/img/${v}_${s}.png`,fullPage:true});
   const r={};for(const[w,h]of[[1440,900],[1280,720]]){await p.setViewportSize({width:w,height:h});
    r[h]=await p.evaluate(h=>({total:document.documentElement.scrollHeight,overX:document.documentElement.scrollWidth>innerWidth,
     hidden:[...document.querySelectorAll('[data-m]')].filter(e=>e.getBoundingClientRect().bottom>h).map(e=>e.dataset.m)}),h)}
   await p.setViewportSize({width:1440,height:900});out.push([v,s,JSON.stringify(r),err.splice(0).join(';')].join('\t'))}
 }));
 const p=await b.newPage({viewport:{width:1440,height:900},deviceScaleFactor:2});
 await p.goto(url+'?shot#C/multi');await p.fill('#ask','192.0.2.99');await p.screenshot({path:dir+'/img/C_not_in_capture.png'});
 await p.goto('about:blank');await p.goto(url+'?shot&light#C/problem');await p.screenshot({path:dir+'/img/C_problem_light.png'});
 for(const s of ['cut','cutnone','broken','info','name','dnserr','limit','short']){await p.goto('about:blank');await p.goto(url+'?shot#C/'+s);await p.screenshot({path:`${dir}/img/C_${s}.png`})}
 for(const s of ['problem','none','inconclusive','multi','cut','cutnone','info','name','dnserr','limit','short']){await p.goto('about:blank');await p.goto(url+'?shot&en#C/'+s);await p.screenshot({path:`${dir}/img/C_${s}_en.png`})}
 for(const L of['','_en']){await p.goto('about:blank');await p.goto(url+'?shot&note'+(L?'&en':'')+'#C/info');await p.screenshot({path:`${dir}/img/C_info_open${L}.png`})}
 console.log(out.sort().join('\n'));await b.close()})();
