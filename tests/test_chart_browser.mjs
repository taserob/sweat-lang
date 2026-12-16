// Optional browser regression. Run make analytics, then node tests/test_chart_browser.mjs.
import {execFileSync, spawn} from 'node:child_process';
import {mkdtempSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join, resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {strict as assert} from 'node:assert';
import {once} from 'node:events';

const dir = mkdtempSync(join(tmpdir(), 'sweat-charts-'));
const html = join(dir,'report.html');
const browser = spawn(process.env.CHROMIUM || 'chromium', [
  '--headless','--disable-gpu','--disable-background-networking',
  '--user-data-dir='+join(dir,'profile'),'--remote-debugging-pipe'
], {stdio:['ignore','ignore','inherit','pipe','pipe']});
let buffer = '', sequence = 0;
const pending = new Map();
browser.stdio[4].setEncoding('utf8').on('data', chunk => {
  buffer += chunk;
  while (buffer.includes('\0')) {
    const end = buffer.indexOf('\0');
    const msg = JSON.parse(buffer.slice(0,end));
    buffer = buffer.slice(end+1);
    pending.get(msg.id)?.(msg);
    pending.delete(msg.id);
  }
});
async function call(method,params={},sessionId) {
  const id = ++sequence;
  const answer = new Promise((resolve,reject)=>{
    const timer = setTimeout(()=>reject(Error('CDP timed out on '+method)),10000);
    pending.set(id, msg => { clearTimeout(timer); resolve(msg); });
  });
  browser.stdio[3].write(JSON.stringify({id,method,params,sessionId})+'\0');
  const resp = await answer;
  if (resp.error) throw Error(JSON.stringify(resp.error));
  return resp.result;
}
try {
  const {targetId} = await call('Target.createTarget',{url:'about:blank'});
  const {sessionId} = await call('Target.attachToTarget',{targetId,flatten:true});
  const c = (method,params) => call(method,params,sessionId);
  async function run(expression) {
    const response = await c('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true});
    assert(!response.exceptionDetails, JSON.stringify(response.exceptionDetails));
    return response.result.value;
  }
  const sleep = ms => new Promise(resolve => setTimeout(resolve,ms));
  async function open(file,title) {
    writeFileSync(html,execFileSync(resolve('build/analytics'),[file],{maxBuffer:1<<22}));
    await c('Page.navigate',{url:pathToFileURL(html).href});
    for (let i=0;i<100;i++) {
      await sleep(50);
      if (await run('document.querySelector("h1")?.textContent === '+JSON.stringify(title)+' && !!document.querySelector(".mark")')) return;
    }
    throw Error('Report failed to render');
  }
  const keys = () => run('[...document.querySelectorAll("tbody tr")].map(r=>r.category)');
  const marks = () => run('[...document.querySelectorAll(".mark")].map(r=>r.category)');
  const click = selector => run('document.querySelector('+JSON.stringify(selector)+').click()');
  const rect = (selector,i) => run('(()=>{const r=document.querySelectorAll('+JSON.stringify(selector)+')['+i+'].getBoundingClientRect();return {x:r.x+r.width/2,y:r.y+r.height/2}})()');
  async function drag(selector,from,to,touch=false,cancel=false) {
    const a = await rect(selector,from), b = await rect(selector,to);
    if (touch) {
      for(const [type,touchPoints] of [['touchStart',[a]],['touchMove',[b]],['touchEnd',[]]]) {
        await c('Input.dispatchTouchEvent',{type,touchPoints});
        await sleep(45);
      }
    } else {
      // Approach the handle, then hold the left button through the move.
      // Drop on the row itself to require capture by the original handle.
      if (selector === '.row-grip') b.x += 60;
      await c('Input.dispatchMouseEvent',{type:'mouseMoved',buttons:0,...a});
      await c('Input.dispatchMouseEvent',{type:'mousePressed',button:'left',buttons:1,clickCount:1,...a});
      await c('Input.dispatchMouseEvent',{type:'mouseMoved',button:'left',buttons:1,...b});
      if(cancel) await c('Input.dispatchKeyEvent',{type:'keyDown',key:'Escape'});
      await c('Input.dispatchMouseEvent',{type:'mouseReleased',button:'left',clickCount:1,...b});
    }
    await sleep(60);
    assert(await run('!document.querySelector(".preview")'));
  }
  await c('Emulation.setDeviceMetricsOverride',{width:1280,height:1050,deviceScaleFactor:1,mobile:false});
  await open('examples/analytics/orders.json','Order value');
  const initial = await keys();
  await click('th:nth-child(2) button');
  const ascending = await keys();
  assert.notDeepEqual(ascending,initial);
  assert.deepEqual(await marks(),ascending);
  await click('th:nth-child(2) button');
  assert.deepEqual(await keys(),ascending.reverse());
  await drag('.row-grip',0,2,false,true);
  assert.deepEqual(await keys(),ascending);
  await drag('.row-grip',0,2);
  ascending.splice(2,0,ascending.shift());
  assert.deepEqual(await keys(),ascending);
  assert.deepEqual(await marks(),ascending);
  await drag('.series-grip',0,1);
  assert(await run('document.querySelector("th:nth-child(2)").textContent.includes("Store")'));
  const csv = await run('window.URL.createObjectURL = b => { window.csv=b; return "blob:noop"; }; HTMLAnchorElement.prototype.click=()=>{}; document.querySelector("#export").click(); window.csv.text()');
  assert(csv.startsWith('"Category","Store USD","Online USD"'));
  assert.deepEqual(csv.split('\r\n').slice(1).map(line=>JSON.parse(line.split(',')[0])),ascending);
  await click('#restore');
  assert.deepEqual(await keys(),initial);
  await run('document.querySelector(".row-grip").focus()');
  await c('Input.dispatchKeyEvent',{type:'keyDown',key:'ArrowDown'});
  assert.equal((await keys())[1],initial[0]);
  await click('#restore');
  await run('document.querySelector("#filter").value="a";document.querySelector("#filter").dispatchEvent(new Event("input"))');
  await drag('.row-grip',0,1);
  await run('document.querySelector("#filter").value="";document.querySelector("#filter").dispatchEvent(new Event("input"))');
  assert.deepEqual(await keys(),['Mar','Feb','Jan','Apr','May','Jun']);
  await click('#restore');
  await c('Emulation.setDeviceMetricsOverride',{width:390,height:932,deviceScaleFactor:1,mobile:true});
  await c('Emulation.setTouchEmulationEnabled',{enabled:true});
  await run('document.querySelector(".row-grip").scrollIntoView({block:"center"})');
  await sleep(200);
  await drag('.row-grip',0,1,true);
  assert.equal((await keys())[1],initial[0]);
  await click('#lines');
  assert(await run('!!document.querySelector(".trend") && document.documentElement.scrollWidth<=innerWidth'));
  const source = join(dir,'many.json');
  const groups = Array.from({length:55*12},(_,i)=>({category:'Group '+Math.floor(i/12),series:'Name '+i%12,values:[i]}));
  writeFileSync(source,JSON.stringify({title:'Large report',groups}));
  await open(source,'Large report');
  assert.equal((await keys()).length,24);
  await click('#pages button:last-child');
  assert.equal((await keys())[0],'Group 24');
  await click('#series-pages button:last-child');
  assert(await run('document.querySelector("th:nth-child(2)").textContent.includes("Name 8")'));
  console.log('Charts passed sorting, mouse and touch drag, keyboard, filter, cancel, reset, CSV, paging and mobile layout');
} finally {
  if (browser.exitCode===null && !browser.signalCode) {
    const stopped = once(browser,'exit');
    browser.kill();
    await stopped;
  }
  rmSync(dir,{recursive:true,force:true,maxRetries:3});
}
