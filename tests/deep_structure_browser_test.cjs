// Headless browser test against an in-memory fixture server. Never contacts hardware.
'use strict';
const fs=require('node:fs'),path=require('node:path'),http=require('node:http'),{spawn}=require('node:child_process'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const root=path.resolve(__dirname,'..'),out=path.join(root,'diagnostics/3B-4-INTEGRATION/browser');
fs.mkdirSync(out,{recursive:true});
const profile=fs.mkdtempSync(path.join(out,'profile-'));
const downloadDir=fs.mkdtempSync(path.join(out,'downloads-'));
const pause=ms=>new Promise(r=>setTimeout(r,ms));
let analysis=null;
let state={recognition:{embedded_3b21:true},schema_version:2,fixture_provenance:'SYNTHETIC_BROWSER_TEST_NOT_RF_EVIDENCE',firmware_version:'fixture-v1',collection_version:'3B3-collection-1',boot_id:'12345',session_id:0,revision:0,state:'inactive',approved_presses:0,required_presses:5,current_press:1,attempt:0,archived_attempts:0,max_archived_attempts:5,qualified_evidence:false,prompt:'Start a session for one remote button.',live_packet_count:0,presses:[],evidence_key:null};
const calls=[];
const server=http.createServer(async(req,res)=>{
 const url=new URL(req.url,'http://localhost');
 if(url.pathname.startsWith('/api/deep-analyzer/press/analysis')){
  if(req.method==='POST'){
   let body='';for await(const part of req)body+=part;const args=new URLSearchParams(body);
   assert.equal(args.get('boot_id'),state.boot_id);assert.equal(+args.get('session_id'),state.session_id);assert.equal(+args.get('revision'),state.revision);
   if(url.pathname.endsWith('/start')){
    calls.push('analyze');assert.equal(analysis,null);
    analysis={...Object.fromEntries(['boot_id','session_id','revision'].map(k=>[k,state[k]])),analysis_id:1,state:'complete',verdict:'COMMON_PARTIAL_MOTIF_OBSERVED',supported_five_press:false,input_packets:5,input_pulses:20,work_units:100,error:'',clusters:[{id:0,sign:1,seed_center_us:320,observed_bounds_us:[320,320],kind:'DATA_TIMING',support:10,press_mask:31}],motifs:[{length:4,qualified_structure:false,variable_timing_offsets:[1],occurrences:[{press:0,packet:0,begin:0,end:4}],internal_repetitions:[],internal_repetitions_truncated:false}],packets:[{press:0,packet:0,base_valid:false,complete:false,quality_flags:3,regions:[{kind:'MATCHED_TIMING_MOTIF',begin:0,end:4}]}],limitations:['Synthetic UI fixture only; no identity or replay permission']};
   }else throw Error('Unexpected analysis operation');
  }
  res.setHeader('Content-Type','application/json');res.end(JSON.stringify(analysis||{state:'not_run'}));return;
 }
 if(url.pathname==='/api/deep-analyzer/press/status'){res.setHeader('Content-Type','application/json');res.end(JSON.stringify(state));return;}
 if(url.pathname==='/api/deep-analyzer/press/packet'){
  assert.equal(url.searchParams.get('boot_id'),state.boot_id);assert.equal(+url.searchParams.get('revision'),state.revision);
  const press=state.presses.find(p=>p.index===+url.searchParams.get('press')),packet=press.packets[+url.searchParams.get('packet')];
  res.setHeader('Content-Type','application/json');res.end(JSON.stringify({session_id:state.session_id,revision:state.revision,press:press.index,packet:packet.index,pulse_count:packet.pulse_count,raw:[320,-960,320,-960]}));return;
 }
 if(req.method==='POST'&&url.pathname.startsWith('/api/deep-analyzer/press/')){
  let body='';for await(const data of req)body+=data;const args=new URLSearchParams(body),action=url.pathname.split('/').pop();calls.push(action);
  assert.equal(+args.get('session_id'),state.session_id);assert.equal(+args.get('revision'),state.revision);
  if(action==='start'){state.session_id=1;state.state='await_press';}
  else if(action==='arm'){assert.equal(state.state,'await_press');state.state='capturing';state.attempt++;}
  else if(action==='finish'){
   assert.equal(state.state,'capturing');state.state='review';
   const n=state.approved_presses;
   state.presses.push({step:n,index:n,attempt:state.attempt,archived:false,approved:false,approvable:true,category:'diagnostic_raw',packet_count:1,pulse_count:4,storage_lost_packets:0,unsafe_details:0,busy_drops:0,skipped_known:0,issues:[{code:'incomplete_packets_seen'}],packets:[{index:0,radio:1,frequency_mhz:433.92,rssi_dbm:-35,pulse_count:4,duration_us:2560,decision:'UNKNOWN',base_valid:false,complete:false,quality_flags:3,finalize_reason:'buffer_full',rejection_reason:'too_many_pulses'}]});
  } else if(action==='accept'){assert.equal(state.state,'review');state.presses.at(-1).approved=true;state.presses.at(-1).approvable=false;state.approved_presses++;state.current_press=Math.min(5,state.approved_presses+1);state.state=state.approved_presses===5?'captured_five':'await_press';}
  else throw Error('Unexpected action '+action);
  state.revision++;res.setHeader('Content-Type','application/json');res.end('{"result":"ok"}');return;
 }
 if(url.pathname==='/'){
  let html=fs.readFileSync(path.join(root,'data/index.html'),'utf8').replace('<script src="/app.js"></script>','<script>document.querySelectorAll(".page").forEach(p=>p.classList.toggle("active",p.id==="page-deep"));document.querySelectorAll(".tab-button").forEach(p=>p.classList.toggle("active",p.dataset.page==="deep"));</script>');
  res.setHeader('Content-Type','text/html');res.end(html);return;
 }
 const file=path.join(root,'data',url.pathname.slice(1));
 if(['/deep-capture.js','/style.css','/logo.svg'].includes(url.pathname)&&fs.existsSync(file)){res.setHeader('Content-Type',url.pathname.endsWith('.js')?'application/javascript':url.pathname.endsWith('.css')?'text/css':'image/svg+xml');res.end(fs.readFileSync(file));return;}
 res.writeHead(404);res.end();
});
(async()=>{
 await new Promise(r=>server.listen(0,'127.0.0.1',r));
 const browser=spawn('C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',['--headless=new','--disable-gpu','--no-first-run','--disable-extensions','--disable-background-networking','--remote-debugging-port=0','--user-data-dir='+profile,'about:blank'],{stdio:'ignore',windowsHide:true});
 let ws;
 try{
  const portFile=path.join(profile,'DevToolsActivePort');for(let i=0;i<100&&!fs.existsSync(portFile);i++)await pause(100);
  const port=fs.readFileSync(portFile,'utf8').split('\n')[0];
  const targets=await(await fetch(`http://127.0.0.1:${port}/json/list`)).json();
  ws=new WebSocket(targets.find(t=>t.type==='page').webSocketDebuggerUrl);await new Promise((r,j)=>{ws.onopen=r;ws.onerror=j;});
  let id=0;const pending=new Map(),errors=[];
  const cdp=(method,params={})=>new Promise((resolve,reject)=>{const key=++id;pending.set(key,{resolve,reject});ws.send(JSON.stringify({id:key,method,params}));});
  ws.onmessage=event=>{const data=JSON.parse(event.data);if(data.id){const p=pending.get(data.id);pending.delete(data.id);if(data.error)p.reject(Error(JSON.stringify(data.error)));else p.resolve(data.result);}else if(data.method==='Page.javascriptDialogOpening')cdp('Page.handleJavaScriptDialog',{accept:true}).catch(e=>errors.push(e.message));else if(data.method==='Runtime.exceptionThrown')errors.push(data.params.exceptionDetails.text);};
  await cdp('Page.enable');await cdp('Runtime.enable');await cdp('Browser.setDownloadBehavior',{behavior:'allow',downloadPath:downloadDir});
  await cdp('Emulation.setDeviceMetricsOverride',{width:1440,height:1100,deviceScaleFactor:1,mobile:false});
  await cdp('Page.navigate',{url:`http://127.0.0.1:${server.address().port}/`});
  const evaluate=async expression=>{const r=await cdp('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true});if(r.exceptionDetails)throw Error(JSON.stringify(r.exceptionDetails));return r.result.value;};
  const ready=async(selector)=>{for(let i=0;i<100;i++){if(await evaluate(`(()=>{const e=document.querySelector(${JSON.stringify(selector)});return !!e&&!e.disabled})()`))return;await pause(100);}throw Error('Not ready: '+selector);};
  async function click(selector){await ready(selector);await evaluate(`document.querySelector(${JSON.stringify(selector)}).click()`);await pause(150);}
  await click('[data-deep-command="start"]');
  for(let i=0;i<5;i++){await click('[data-deep-command="arm"]');await click('[data-deep-command="finish"]');await click('[data-deep-command="accept"]');}
  await ready('#deepDownload');assert.equal(state.approved_presses,5);assert.equal(calls.filter(c=>c==='arm').length,5);
  assert.equal(await evaluate('document.querySelectorAll("#deepSteps > article").length'),5);
  assert.equal(await evaluate('document.querySelector("#deepEvidence").disabled'),true);
  await click('#deepSteps details summary');await pause(300);
  assert((await evaluate('document.querySelector("#deepSteps pre").textContent')).includes('[320,-960,320,-960]'));
  assert.equal(calls.filter(c=>c==='analyze').length,0);
  await click('#deepAnalyze');assert.equal(calls.filter(c=>c==='analyze').length,1);
  assert((await evaluate('document.querySelector("#deepRecognition").textContent')).includes('COMMON_PARTIAL_MOTIF_OBSERVED'));
  assert((await evaluate('document.querySelector("#deepAnalysisResults").textContent')).includes('Timing class 0'));
  assert.equal(await evaluate('document.querySelector("#deepAnalyze").disabled'),true);
  await click('#deepDownload');let downloaded;
  for(let i=0;i<100;i++){downloaded=fs.readdirSync(downloadDir).find(n=>/^sigvern-diagnostic.*\.json$/.test(n));if(downloaded)break;await pause(100);}
  assert(downloaded,'No diagnostic download');const bundle=JSON.parse(fs.readFileSync(path.join(downloadDir,downloaded),'utf8'));
  assert.equal(crypto.createHash('sha256').update(bundle.payload_json).digest('hex'),bundle.integrity.sha256);
  const payload=JSON.parse(bundle.payload_json);assert.deepEqual(payload.structural_analysis,analysis);assert.equal(payload.structural_analysis.supported_five_press,false);assert.equal(payload.firmware,'fixture-v1');assert.equal(payload.presses.length,5);assert(payload.presses.every(p=>p.packets[0].complete===false&&p.packets[0].raw.length===4));
  const wide=await cdp('Page.captureScreenshot',{format:'png',captureBeyondViewport:true});fs.writeFileSync(path.join(out,'desktop.png'),Buffer.from(wide.data,'base64'));
  await cdp('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});
  const mobile=await cdp('Page.captureScreenshot',{format:'png',captureBeyondViewport:true});fs.writeFileSync(path.join(out,'mobile.png'),Buffer.from(mobile.data,'base64'));
  assert.deepEqual(errors,[]);fs.writeFileSync(path.join(out,'RESULTS.json'),JSON.stringify({status:'PASS',explicit_analysis_once:true,analysis_rendered:true,analysis_in_hashed_export:true,five_explicit_arm_finish_approve:true,no_automatic_arm:true,raw_preview:true,diagnostic_download_integrity:true,original_incomplete_flags_preserved:true,qualified_export_disabled_for_diagnostics:true,console_exceptions:errors,hardware_contact:false,calls},null,2));
  console.log('PASS 3B4 browser: explicit analysis, timing/motif rendering, result in hashed export, five explicit steps, exact RAW preview, diagnostic download + integrity, incomplete flags retained, qualified export blocked, desktop/mobile captures');
  await cdp('Browser.close');
 }finally{if(ws)ws.close();browser.kill();server.close();}
})().catch(e=>{fs.writeFileSync(path.join(out,'FAILED-'+Date.now()+'.log'),String(e.stack||e));console.error(e);process.exitCode=1;server.close();});
