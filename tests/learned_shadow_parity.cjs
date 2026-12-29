'use strict';
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),assert=require('node:assert/strict');
const {train}=require('../offline/3B-5F.03/model.cjs');
const {recognize}=require('../offline/3B-5F.03/recognize.cjs');
const {discover}=require('../offline/3B-5F.01/discovery.cjs');
const {emitLibrary}=require('../tools/compile_shadow_profile.cjs');
const build=path.join(__dirname,'.build_learned_shadow');fs.mkdirSync(build,{recursive:true});
const includes=path.join(build,'headers');fs.mkdirSync(includes,{recursive:true});
const mode=process.argv[2]||'prepare';
if(!['prepare','verify'].includes(mode))throw Error('Use prepare or verify');
const seq=(n,p,k)=>Array.from({length:n},(_,i)=>i<8?(p>>(i%3))&1:((i*7+Math.floor(i/3))%5<2?1:0)^k);
const raw=(s,scale=1)=>[-4000,...s.flatMap(x=>x?[600,-200]:[200,-600]),200].map(x=>Math.round(x*scale));
const structure=packets=>({schema:'generic-structure-1',presses:[{press:0,packets:packets.map(r=>({quality:{base_valid:true,complete:true,quality_flags:0},structure:discover(r)}))}]});
const group=(n,k)=>({id:'group_'+k,structure:{schema:'generic-structure-1',presses:Array.from({length:5},(_,p)=>({press:p,packets:structure([raw(seq(n,p,k))]).presses[0].packets}))}});
const libraries=[],cases=[];
function addLibrary(g){libraries.push(train(g));return libraries.length-1;}
function add(model,packets,label){cases.push({model,packets,label});}
for(const n of [19,29,43]){
  const a=group(n,0),b=group(n,1),two=addLibrary([a,b]),one=addLibrary([a]),shared=addLibrary([a,{...a,id:'same'}]);
  for(const k of [0,1]){
    add(two,[raw(seq(n,7,k))],`match-${n}-${k}`);
    add(two,[raw(seq(n,7,k),1.1)],`drift-${n}-${k}`);
    add(two,[[...raw(seq(n,7,k)),...raw(seq(n,7,k))]],`repeat-${n}-${k}`);
  }
  add(one,[raw(seq(n,7,0))],`single-${n}`);add(shared,[raw(seq(n,7,0))],`shared-${n}`);
  add(two,[[...raw(seq(n,7,0)),...raw(seq(n,7,1))]],`conflict-${n}`);
  const novel=seq(n,7,0);for(const i of [10,11,15])novel[i]^=1;add(two,[raw(novel)],`unknown-${n}`);
  add(two,[raw(seq(n,7,0).slice(0,-2))],`partial-${n}`);
  add(two,[raw(seq(6,0,0))],`short-${n}`);
  add(two,[raw(seq(n,7,0)),raw(seq(n,7,0))],`packets-${n}`);
  add(two,[raw(seq(n,7,0)).map(x=>x===200?400:x)],`unmapped-${n}`);
}
let seed=123456789;function random(){seed=(1664525*seed+1013904223)>>>0;return seed;}
for(let i=0;i<80;i++){
  const k=i%2,n=[19,29,43][i%3],model=Math.floor(i%3)*3;
  const r=raw(seq(n,random()%8,k)).map(v=>Math.sign(v)*(Math.abs(v)+Number(random()%7)-3));
  add(model,[r],`jitter-${i}`);
}
const header=libraries.map((l,i)=>emitLibrary(l,'fixture_'+i)).join('\n')+
  `\nstatic const learned_shadow::Library* fixtures[]={${libraries.map((_,i)=>'&fixture_'+i+'::library').join(',')}};\nstatic const unsigned fixtureCount=${libraries.length};\n`;
if(mode==='prepare'){
  fs.writeFileSync(path.join(includes,'fixtures.h'),header);
  fs.writeFileSync(path.join(build,'learned_shadow_private_profiles.h'),emitLibrary(libraries[0]));
  if(!fs.existsSync(path.join(includes,'export_http_secret.h')))fs.writeFileSync(path.join(includes,'export_http_secret.h'),
    '#define SIGVERN_EXPORT_HTTP_TOKEN '+JSON.stringify(crypto.randomBytes(32).toString('hex'))+'\n',{mode:0o600});
  fs.writeFileSync(path.join(build,'cases.txt'),cases.map(c=>[c.model,c.packets.length,...c.packets.flatMap(r=>[r.length,...r])].join(' ')).join('\n')+'\n');
}
if(mode==='prepare'){console.log(`Prepared ${cases.length} synthetic parity cases; no real captures or profiles read`);process.exit(0);}
const lines=fs.readFileSync(path.join(build,'results.txt'),'utf8').trim().split(/\r?\n/);assert.equal(lines.length,cases.length);
cases.forEach((c,i)=>{
  const expected=recognize(libraries[c.model],structure(c.packets)).presses[0],parts=lines[i].split(' ');
  assert.equal(parts[0],expected.status,c.label);
  assert.equal(Number(parts[1]),expected.matched_profile===null?255:libraries[c.model].profiles.findIndex(p=>p.id===expected.matched_profile),c.label);
  assert.equal(Number(parts[2]),0,c.label);
  assert.deepEqual(parts.slice(5),expected.profiles.map(p=>p.status),c.label);
});
console.log(`PASS ${cases.length} offline/firmware decisions and per-profile outcomes; synthetic only`);
