'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {spawnSync}=require('node:child_process');
const {discover}=require('../3B-5F.01/discovery.cjs');
const {train,RULES}=require('./model.cjs');
const {recognize}=require('./recognize.cjs');
const {fromEnvelopes}=require('./shadow.cjs');
const crypto=require('node:crypto');
const clone=x=>JSON.parse(JSON.stringify(x));
function sequence(n,press,kind){return Array.from({length:n},(_,i)=>i<8?(press>>(i%3))&1:((i*7+Math.floor(i/3))%5<2?1:0)^kind);}
function packet(sequences,scale=1){
  const raw=sequences.flatMap(seq=>[-4000,...seq.flatMap(x=>x?[600,-200]:[200,-600]),200]).map(x=>Math.round(x*scale));
  return {quality:{base_valid:true,complete:true,quality_flags:0},structure:discover(raw)};
}
function structure(sequences){return {schema:'generic-structure-1',presses:sequences.map((s,press)=>({press,packets:[packet([s])]}))};}
function groups(n=29){return [0,1].map(kind=>({id:'group_'+kind,structure:structure(Array.from({length:5},(_,i)=>sequence(n,i,kind)))}));}
function query(seq,repeats=1){return {schema:'generic-structure-1',presses:[{press:17,packets:[packet(Array.from({length:repeats},()=>seq))]}]};}
const one=(lib,q)=>recognize(lib,q).presses[0];
function envelope(payload){const text=JSON.stringify(payload);return '{"payload":'+text+',"sha256":"'+crypto.createHash('sha256').update(text).digest('hex')+'"}';}
function chunks(){
  const raw=[-4000,...sequence(29,7,0).flatMap(x=>x?[600,-200]:[200,-600]),200];
  return [0,20,40].map(offset=>envelope({schema:'SIGVERN-SHADOW-DIAGNOSTIC-1',producer_quiescence_proven:false,boot_id:'synthetic',session_id:1,revision:1,press:[{}],contention_drops:0,
    packet:{press:0,index:0,count:raw.length,valid:1,complete:1,quality_flags:0,offset,copied:Math.min(20,raw.length-offset),raw:raw.slice(offset,offset+20)}}));
}

test('learns arbitrary stable regions and recognizes unseen variable content',()=>{
  for(const n of [23,29,41]){
    const lib=train(groups(n));
    for(const kind of [0,1]){
      const r=one(lib,query(sequence(n,7,kind)));
      assert.equal(r.status,'MATCH');assert.equal(r.matched_profile,'group_'+kind);
      assert.equal(r.profiles.find(p=>p.profile==='group_'+(1-kind)).status,'UNKNOWN');
    }
    assert.ok(lib.profiles.every(p=>p.templates.some(t=>t.phase===0)&&p.templates.some(t=>t.phase===1)));
  }
});

test('single-profile stability is not contrast proof, including repeated observations',()=>{
  const lib=train(groups().slice(0,1));
  assert.ok(lib.profiles[0].templates.length>0);
  assert.ok(lib.profiles[0].templates.every(t=>t.contrasts.length===0&&!t.distinctive));
  for(const repeats of [1,10]){
    const result=one(clone(lib),query(sequence(29,7,0),repeats));
    assert.equal(result.status,'INSUFFICIENT_EVIDENCE');assert.equal(result.matched_profile,null);
    assert.equal(result.profiles[0].qualified_templates,0);
    assert.ok(result.profiles[0].non_discriminating_exact>0);
  }
  // Previously serialized single-profile libraries must not bypass the fix.
  const legacy=clone(lib);legacy.profiles[0].templates[0].distinctive=true;
  assert.throws(()=>one(legacy,query(sequence(29,7,0))),/INVALID_TEMPLATE_DISTINCTIVENESS/);
});

test('multi-profile decisions still require independently established contrasts',()=>{
  const lib=clone(train(groups()));
  assert.ok(lib.profiles.every(p=>p.templates.some(t=>t.distinctive&&t.contrasts.length>0&&
    t.contrasts.every(c=>c.established&&c.stable_differences.length>=RULES.minDiscriminatingPositions))));
  for(const kind of [0,1]){
    const result=one(lib,query(sequence(29,7,kind)));
    assert.equal(result.status,'MATCH');assert.equal(result.matched_profile,'group_'+kind);
    assert.equal(result.profiles.find(p=>p.profile==='group_'+(1-kind)).status,'UNKNOWN');
  }
  const identical=groups();identical[1].structure=clone(identical[0].structure);
  const shared=train(identical);
  assert.ok(shared.profiles.every(p=>p.templates.every(t=>!t.distinctive)));
  assert.equal(one(shared,query(sequence(29,7,0))).status,'AMBIGUOUS');
  const insufficient=groups();insufficient[1].structure.presses=insufficient[1].structure.presses.slice(0,2);
  const unproven=train(insufficient);
  assert.ok(unproven.profiles[0].templates.every(t=>!t.distinctive));
  assert.equal(one(unproven,query(sequence(29,7,0))).status,'INSUFFICIENT_EVIDENCE');
});

test('physical repeats are reliability observations, never independent samples',()=>{
  const gs=groups(),lib=train(gs),a=one(lib,query(sequence(29,7,0))),b=one(lib,query(sequence(29,7,0),10));
  assert.equal(a.status,b.status);assert.equal(b.independent_sample_count,1);
  assert.equal(b.matched_profile,'group_0');assert.ok(b.candidate_count>a.candidate_count);
  const repeated=clone(gs);repeated[0].structure.presses[0].packets=[packet(Array.from({length:10},()=>sequence(29,0,0)))];
  assert.deepEqual(train(repeated),lib);
});

test('conflicting frames and competing profiles remain ambiguous',()=>{
  const lib=train(groups()),q=query(sequence(29,7,0));
  q.presses[0].packets=[packet([sequence(29,7,0),sequence(29,7,1)])];
  assert.equal(one(lib,q).status,'AMBIGUOUS');
  const identical=groups();identical[1].structure=clone(identical[0].structure);
  assert.equal(one(train(identical),query(sequence(29,7,0))).status,'AMBIGUOUS');
});

test('common preamble alone is not a discriminating profile match',()=>{
  const gs=groups(),common=sequence(12,0,0);
  for(const g of gs)for(const p of g.structure.presses)p.packets.push(packet([common]));
  const lib=train(gs),r=one(lib,query(common));
  assert.ok(lib.profiles.every(p=>p.templates.some(t=>!t.distinctive)));
  assert.equal(r.status,'AMBIGUOUS');assert.equal(r.matched_profile,null);
  assert.equal(one(lib,query(sequence(29,7,0))).status,'MATCH');
});

test('supported novel structure is UNKNOWN and very short fragments insufficient',()=>{
  const lib=train(groups()),s=sequence(29,7,0);for(const index of [10,11,15])s[index]^=1;
  assert.equal(one(lib,query(s)).status,'UNKNOWN');
  assert.equal(one(lib,query(sequence(6,0,0))).status,'INSUFFICIENT_EVIDENCE');
});

test('bounded timing drift, missing symbols and unresolved timing mappings',()=>{
  const lib=train(groups()),q=query(sequence(29,7,0));q.presses[0].packets=[packet([sequence(29,7,0)],1.1)];
  assert.equal(one(lib,q).status,'MATCH');
  const shorter=one(lib,query(sequence(29,7,0).slice(0,-2)));
  assert.notEqual(shorter.status,'MATCH');
  const unknown=query(sequence(29,7,0));
  for(const c of unknown.presses[0].packets[0].structure.timing.classes)if(c.polarity===1&&c.mean===200)c.min=c.mean=c.max=400;
  const r=one(lib,unknown);assert.notEqual(r.status,'MATCH');assert.ok(r.timing.some(t=>t.status==='UNMAPPED_TIMING'));
});

test('inadequate training cannot yield a learned match',()=>{
  const gs=groups();gs.forEach(g=>{g.structure.presses=g.structure.presses.slice(0,2);});
  const lib=train(gs);assert.ok(lib.profiles.every(p=>p.status==='INSUFFICIENT_EVIDENCE'));
  assert.equal(one(lib,query(sequence(29,7,0))).status,'INSUFFICIENT_EVIDENCE');
  const short=groups(6),shortLib=train(short);
  assert.equal(one(shortLib,query(sequence(6,7,0))).status,'INSUFFICIENT_EVIDENCE');
});

test('labels only identify groups; repeat calls deterministic and inputs unchanged',()=>{
  const gs=groups(),before=JSON.stringify(gs),lib=train(gs),q=query(sequence(29,7,0));
  assert.deepEqual(lib,train(gs));assert.equal(JSON.stringify(gs),before);
  const serialized=JSON.stringify(lib),qBefore=JSON.stringify(q);
  assert.deepEqual(recognize(lib,q),recognize(lib,q));assert.equal(JSON.stringify(lib),serialized);assert.equal(JSON.stringify(q),qBefore);
  const renamed=clone(gs);renamed[0].id='unrelated';renamed[1].id='different';
  const other=train(renamed);
  assert.equal(one(other,q).matched_profile,'unrelated');
  assert.deepEqual(lib.profiles.map(p=>p.templates.map(t=>t.symbols)),other.profiles.map(p=>p.templates.map(t=>t.symbols)));
});

test('malformed profiles, changed rules, duplicate groups and saturation fail closed',()=>{
  const lib=train(groups());
  const changed=clone(lib);changed.rules.timingRatio=99;assert.throws(()=>recognize(changed,query(sequence(29,7,0))),/RULES/);
  const bad=clone(lib);bad.profiles[0].templates[0].symbols[0]='9999:9999';assert.throws(()=>recognize(bad,query(sequence(29,7,0))),/SYMBOL/);
  const gs=groups();gs[1].id=gs[0].id;assert.throws(()=>train(gs),/DUPLICATE/);
  const q=query(sequence(29,7,0));q.presses[0].packets=Array.from({length:34},()=>packet([sequence(29,7,0)]));
  const r=one(lib,q);assert.equal(r.status,'INSUFFICIENT_EVIDENCE');assert.ok(r.reasons.includes('CANDIDATE_OR_SYMBOL_LIMIT'));
});

test('batch query produces one result per physical press without pooling',()=>{
  const lib=train(groups()),q=structure([sequence(29,7,0),sequence(29,7,1)]),r=recognize(lib,q);
  assert.equal(r.presses.length,2);assert.deepEqual(r.presses.map(p=>p.matched_profile),['group_0','group_1']);
});

test('CLI round trip and no-overwrite publication boundary',()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'sigvern-5f03-'));
  try{
    const gs=groups();for(let i=0;i<gs.length;i++)fs.writeFileSync(path.join(dir,i+'.json'),JSON.stringify(gs[i].structure));
    fs.writeFileSync(path.join(dir,'groups.json'),JSON.stringify({groups:gs.map((g,i)=>({id:g.id,structure:i+'.json'}))}));
    fs.writeFileSync(path.join(dir,'query.json'),JSON.stringify(query(sequence(29,7,0))));
    const run=args=>spawnSync(process.execPath,[path.join(__dirname,'cli.cjs'),...args],{cwd:dir});
    assert.equal(run(['train','groups.json','profiles.json']).status,0);
    assert.notEqual(run(['train','groups.json','profiles.json']).status,0);
    assert.equal(run(['recognize','profiles.json','query.json','result.json']).status,0);
    assert.equal(JSON.parse(fs.readFileSync(path.join(dir,'result.json'))).presses[0].status,'MATCH');
    assert.notEqual(run(['recognize','profiles.json','query.json','result.json']).status,0);
  }finally{fs.rmSync(dir,{recursive:true});}
});

test('canonical saved chunks verified without fabricating missing pulses',()=>{
  const records=chunks(),q=fromEnvelopes(records),lib=train(groups());
  assert.equal(q.presses.length,1);assert.equal(one(lib,q).status,'MATCH');
  assert.equal(fromEnvelopes([records[0],records[2]]).presses[0].packets[0].rejected,'INCOMPLETE_SHADOW_CHUNKS');
  assert.equal(one(lib,fromEnvelopes([records[0]])).status,'INSUFFICIENT_EVIDENCE');
  assert.throws(()=>fromEnvelopes([records[0].replace('synthetic','changed')]),/HASH/);
  const overlap=JSON.parse(records[0]);overlap.payload.packet.raw[0]=-3999;
  assert.throws(()=>fromEnvelopes([...records,envelope(overlap.payload)]),/CONFLICTING/);
  const changed=JSON.parse(records[1]);changed.payload.revision=2;
  assert.throws(()=>fromEnvelopes([records[0],envelope(changed.payload)]),/MIXED/);
});

test('experiment freeze is immutable, refuses replay and keeps private models outside Git',()=>{
  const {freezeTraining,validateOnce}=require('./experiment.cjs');
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'sigvern-freeze-'));
  try{
    const gs=groups();gs.forEach((g,i)=>fs.writeFileSync(path.join(dir,i+'.json'),JSON.stringify(g.structure)));
    fs.writeFileSync(path.join(dir,'groups.json'),JSON.stringify({groups:gs.map((g,i)=>({id:g.id,structure:i+'.json',expected_presses:5}))}));
    const out=path.join(dir,'private'),manifest=path.join(dir,'queries.json');
    const dump=path.join(dir,'chunks');fs.mkdirSync(dump);chunks().forEach((s,i)=>fs.writeFileSync(path.join(dump,String(i+1).padStart(4,'0')+'-packet.json'),s));
    const groupsFile=path.join(dir,'groups.json');
    assert.throws(()=>freezeTraining(groupsFile,path.join(__dirname,'forbidden'),path.join(dir,'forbidden.json')),/OUTSIDE_REPOSITORY/);
    freezeTraining(groupsFile,out,path.join(dir,'freeze.json'));
    fs.writeFileSync(manifest,JSON.stringify({sources:[{id:'q',expected_profile:'group_0',format:'shadow-directory',path:'chunks'}],expected_total_presses:1}));
    const result=validateOnce(out,manifest);assert.equal(result.rows[0].status,'MATCH');assert.equal(result.errors.length,0);
    assert.ok(result.code_unchanged&&result.profile_unchanged);
    assert.throws(()=>validateOnce(out,manifest),/EEXIST/);
    const p=path.join(out,'profiles.json');fs.appendFileSync(p,' ');
    assert.throws(()=>validateOnce(out,manifest),/CHANGED/);
  }finally{fs.rmSync(dir,{recursive:true});}
});
