'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {discover}=require('./discovery.cjs');
const {LIMITS}=require('./timing.cjs');
const {load}=require('./io.cjs');
test('arbitrary frame sizes, signs and timing scales',()=>{
  for(const size of [11,19,43])for(const scale of [1,3])for(const sign of [-1,1]){
    const body=Array.from({length:size},(_,i)=>i%3?[200,-600]:[600,-200]).flat().map(x=>x*scale*sign);
    const raw=[-4000*scale*sign,...body,-4000*scale*sign,...body];
    const r=discover(raw);
    assert.equal(r.sync_candidates.length,2);
    assert.ok(r.frames.some(f=>f.symbol_hypotheses.some(h=>h.sequence.length===size)));
    assert.ok(r.repeated_sections.some(s=>s.length>=body.length));
    assert.equal(r.pulse_count,raw.length);
  }
});
test('input immutable; deterministic; no missing pulse repair',()=>{
  const raw=Object.freeze([200,-600,600,-200,200,-600,600,-200,200,600,-200]);
  const r=discover(raw);assert.deepEqual(r,discover(raw));assert.deepEqual(r.polarity.breaks,[9]);
  for(const f of r.frames)for(const h of f.symbol_hypotheses)assert.ok(h.pulse_end<=f.end);
  assert.equal(r.pulse_count,11);
});
test('bounds and invalid values fail closed',()=>{
  for(const raw of [[0],[NaN],[1.5],Array(LIMITS.pulses+1).fill(1),[10000001]])assert.throws(()=>discover(raw));
  assert.ok(discover([]).uncertainties.includes('INSUFFICIENT_PULSES'));
  const r=discover(Array.from({length:LIMITS.pulses},(_,i)=>i%2?-200:200));
  assert.ok(r.repeated_sections.length<=LIMITS.repeats);
  assert.ok(r.uncertainties.includes('REPEAT_OUTPUT_LIMIT'));
});
test('both phases retained, symbols are not assigned bit meanings',()=>{
  const r=discover(Array.from({length:20},(_,i)=>i%2?[200,-600]:[600,-200]).flat());
  assert.equal(r.frames[0].symbol_hypotheses.length,2);
});
test('fragment quality and physical sample grouping preserved on old training captures', {skip:!process.env.SIGVERN_PRIVATE_FIXTURES},()=>{
  for(const name of ['RF218_A','RF218_B','DSC']){
    const r=load(require('node:path').join(process.env.SIGVERN_PRIVATE_FIXTURES,name+'.json'));
    assert.equal(r.independent_sample_count,5);
    assert.ok(r.presses.every(p=>p.independent_sample_count===1));
    assert.ok(r.presses.every(p=>p.packets.every(k=>k.structure)));
    if(name!=='DSC')assert.ok(r.presses.every(p=>p.packets.some(k=>k.structure.repeated_sections.some(s=>s.length>=16))));
    assert.deepEqual(r,load(require('node:path').join(process.env.SIGVERN_PRIVATE_FIXTURES,name+'.json')));
    if(name==='DSC')assert.ok(r.presses.some(p=>p.packets.some(k=>k.quality.base_valid===false)));
  }
});
