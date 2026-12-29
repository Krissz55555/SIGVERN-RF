'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const path=require('node:path'),fs=require('node:fs'),os=require('node:os');
const {spawnSync}=require('node:child_process');
const {discover}=require('../3B-5F.01/discovery.cjs');
const {analyze}=require('./features.cjs');
const {loadStructure}=require('./cli.cjs');
const {LIMITS}=require('./candidates.cjs');

const pattern=n=>Array.from({length:n},(_,i)=>(i%3===0?1:0));
function packet(sequences,{scale=1,sign=1,quality={base_valid:true,complete:true,quality_flags:0}}={}){
  const raw=sequences.flatMap(seq=>[-4000,...seq.flatMap(x=>x?[600,-200]:[200,-600]),200]).map(x=>x*scale*sign);
  return {quality,structure:discover(raw)};
}
function group(sequences){return {schema:'generic-structure-1',presses:sequences.map((seq,press)=>({press,packets:[packet([seq])]}))};}
function family(result,length,{phase=0,polarity=1,anchor='left'}={}){
  return result.hypotheses.find(h=>h.length===length&&h.phase===phase&&h.polarity===polarity&&h.anchor===anchor);
}
const clone=x=>JSON.parse(JSON.stringify(x));
function freeze(x){Object.freeze(x);for(const v of Object.values(x))if(v&&typeof v==='object'&&!Object.isFrozen(v))freeze(v);return x;}

test('discovers stable/variable fields at arbitrary lengths and positions',()=>{
  for(const n of [13,21,37]){
    const sequences=Array.from({length:4},(_,press)=>{const a=pattern(n);a[4]=press%2;return a;});
    const input=group(sequences),result=analyze(input),h=family(result,n);
    assert.equal(h.counts.variable_observed,1);assert.equal(h.positions[4].status,'variable_observed');
    assert.equal(h.counts.stable_observed,n-1);assert.equal(h.counts.uncertain,0);
    assert.equal(h.positions[4].cross_press_pairs.differences,4);
    assert.equal(h.positions[4].cross_press_pairs.agreements,2);
    assert.ok(result.hypotheses.some(h=>h.phase===1));
    assert.ok(result.uncertainties.includes('MULTIPLE_COMPETING_INTERPRETATIONS_NO_SELECTION'));
  }
});

test('repetition counts do not become independent presses or change field status',()=>{
  const sequences=Array.from({length:4},()=>pattern(17)),base=group(sequences);
  const repeated=clone(base);repeated.presses[0].packets=[packet(Array.from({length:10},()=>sequences[0]))];
  const a=family(analyze(base),17),b=family(analyze(repeated),17);
  assert.deepEqual(a.counts,b.counts);assert.equal(b.independent_press_support,4);
  assert.ok(b.positions.every(p=>p.independent_press_support===4));
  assert.ok(b.positions[0].observations.find(o=>o.press===0).covering_candidates===10);
  const onlyOne={schema:'generic-structure-1',presses:[repeated.presses[0]]};
  assert.equal(analyze(onlyOne).status,'INSUFFICIENT_EVIDENCE');
});

test('one contradictory repetition prevents a majority-vote stable claim',()=>{
  const input=group(Array.from({length:4},()=>pattern(17))),bad=pattern(17);bad[5]=1-bad[5];
  input.presses[0].packets=[packet([pattern(17),pattern(17),bad])];
  const h=family(analyze(input),17);
  assert.equal(h.positions[5].status,'uncertain');
  assert.ok(h.positions[5].uncertainties.includes('WITHIN_PRESS_CONTRADICTION'));
  assert.equal(h.positions[5].cross_press_pairs.unresolved,3);
  assert.equal(h.positions[6].status,'stable_observed');
});

test('different lengths retain left/right anchors and uncovered positions',()=>{
  const a=pattern(19),input=group([a,a.slice(1),a.slice(0,-1),a]);
  const result=analyze(input),left=family(result,19),right=family(result,19,{anchor:'right'});
  assert.ok(left&&right);assert.deepEqual(left.observed_lengths,[18,19]);
  assert.equal(left.positions[18].status,'uncertain');
  assert.ok(left.positions[18].uncertainties.includes('MISSING_PRESS_COVERAGE'));
  assert.equal(right.positions[0].status,'uncertain');
  assert.ok(right.positions[0].uncertainties.includes('MISSING_PRESS_COVERAGE'));
  assert.ok(left.candidates.some(c=>c.length===18&&c.offset===0));
  assert.ok(right.candidates.some(c=>c.length===18&&c.offset===1));
  assert.equal(input.presses[1].packets[0].structure.pulse_count,38);
});

test('local alphabet/class renumbering has no effect on feature results',()=>{
  const input=group(Array.from({length:4},()=>pattern(17))),renumbered=clone(input);
  for(const p of renumbered.presses){const s=p.packets[0].structure;
    s.timing.classes.forEach(c=>{c.id+=100;});
    for(const f of s.frames)for(const h of f.symbol_hypotheses){
      h.alphabet=h.alphabet.map(key=>key.split(':').map(n=>Number(n)+100).join(':')).reverse();
      h.sequence=h.sequence.map(v=>h.alphabet.length-1-v);
    }
  }
  const a=analyze(input),b=analyze(renumbered);
  assert.deepEqual(a.hypotheses,b.hypotheses);
});

test('metadata and group labels do not drive feature search; immutable deterministic input',()=>{
  const input=group(Array.from({length:4},()=>pattern(17))),other=clone(input);
  other.group='arbitrary-label';other.expected_fields=[999];other.presses.forEach(p=>{p.label='unrelated';});
  freeze(input);assert.deepEqual(analyze(input),analyze(input));assert.deepEqual(analyze(input),analyze(other));
});

test('polarity inversion and uniform rescaling preserve conditional field counts',()=>{
  const input=group(Array.from({length:4},()=>pattern(23))),other=clone(input);
  other.presses.forEach(p=>{p.packets=[packet([pattern(23)],{sign:-1,scale:3})];});
  assert.deepEqual(family(analyze(input),23).counts,family(analyze(other),23,{polarity:-1}).counts);
});

test('short, absent and independently unsupported observations stay insufficient',()=>{
  const short=group(Array.from({length:4},()=>pattern(6)));
  assert.equal(analyze(short).status,'INSUFFICIENT_EVIDENCE');
  assert.ok(analyze(short).rejections.every(r=>r.reason==='TOO_SHORT_FOR_FIELDS'));
  assert.equal(analyze(group([pattern(17),pattern(17)])).status,'INSUFFICIENT_EVIDENCE');
  const missing=group([pattern(17),pattern(17),pattern(17)]);missing.presses[2].packets=[];
  assert.equal(analyze(missing).status,'INSUFFICIENT_EVIDENCE');
});

test('malformed structure and duplicate physical press ids fail closed',()=>{
  const input=group([pattern(17),pattern(17),pattern(17)]);
  for(const mutate of [x=>{x.presses[1].press=0;},x=>{x.presses[0].packets[0].structure.timing.classes[0].mean=NaN;},
    x=>{x.presses[0].packets[0].structure.frames[0].symbol_hypotheses[0].sequence[0]=999;},
    x=>{x.presses=Array.from({length:LIMITS.presses+1},(_,i)=>({press:i,packets:[]}));}]){
    const c=clone(input);mutate(c);assert.throws(()=>analyze(c));
  }
});

test('candidate saturation cannot produce stable or variable claims',()=>{
  const input=group(Array.from({length:3},()=>pattern(17)));
  input.presses[0].packets=Array.from({length:34},()=>packet([pattern(17)]));
  const result=analyze(input);
  assert.equal(result.status,'INSUFFICIENT_EVIDENCE');
  assert.ok(result.uncertainties.includes('CANDIDATE_OR_SYMBOL_LIMIT'));
  assert.ok(result.hypotheses.every(h=>h.counts.stable_observed===0&&h.counts.variable_observed===0));
});

test('overlapping timing modes cannot be silently assigned a stable symbol',()=>{
  const input=group(Array.from({length:4},()=>pattern(17)));
  for(const p of input.presses)for(const c of p.packets[0].structure.timing.classes){
    if(c.polarity===1){c.min=c.mean<400?100:400;c.max=c.mean<400?450:800;}
  }
  const result=analyze(input),h=family(result,17);
  assert.equal(result.status,'INSUFFICIENT_EVIDENCE');
  assert.ok(result.timing_modes.some(m=>m.overlapping_modes.length));
  assert.ok(h.positions.every(p=>p.uncertainties.includes('AMBIGUOUS_TIMING_MAPPING')));
});

test('family, symbol and analysis budgets fail closed without selective stable claims',()=>{
  const many=group(Array.from({length:3},()=>pattern(17)));
  many.presses.forEach(p=>{p.packets=Array.from({length:13},(_,i)=>packet([pattern(17+i)]));});
  const capped=analyze(many);
  assert.ok(capped.uncertainties.includes('FAMILY_LIMIT'));assert.equal(capped.status,'INSUFFICIENT_EVIDENCE');
  const wide=group(Array.from({length:16},(_,i)=>pattern(100+i%8)));
  const budget=analyze(wide);
  assert.ok(budget.uncertainties.includes('ANALYSIS_BUDGET_LIMIT'));assert.equal(budget.hypotheses.length,0);
  const long=analyze(group(Array.from({length:3},()=>pattern(LIMITS.symbols+1))));
  assert.equal(long.status,'INSUFFICIENT_EVIDENCE');assert.ok(long.rejections.some(r=>r.reason==='SYMBOL_LIMIT'));
});

test('original training captures retain competing phases; fragmented group insufficient', {skip:!process.env.SIGVERN_PRIVATE_STRUCTURES},()=>{
  for(const label of ['RF218_A','RF218_B','DSC']){
    const input=loadStructure(path.join(process.env.SIGVERN_PRIVATE_STRUCTURES,label+'.result.json')),result=analyze(input);
    assert.equal(result.independent_press_count,5);assert.deepEqual(result,analyze(input));
    if(label==='DSC'){
      assert.equal(result.status,'INSUFFICIENT_EVIDENCE');assert.equal(result.hypotheses.length,0);
      assert.ok(input.presses.flatMap(p=>p.packets).some(k=>k.quality.base_valid===false));
    }else{
      assert.equal(result.status,'CONDITIONAL_FEATURES');
      assert.ok(result.hypotheses.some(h=>h.counts.stable_observed>0&&h.counts.variable_observed>0));
      assert.ok(result.hypotheses.some(h=>h.phase===0));assert.ok(result.hypotheses.some(h=>h.phase===1));
      assert.ok(result.hypotheses.every(h=>h.independent_press_support<=5));
    }
  }
});

test('CLI round trip; refuses overwrite and oversized files',()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'sigvern-5f02-'));
  try{
    const src=path.join(dir,'input.json'),out=path.join(dir,'out.json');
    fs.writeFileSync(src,JSON.stringify(group([pattern(17),pattern(17),pattern(17)])));
    const run=()=>spawnSync(process.execPath,[path.join(__dirname,'cli.cjs'),src,out]);
    assert.equal(run().status,0);const bytes=fs.readFileSync(out);
    assert.equal(JSON.parse(bytes).schema,'stable-features-1');
    assert.notEqual(run().status,0);assert.ok(bytes.equals(fs.readFileSync(out)));
    fs.writeFileSync(src,Buffer.alloc(LIMITS.bytes+1));assert.throws(()=>loadStructure(src),/FILE_SIZE_LIMIT/);
  }finally{fs.rmSync(dir,{recursive:true});}
});
