'use strict';
const {LIMITS,distribution,timing}=require('./timing.cjs');
function symbols(raw,tokens,begin,end) {
  const hypotheses=[];
  for(const phase of [0,1]) {
    const pairs=[],alphabet=[];let rejected=false;
    for(let i=begin+phase;i+1<end;i+=2){
      if(tokens[i]===null||tokens[i+1]===null||Math.sign(raw[i])===Math.sign(raw[i+1])){rejected=true;break;}
      const key=`${tokens[i]}:${tokens[i+1]}`;
      if(!alphabet.includes(key))alphabet.push(key);
      pairs.push({pulse_begin:i,pulse_end:i+2,key});
    }
    // A compact recurring alphabet is a symbol candidate, never a decoded bitstream.
    if(!rejected&&pairs.length>=4&&alphabet.length>=2&&alphabet.length<=8&&pairs.length>=2*alphabet.length){
      alphabet.sort();hypotheses.push({phase,alphabet,sequence:pairs.map(p=>alphabet.indexOf(p.key)),pulse_begin:begin+phase,pulse_end:begin+phase+2*pairs.length,unpaired_pulses:(end-begin)-2*pairs.length});
    }
  }
  return hypotheses;
}
function repeats(tokens) {
  const out=[];let capped=false;
  // Every lag is considered once; at most n*(n-1)/2 token comparisons.
  for(let lag=8;lag<=tokens.length-8;lag++){
    let run=0;
    for(let i=0;i<tokens.length-lag;i++){
      run=tokens[i]!==null&&tokens[i]===tokens[i+lag]?run+1:0;
      if(run&&(i+lag+1===tokens.length||tokens[i+1]===null||tokens[i+1]!==tokens[i+lag+1])){
        const length=Math.min(run,lag);
        if(length>=8){
          const candidate={first_begin:i-run+1,second_begin:i-run+1+lag,length,lag,evidence:'same_capture_only'};
          // Keep the longest observations instead of letting short early lags
          // consume the output budget. Working storage stays fixed at 64 entries.
          if(out.length<LIMITS.repeats)out.push(candidate);
          else {
            capped=true;
            if(length>out.at(-1).length)out[out.length-1]=candidate;
          }
          out.sort((a,b)=>b.length-a.length||a.first_begin-b.first_begin||a.lag-b.lag);
        }
      }
    }
  }
  return {sections:out,capped};
}
function discover(raw) {
  if(!Array.isArray(raw)||raw.length>LIMITS.pulses||raw.some(v=>!Number.isSafeInteger(v)||v===0||Math.abs(v)>10000000))throw Error('INVALID_OR_OVERSIZE_RAW');
  const t=timing(raw),uncertainties=[...t.uncertainties];
  if(raw.length<8)uncertainties.push('INSUFFICIENT_PULSES');
  const polarity_breaks=[];
  for(let i=1;i<raw.length;i++)if(Math.sign(raw[i])===Math.sign(raw[i-1]))polarity_breaks.push(i);
  if(polarity_breaks.length)uncertainties.push('POLARITY_DISCONTINUITY');
  const median=distribution(raw.map(Math.abs))?.median||0;
  const sync_candidates=[];
  raw.forEach((v,i)=>{if(Math.abs(v)>median*3)sync_candidates.push({index:i,polarity:Math.sign(v),duration_us:Math.abs(v),reason:'duration_above_3x_median'});});
  // Split only at observed long pulses or polarity discontinuities; never repair RAW.
  const boundaries=[...new Set([0,raw.length,...sync_candidates.flatMap(x=>[x.index,x.index+1]),...polarity_breaks])].sort((a,b)=>a-b);
  const frames=[];
  for(let i=0;i+1<boundaries.length;i++){
    const begin=boundaries[i],end=boundaries[i+1];if(end-begin<2)continue;
    if(frames.length===LIMITS.frames){uncertainties.push('FRAME_LIMIT');break;}
    frames.push({begin,end,status:'candidate_fragment',left_boundary:begin===0?'capture_edge':'observed_boundary',right_boundary:end===raw.length?'capture_edge':'observed_boundary',symbol_hypotheses:symbols(raw,t.tokens,begin,end)});
  }
  const repeated=repeats(t.tokens);if(repeated.capped)uncertainties.push('REPEAT_OUTPUT_LIMIT');
  uncertainties.push('FRAME_COMPLETENESS_UNPROVEN','PAIR_PHASE_AND_SYMBOL_MEANING_UNRESOLVED');
  if(!frames.some(f=>f.symbol_hypotheses.length))uncertainties.push('NO_SUPPORTED_PAIR_ALPHABET');
  return {pulse_count:raw.length,polarity:{representation:'signed_duration; electrical_level_unverified',positive:raw.filter(x=>x>0).length,negative:raw.filter(x=>x<0).length,breaks:polarity_breaks},timing:t,sync_candidates,frames,repeated_sections:repeated.sections,uncertainties};
}
module.exports={discover,symbols,repeats};
