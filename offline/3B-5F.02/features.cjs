'use strict';
const {LIMITS,validate,timingDictionary,extract,qualityOf}=require('./candidates.cjs');
function compatible(c,f){return c.phase===f.phase&&c.polarity===f.polarity&&Math.abs(c.length-f.length)<=LIMITS.maxLengthDifference&&Math.min(c.length,f.length)/Math.max(c.length,f.length)>=LIMITS.minLengthRatio;}
function fields(positions){
  const out=[];
  for(const p of positions){
    let last=out.at(-1);
    if(!last||last.status!==p.status){last={begin:p.index,end:p.index,status:p.status};out.push(last);}
    last.end=p.index+1;
  }
  return out;
}
function analyzeFamily(f,candidates,pressIds,forceUncertain){
  const selected=candidates.filter(c=>compatible(c,f));
  const evidence=selected.map(c=>({press:c.press,packet:c.packet,frame:c.frame,phase:c.phase,length:c.length,
    offset:f.anchor==='left'?0:f.length-c.length,pulse_begin:c.pulse_begin,pulse_end:c.pulse_end,
    boundary:c.boundary,quality:c.quality,upstream_uncertainties:c.upstream_uncertainties,repeated_section_support:c.repeated_section_support}));
  const byPress=new Map(pressIds.map(p=>[p,[]]));
  selected.forEach((c,ref)=>byPress.get(c.press).push({c,ref}));
  const positions=[];
  for(let index=0;index<f.length;index++){
    const observations=pressIds.map(press=>{
      const values=new Map();let unknown=0,covering=0;
      byPress.get(press).forEach(({c,ref})=>{
        const offset=f.anchor==='left'?0:f.length-c.length,at=index-offset;
        if(at<0||at>=c.length)return;
        covering++;
        const key=c.sequence[at];if(key===null){unknown++;return;}
        if(!values.has(key))values.set(key,{symbol:key,observations:0,candidate_refs:[],refs_truncated:false});
        const v=values.get(key);v.observations++;
        if(v.candidate_refs.length<LIMITS.referencesPerValue)v.candidate_refs.push(ref);else v.refs_truncated=true;
      });
      return {press,covering_candidates:covering,unmapped_observations:unknown,values:[...values.values()].sort((a,b)=>a.symbol<b.symbol?-1:a.symbol>b.symbol?1:0)};
    });
    const unambiguous=observations.filter(o=>o.values.length===1&&o.unmapped_observations===0);
    const distinct=[...new Set(unambiguous.map(o=>o.values[0].symbol))].sort();
    const uncertain=[];
    if(forceUncertain)uncertain.push('SEARCH_OR_CANDIDATE_LIMIT');
    if(pressIds.length<LIMITS.minPresses)uncertain.push('INSUFFICIENT_INDEPENDENT_PRESSES');
    if(observations.some(o=>o.covering_candidates===0))uncertain.push('MISSING_PRESS_COVERAGE');
    if(observations.some(o=>o.values.length>1))uncertain.push('WITHIN_PRESS_CONTRADICTION');
    if(observations.some(o=>o.unmapped_observations>0))uncertain.push('AMBIGUOUS_TIMING_MAPPING');
    let status='uncertain';
    if(!uncertain.length&&unambiguous.length===pressIds.length)status=distinct.length===1?'stable_observed':'variable_observed';
    const pairs={agreements:0,differences:0,unresolved:0};
    for(let a=0;a<observations.length;a++)for(let b=a+1;b<observations.length;b++){
      const x=observations[a],y=observations[b];
      if(x.values.length!==1||y.values.length!==1||x.unmapped_observations||y.unmapped_observations)pairs.unresolved++;
      else if(x.values[0].symbol===y.values[0].symbol)pairs.agreements++;else pairs.differences++;
    }
    positions.push({index,status,independent_press_support:unambiguous.length,distinct_symbols:distinct,
      cross_press_pairs:pairs,uncertainties:uncertain,observations});
  }
  const counts={stable_observed:0,variable_observed:0,uncertain:0};positions.forEach(p=>counts[p.status]++);
  const support=new Set(selected.map(c=>c.press)).size;
  return {...f,status:support<LIMITS.minPresses||!counts.stable_observed&&!counts.variable_observed?'INSUFFICIENT_EVIDENCE':'CONDITIONAL_FEATURES',
    independent_press_support:support,observed_lengths:[...new Set(selected.map(c=>c.length))].sort((a,b)=>a-b),
    alignment:'boundary_anchored_without_insertions_or_reconstruction',counts,fields:fields(positions),positions,candidates:evidence,
    uncertainties:['CONDITIONAL_ON_PHASE_LENGTH_AND_BOUNDARY_ANCHOR','INTERNAL_INSERTIONS_DELETIONS_NOT_ALIGNED','FRAME_COMPLETENESS_UNPROVEN']};
}
function analyze(input){
  validate(input);
  const {modes,mapping}=timingDictionary(input),{candidates,rejections,exhausted}=extract(input,mapping);
  const pressIds=input.presses.map(p=>p.press).sort((a,b)=>a-b);
  const descriptors=[...new Map(candidates.map(c=>[`${c.phase}/${c.polarity}/${c.length}`,{phase:c.phase,polarity:c.polarity,length:c.length}])).values()]
    .sort((a,b)=>a.phase-b.phase||a.polarity-b.polarity||a.length-b.length);
  const families=[];let capped=false;
  for(const d of descriptors){
    const lengths=new Set(candidates.filter(c=>compatible(c,d)).map(c=>c.length));
    for(const anchor of lengths.size>1?['left','right']:['left']){
      if(families.length===LIMITS.families){capped=true;continue;}
      families.push({...d,anchor});
    }
  }
  const work={position_press_cells:families.reduce((n,f)=>n+f.length*pressIds.length,0),
    aligned_symbol_cells:families.reduce((n,f)=>n+f.length*candidates.filter(c=>compatible(c,f)).length,0)};
  const budgetExceeded=work.position_press_cells>LIMITS.positionPressBudget||work.aligned_symbol_cells>LIMITS.alignedSymbolBudget;
  const hypotheses=budgetExceeded?[]:families.map(f=>analyzeFamily(f,candidates,pressIds,exhausted||capped));
  const uncertainties=['STABILITY_IS_OBSERVED_IN_THIS_TRAINING_GROUP_ONLY','NO_PROTOCOL_OR_SYMBOL_MEANING_INFERRED'];
  if(exhausted)uncertainties.push('CANDIDATE_OR_SYMBOL_LIMIT');
  if(capped)uncertainties.push('FAMILY_LIMIT');
  if(budgetExceeded)uncertainties.push('ANALYSIS_BUDGET_LIMIT');
  if(hypotheses.length>1)uncertainties.push('MULTIPLE_COMPETING_INTERPRETATIONS_NO_SELECTION');
  if(!families.length)uncertainties.push('NO_COMPARABLE_SYMBOL_SECTIONS');
  if(hypotheses.some(h=>h.counts.uncertain))uncertainties.push('MISSING_OR_CONTRADICTORY_POSITION_EVIDENCE');
  return {schema:'stable-features-1',upstream_schema:input.schema,source_sha256:input.source_sha256,
    status:hypotheses.some(h=>h.status==='CONDITIONAL_FEATURES')?'CONDITIONAL_FEATURES':'INSUFFICIENT_EVIDENCE',
    independent_press_count:pressIds.length,limits:LIMITS,work,timing_modes:modes,
    candidate_count:candidates.length,
    press_evidence:input.presses.map(p=>({press:p.press,independent_sample_count:1,
      retained_candidates:candidates.filter(c=>c.press===p.press).length,
      packets:p.packets.map((k,packet)=>({packet,quality:qualityOf(k),rejected:k.rejected,
        pulse_count:k.structure?.pulse_count,frame_candidates:k.structure?.frames.length,
        symbol_candidate_lengths:k.structure?[...new Set(k.structure.frames.flatMap(f=>f.symbol_hypotheses.map(h=>h.sequence.length)))].sort((a,b)=>a-b):[],
        upstream_uncertainties:k.structure?.uncertainties||[]}))})),
    rejections,uncertainties,hypotheses};
}
module.exports={analyze,analyzeFamily,compatible};
