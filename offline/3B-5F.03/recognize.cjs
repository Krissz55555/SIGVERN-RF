'use strict';
const {RULES,validateLibrary}=require('./model.cjs');
const {validate,extract,qualityOf}=require('../3B-5F.02/candidates.cjs');
const {compatible}=require('../3B-5F.02/features.cjs');

function mapTiming(lib,input){
  const mapping=new Map(),evidence=[];
  for(const p of input.presses)for(let packet=0;packet<p.packets.length;packet++){
    for(const c of p.packets[packet].structure?.timing.classes||[]){
      const possible=lib.timing_modes.filter(m=>m.polarity===c.polarity&&
        c.mean>=m.mean_min/RULES.timingRatio&&c.mean<=m.mean_max*RULES.timingRatio).map(m=>m.id);
      mapping.set(`${p.press}/${packet}/${c.id}`,possible.length===1?possible[0]:null);
      evidence.push({press:p.press,packet,local_class:c.id,possible_modes:possible,
        status:possible.length===1?'MAPPED':possible.length?'AMBIGUOUS_TIMING':'UNMAPPED_TIMING'});
    }
  }
  return {mapping,evidence};
}
function evaluateTemplate(t,candidates,budget){
  const observations=[];
  for(let ref=0;ref<candidates.length;ref++){
    const c=candidates[ref];if(!compatible(c,t))continue;
    let known=0,missing=0,differences=0;
    const offset=t.anchor==='left'?0:t.length-c.length;
    for(let i=t.begin;i<t.end;i++){
      if(++budget.used>RULES.maxComparisons)throw Error('RECOGNITION_WORK_LIMIT');
      const at=i-offset,s=at>=0&&at<c.length?c.sequence[at]:null;
      if(s===null){missing++;continue;}known++;
      if(s!==t.symbols[i-t.begin])differences++;
    }
    const covered=known>=Math.ceil(t.symbols.length*RULES.partialCoverage);
    const status=!missing&&!differences?'EXACT':covered&&differences?'CONTRADICTED':covered?'PARTIAL':'INSUFFICIENT';
    observations.push({candidate:ref,packet:c.packet,frame:c.frame,phase:c.phase,length:c.length,
      known,missing,differences,status,repeated_section_support:c.repeated_section_support});
  }
  const counts={EXACT:0,CONTRADICTED:0,PARTIAL:0,INSUFFICIENT:0};observations.forEach(o=>counts[o.status]++);
  const status=counts.EXACT&&counts.CONTRADICTED?'CONFLICT':counts.EXACT?'EXACT':counts.PARTIAL?'PARTIAL':counts.CONTRADICTED?'CONTRADICTED':'INSUFFICIENT';
  return {phase:t.phase,polarity:t.polarity,length:t.length,anchor:t.anchor,begin:t.begin,end:t.end,
    distinctive:t.distinctive,status,counts,observations};
}
function evaluateProfile(p,candidates,budget){
  const templates=p.templates.map(t=>evaluateTemplate(t,candidates,budget));
  const qualified=templates.filter(t=>t.distinctive),states=new Set(qualified.map(t=>t.status));
  let status='INSUFFICIENT_EVIDENCE';
  if(states.has('CONFLICT')||states.has('PARTIAL')||states.has('EXACT')&&states.has('CONTRADICTED'))status='AMBIGUOUS';
  else if(states.has('EXACT'))status='MATCH';
  else if(states.has('CONTRADICTED'))status='UNKNOWN';
  return {profile:p.id,status,qualified_templates:qualified.length,
    non_discriminating_exact:templates.filter(t=>!t.distinctive&&t.status==='EXACT').length,templates};
}
function recognize(lib,input){
  validateLibrary(lib);validate(input);
  const {mapping,evidence}=mapTiming(lib,input),extracted=extract(input,mapping);
  const budget={used:0},presses=[];
  for(const press of input.presses){
    const candidates=extracted.candidates.filter(c=>c.press===press.press);
    const reasons=[];let profiles=[];
    if(extracted.exhausted)reasons.push('CANDIDATE_OR_SYMBOL_LIMIT');
    if(!candidates.length)reasons.push('NO_SUPPORTED_SYMBOL_SECTION');
    if(!reasons.length){
      try{profiles=lib.profiles.map(p=>evaluateProfile(p,candidates,budget));}
      catch(e){if(e.message!=='RECOGNITION_WORK_LIMIT')throw e;reasons.push(e.message);}
    }
    const matches=profiles.filter(p=>p.status==='MATCH'),ambiguous=profiles.some(p=>p.status==='AMBIGUOUS');
    let status='INSUFFICIENT_EVIDENCE',matched_profile=null;
    if(!reasons.length){
      if(matches.length>1||ambiguous){status='AMBIGUOUS';reasons.push('COMPETING_OR_INCOMPLETE_PROFILE_EVIDENCE');}
      else if(matches.length===1){status='MATCH';matched_profile=matches[0].profile;}
      else if(profiles.filter(p=>p.non_discriminating_exact>0).length>1){status='AMBIGUOUS';reasons.push('ONLY_SHARED_NON_DISCRIMINATING_FEATURES');}
      else if(profiles.some(p=>p.status==='UNKNOWN'))status='UNKNOWN';
      else reasons.push('NO_DECISIVE_PROFILE_EVIDENCE');
    }
    presses.push({press:press.press,independent_sample_count:1,status,matched_profile,
      candidate_count:candidates.length,reasons,profiles,
      packet_quality:press.packets.map((p,packet)=>({packet,quality:qualityOf(p),rejected:p.rejected})),
      timing:evidence.filter(e=>e.press===press.press)});
  }
  return {schema:'learned-recognition-1',presses,work_units:budget.used,
    limitations:['ONE_RESULT_PER_PHYSICAL_PRESS','CONDITIONAL_STRUCTURAL_RECOGNITION_ONLY','NO_PROTOCOL_IDENTITY_OR_REPLAY_CLAIM']};
}
module.exports={recognize,mapTiming,evaluateTemplate};
