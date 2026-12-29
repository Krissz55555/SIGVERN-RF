'use strict';
const {analyze,analyzeFamily}=require('../3B-5F.02/features.cjs');
const {validate,timingDictionary,extract}=require('../3B-5F.02/candidates.cjs');
const RULES=Object.freeze({version:'learned-profile-rules-1',minPresses:3,minStableBlock:8,
  minDiscriminatingPositions:2,timingRatio:1.2,partialCoverage:.75,maxProfiles:8,
  maxTemplates:64,maxModes:64,maxComparisons:2000000,maxFileBytes:4*1024*1024});
const badLimits=xs=>xs.some(x=>/^(?:FAMILY_LIMIT|CANDIDATE_OR_SYMBOL_LIMIT|ANALYSIS_BUDGET_LIMIT)$/.test(x));
const descriptor=h=>({phase:h.phase,polarity:h.polarity,length:h.length,anchor:h.anchor});
// Stability within one group does not prove separation from any other group.
const provenDistinctive=contrasts=>contrasts.length>0&&contrasts.every(c=>c.established);

function train(groups){
  if(!Array.isArray(groups)||!groups.length||groups.length>RULES.maxProfiles)throw Error('PROFILE_GROUP_LIMIT');
  const ids=new Set(),merged={schema:'generic-structure-1',presses:[]},prepared=[];
  for(const g of groups){
    if(typeof g.id!=='string'||! /^[A-Za-z0-9_-]{1,48}$/.test(g.id)||ids.has(g.id))throw Error('INVALID_OR_DUPLICATE_PROFILE_ID');
    ids.add(g.id);validate(g.structure);
    const pressIds=[];
    for(const p of g.structure.presses){const press=merged.presses.length;pressIds.push(press);merged.presses.push({...p,press});}
    prepared.push({id:g.id,pressIds,structure:g.structure,features:analyze(g.structure)});
  }
  validate(merged);
  const {modes,mapping}=timingDictionary(merged);
  if(modes.length>RULES.maxModes)throw Error('TIMING_MODE_LIMIT');
  const extracted=extract(merged,mapping);
  const profiles=[];let totalTemplates=0;
  for(const g of prepared){
    const templates=[],rejections=[];
    const ownCandidates=extracted.candidates.filter(c=>g.pressIds.includes(c.press));
    if(extracted.exhausted||badLimits(g.features.uncertainties))rejections.push('TRAINING_RESOURCE_LIMIT');
    if(g.pressIds.length<RULES.minPresses)rejections.push('INSUFFICIENT_INDEPENDENT_PRESSES');
    if(!rejections.length)for(const discovered of g.features.hypotheses){
      const d=descriptor(discovered),h=analyzeFamily(d,ownCandidates,g.pressIds,false);
      for(const field of h.fields){
        if(field.status!=='stable_observed'||field.end-field.begin<RULES.minStableBlock)continue;
        if(++totalTemplates>RULES.maxTemplates)throw Error('TEMPLATE_LIMIT');
        const symbols=h.positions.slice(field.begin,field.end).map(p=>p.distinct_symbols[0]);
        const contrasts=[];
        for(const other of prepared){
          if(other===g)continue;
          const otherCandidates=extracted.candidates.filter(c=>other.pressIds.includes(c.press));
          const compared=analyzeFamily(d,otherCandidates,other.pressIds,extracted.exhausted||badLimits(other.features.uncertainties));
          const differences=[];
          for(let index=field.begin;index<field.end;index++){
            const p=compared.positions[index];
            if(p.status==='stable_observed'&&p.distinct_symbols[0]!==symbols[index-field.begin])differences.push(index);
          }
          contrasts.push({profile:other.id,stable_differences:differences,
            independent_press_support:compared.independent_press_support,
            established:differences.length>=RULES.minDiscriminatingPositions});
        }
        templates.push({...d,begin:field.begin,end:field.end,symbols,
          independent_press_support:g.pressIds.length,training_counts:h.counts,
          contrasts,distinctive:provenDistinctive(contrasts)});
      }
    }
    if(!templates.length)rejections.push('NO_SUPPORTED_STABLE_BLOCK');
    profiles.push({id:g.id,training_press_count:g.pressIds.length,training_source_sha256:g.structure.source_sha256,
      status:templates.length?'LEARNED_CONDITIONAL_PROFILE':'INSUFFICIENT_EVIDENCE',templates,rejections});
  }
  const active=new Set(profiles.flatMap(p=>p.templates.flatMap(t=>t.symbols.flatMap(s=>s.split(':').map(Number)))));
  return {schema:'learned-profile-library-1',rules:{...RULES},training_press_count:merged.presses.length,
    timing_modes:modes.filter(m=>active.has(m.id)).map(m=>({id:m.id,polarity:m.polarity,
      mean_min:m.mean_min,mean_max:m.mean_max,independent_press_support:m.independent_press_support})),profiles,
    limitations:['OBSERVED_TRAINING_STABILITY_ONLY','PHASE_AND_BOUNDARY_CONDITIONAL',
      'NO_PROTOCOL_IDENTITY_OR_REPLAY_CLAIM','REPETITIONS_ARE_NOT_INDEPENDENT_TRAINING_PRESSES']};
}

function validateLibrary(lib){
  if(lib?.schema!=='learned-profile-library-1'||JSON.stringify(lib.rules)!==JSON.stringify(RULES))throw Error('UNSUPPORTED_PROFILE_SCHEMA_OR_RULES');
  if(!Array.isArray(lib.profiles)||!lib.profiles.length||lib.profiles.length>RULES.maxProfiles||
     !Array.isArray(lib.timing_modes)||lib.timing_modes.length>RULES.maxModes)throw Error('INVALID_PROFILE_BOUNDS');
  const modeIds=new Set(),profileIds=new Set();let templates=0;
  for(const m of lib.timing_modes){
    if(!Number.isSafeInteger(m.id)||modeIds.has(m.id)||![-1,1].includes(m.polarity)||
       ![m.mean_min,m.mean_max].every(n=>Number.isFinite(n)&&n>0&&n<=10000000)||m.mean_min>m.mean_max||
       !Number.isSafeInteger(m.independent_press_support)||m.independent_press_support<RULES.minPresses||m.independent_press_support>32)throw Error('INVALID_PROFILE_TIMING');
    modeIds.add(m.id);
  }
  for(const p of lib.profiles){
    if(typeof p.id!=='string'||! /^[A-Za-z0-9_-]{1,48}$/.test(p.id)||profileIds.has(p.id)||
       !Number.isSafeInteger(p.training_press_count)||p.training_press_count<0||p.training_press_count>32||!Array.isArray(p.templates))throw Error('INVALID_PROFILE');
    profileIds.add(p.id);templates+=p.templates.length;
    if(templates>RULES.maxTemplates)throw Error('TEMPLATE_LIMIT');
    for(const t of p.templates){
      if(![0,1].includes(t.phase)||![-1,1].includes(t.polarity)||!['left','right'].includes(t.anchor)||
         ![t.begin,t.end,t.length].every(Number.isSafeInteger)||t.begin<0||t.end>t.length||t.length>256||
         t.end-t.begin<RULES.minStableBlock||!Array.isArray(t.symbols)||t.symbols.length!==t.end-t.begin||typeof t.distinctive!=='boolean'||
         p.training_press_count<RULES.minPresses||t.independent_press_support!==p.training_press_count)throw Error('INVALID_TEMPLATE');
      for(const s of t.symbols)if(typeof s!=='string'||! /^\d+:\d+$/.test(s)||s.split(':').some(v=>!modeIds.has(Number(v))))throw Error('INVALID_TEMPLATE_SYMBOL');
    }
  }
  for(const p of lib.profiles)for(const t of p.templates){
    if(!Array.isArray(t.contrasts)||t.contrasts.length!==lib.profiles.length-1||
       new Set(t.contrasts.map(c=>c.profile)).size!==t.contrasts.length)throw Error('INVALID_TEMPLATE_CONTRASTS');
    for(const c of t.contrasts){
      if(!profileIds.has(c.profile)||c.profile===p.id||!Array.isArray(c.stable_differences)||c.stable_differences.length>t.symbols.length||
         new Set(c.stable_differences).size!==c.stable_differences.length||c.stable_differences.some(i=>!Number.isSafeInteger(i)||i<t.begin||i>=t.end)||
         c.established!==(c.stable_differences.length>=RULES.minDiscriminatingPositions))throw Error('INVALID_TEMPLATE_CONTRASTS');
    }
    if(t.distinctive!==provenDistinctive(t.contrasts))throw Error('INVALID_TEMPLATE_DISTINCTIVENESS');
  }
}
module.exports={RULES,train,validateLibrary};
