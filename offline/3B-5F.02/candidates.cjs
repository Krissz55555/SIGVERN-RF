'use strict';
const LIMITS=Object.freeze({presses:32,packets:128,classesPerPacket:16,candidatesPerPress:64,
  families:32,totalCandidates:512,symbols:256,minSymbols:8,minPresses:3,maxLengthDifference:8,minLengthRatio:.75,
  positionPressBudget:32768,alignedSymbolBudget:2000000,
  timingMeanRatio:1.35,referencesPerValue:4,bytes:4*1024*1024});

function qualityOf(packet){
  const q=packet.quality||{},out={};
  for(const key of ['base_valid','complete','quality_flags','rejection_reason','finalize_reason']){
    if(q[key]!==undefined)out[key]=q[key];
  }
  return out;
}

function validate(input){
  if(input?.schema!=='generic-structure-1'||!Array.isArray(input.presses)||input.presses.length>LIMITS.presses)throw Error('INVALID_STRUCTURE_SCHEMA_OR_PRESS_LIMIT');
  if(input.source_sha256!==undefined&&(typeof input.source_sha256!=='string'||! /^[0-9a-f]{64}$/.test(input.source_sha256)))throw Error('INVALID_SOURCE_HASH');
  const ids=new Set();let packets=0;
  for(const p of input.presses){
    if(!Number.isSafeInteger(p.press)||ids.has(p.press))throw Error('DUPLICATE_OR_INVALID_PHYSICAL_PRESS');
    ids.add(p.press);
    if(!Array.isArray(p.packets)||(packets+=p.packets.length)>LIMITS.packets)throw Error('PACKET_LIMIT');
    for(const k of p.packets){
      const q=qualityOf(k);
      if(['base_valid','complete'].some(key=>q[key]!==undefined&&typeof q[key]!=='boolean')||
         q.quality_flags!==undefined&&(!Number.isSafeInteger(q.quality_flags)||q.quality_flags<0)||
         ['rejection_reason','finalize_reason'].some(key=>q[key]!==undefined&&(typeof q[key]!=='string'||q[key].length>160))||
         k.rejected!==undefined&&(typeof k.rejected!=='string'||k.rejected.length>160))throw Error('INVALID_QUALITY_METADATA');
      const s=k.structure;if(!s)continue;
      if(!Number.isSafeInteger(s.pulse_count)||s.pulse_count<0||s.pulse_count>2048||
         !Array.isArray(s.timing?.classes)||s.timing.classes.length>LIMITS.classesPerPacket||
         !Array.isArray(s.frames)||s.frames.length>128||!Array.isArray(s.repeated_sections)||s.repeated_sections.length>64)throw Error('INVALID_STRUCTURE_BOUNDS');
      if(s.uncertainties!==undefined&&(!Array.isArray(s.uncertainties)||s.uncertainties.length>32||s.uncertainties.some(x=>typeof x!=='string'||x.length>160)))throw Error('INVALID_UNCERTAINTY_METADATA');
      for(const r of s.repeated_sections){
        if(![r.first_begin,r.second_begin,r.length].every(Number.isSafeInteger)||r.first_begin<0||r.second_begin<0||r.length<1||r.first_begin+r.length>s.pulse_count||r.second_begin+r.length>s.pulse_count)throw Error('INVALID_REPEAT_RANGE');
      }
      const classIds=new Set();
      for(const c of s.timing.classes){
        if(!Number.isSafeInteger(c.id)||classIds.has(c.id)||![-1,1].includes(c.polarity)||
           ![c.min,c.mean,c.max].every(x=>Number.isFinite(x)&&x>0&&x<=10000000)||c.min>c.mean||c.mean>c.max)throw Error('INVALID_TIMING_CLASS');
        classIds.add(c.id);
      }
      for(const f of s.frames){
        if(!Number.isSafeInteger(f.begin)||!Number.isSafeInteger(f.end)||f.begin<0||f.end> s.pulse_count||f.begin>=f.end||!Array.isArray(f.symbol_hypotheses)||f.symbol_hypotheses.length>2)throw Error('INVALID_FRAME');
        if(!['capture_edge','observed_boundary'].includes(f.left_boundary)||!['capture_edge','observed_boundary'].includes(f.right_boundary))throw Error('INVALID_FRAME_BOUNDARY');
        for(const h of f.symbol_hypotheses){
          if(![0,1].includes(h.phase)||!Array.isArray(h.alphabet)||h.alphabet.length>8||!Array.isArray(h.sequence)||h.sequence.length>1024||
             h.pulse_begin!==f.begin+h.phase||h.pulse_end!==h.pulse_begin+2*h.sequence.length||h.pulse_end>f.end||
             h.sequence.some(x=>!Number.isSafeInteger(x)||x<0||x>=h.alphabet.length)||
             h.alphabet.some(x=>typeof x!=='string'||!/^\d+:\d+$/.test(x)||x.split(':').some(y=>!classIds.has(Number(y)))))throw Error('INVALID_SYMBOL_HYPOTHESIS');
        }
      }
    }
  }
}

function timingDictionary(input){
  const entries=[];
  input.presses.forEach(p=>p.packets.forEach((k,packet)=>k.structure?.timing.classes.forEach(c=>entries.push({...c,press:p.press,packet}))));
  entries.sort((a,b)=>a.polarity-b.polarity||a.mean-b.mean||a.press-b.press||a.packet-b.packet||a.id-b.id);
  const modes=[];let m;
  for(const e of entries){
    if(!m||m.polarity!==e.polarity||e.mean>m.mean_min*LIMITS.timingMeanRatio){
      m={id:modes.length,polarity:e.polarity,mean_min:e.mean,mean_max:e.mean,min:e.min,max:e.max,members:[]};modes.push(m);
    }
    m.mean_max=e.mean;m.min=Math.min(m.min,e.min);m.max=Math.max(m.max,e.max);
    m.members.push({press:e.press,packet:e.packet,local_class:e.id});
  }
  const mapping=new Map();
  for(const mode of modes){
    mode.independent_press_support=new Set(mode.members.map(e=>e.press)).size;
    mode.status=mode.independent_press_support>=LIMITS.minPresses?'observed_across_presses':'insufficient_independent_support';
    mode.overlapping_modes=modes.filter(o=>o.id!==mode.id&&o.polarity===mode.polarity&&Math.max(o.min,mode.min)<=Math.min(o.max,mode.max)).map(o=>o.id);
    for(const e of mode.members)mapping.set(`${e.press}/${e.packet}/${e.local_class}`,mode.overlapping_modes.length?null:mode.id);
  }
  return {modes,mapping};
}

function extract(input,mapping){
  const candidates=[],rejections=[];let exhausted=false;
  for(const p of input.presses){
    let count=0;
    for(let packet=0;packet<p.packets.length;packet++){
      const k=p.packets[packet],s=k.structure;
      if(!s){rejections.push({press:p.press,packet,reason:k.rejected||'NO_STRUCTURE'});continue;}
      for(let frame=0;frame<s.frames.length;frame++){
        const f=s.frames[frame];
        for(const h of f.symbol_hypotheses){
          if(h.sequence.length<LIMITS.minSymbols||h.sequence.length>LIMITS.symbols){
            rejections.push({press:p.press,packet,frame,phase:h.phase,reason:h.sequence.length<LIMITS.minSymbols?'TOO_SHORT_FOR_FIELDS':'SYMBOL_LIMIT',length:h.sequence.length});
            if(h.sequence.length>LIMITS.symbols)exhausted=true;
            continue;
          }
          if(++count>LIMITS.candidatesPerPress||candidates.length===LIMITS.totalCandidates){exhausted=true;continue;}
          const classes=new Map(s.timing.classes.map(c=>[c.id,c]));
          const pairKeys=h.alphabet.map(key=>{
            const ids=key.split(':').map(Number);
            if(classes.get(ids[0]).polarity===classes.get(ids[1]).polarity)return null;
            const mapped=ids.map(id=>mapping.get(`${p.press}/${packet}/${id}`));
            return mapped.some(id=>id===null||id===undefined)?null:mapped.join(':');
          });
          const firstClass=Number(h.alphabet[h.sequence[0]].split(':')[0]);
          candidates.push({press:p.press,packet,frame,phase:h.phase,polarity:classes.get(firstClass).polarity,
            length:h.sequence.length,sequence:h.sequence.map(i=>pairKeys[i]),pulse_begin:h.pulse_begin,pulse_end:h.pulse_end,
            boundary:{left:f.left_boundary,right:f.right_boundary},quality:qualityOf(k),
            upstream_uncertainties:s.uncertainties||[],
            repeated_section_support:s.repeated_sections.filter(r=>r.first_begin<h.pulse_end&&r.first_begin+r.length>h.pulse_begin||r.second_begin<h.pulse_end&&r.second_begin+r.length>h.pulse_begin).length});
        }
      }
    }
    if(count>LIMITS.candidatesPerPress)rejections.push({press:p.press,reason:'CANDIDATE_LIMIT',observed:count,retained:LIMITS.candidatesPerPress});
  }
  return {candidates,rejections,exhausted};
}
module.exports={LIMITS,validate,timingDictionary,extract,qualityOf};
