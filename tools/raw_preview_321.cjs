'use strict';
// Standalone offline diagnostic. No firmware imports, Evidence adapter or RF IO.
const fs=require('fs'),path=require('path'),crypto=require('crypto');
const POLICY=Object.freeze({version:'3B-2.1-preview.1',maxSamples:5,maxPulses:2048,maxTotalPulses:8192,maxWork:24000000,maxOccurrences:80,maxClusters:32,minMotif:32,gapUs:2000,binUs:16,minSeedSupport:5,seedHoleBins:2,seedSpanUs:192,assignmentPercent:20,minMotifCoveragePermille:500,maxDeviationPermille:50,maxUnassignedPermille:250,minDistinctClasses:4,minDistinctTriples:6});
const digest=x=>crypto.createHash('sha256').update(x).digest('hex');
const quant=x=>Math.sign(x)*Math.max(1,Math.floor((Math.abs(x)+8)/16));
const near=(a,b)=>Math.sign(a)===Math.sign(b)&&(Math.abs(a-b)<=1||Math.abs(a-b)*100<=Math.max(Math.abs(a),Math.abs(b))*20);
function analyze(input,limits={}){
 for(const [k,v]of Object.entries(limits))if(!['maxWork','maxOccurrences','maxClusters'].includes(k)||!Number.isSafeInteger(v)||v<1||v>POLICY[k])throw Error('INVALID_LIMIT_OVERRIDE');
 const p={...POLICY,...limits};let work=0;const tick=(n=1)=>{work+=n;if(work>p.maxWork)throw Error('WORK_LIMIT');};
 const report={schema:'raw_preview_structural_report_v1',algorithm:p.version,policy:p,policy_sha256:digest(JSON.stringify(p)),status:'COMPLETE',verdict:'INSUFFICIENT_EVIDENCE',provenance:'RAW_PREVIEW_ONLY',production_supported_five_press:false,replay_authorized:false,complete_evidence:false,missing_metadata:['V2 decision','baseValid attestation','complete','approved','finalizeReason','full press packet sequence'],indexing:'zero-based half-open original pulse coordinates',samples:[],clusters:[],motifs:[],warnings:[]};
 try{
  if(!Array.isArray(input)||input.length!==5)throw Error('FIVE_ORIGINS_REQUIRED');
  if(new Set(input.map(s=>s.origin)).size!==5||input.some(s=>typeof s.origin!=='string'||!s.origin))throw Error('DUPLICATE_OR_MISSING_ORIGIN');
  let total=0;for(const s of input){if(!Array.isArray(s.raw)||!s.raw.length||s.raw.length>p.maxPulses)throw Error('PULSE_LIMIT');total+=s.raw.length;if(total>p.maxTotalPulses)throw Error('TOTAL_PULSE_LIMIT');if(s.raw.some(x=>!Number.isInteger(x)||x===0||x< -32768||x>32767))throw Error('INVALID_PULSE');if(s.raw.reduce((a,x)=>a+Math.abs(x),0)!==s.duration_us)throw Error('DURATION_MISMATCH');tick(s.raw.length);}
  // Dense adjacent bins form seeds. Sparse tails do not chain unrelated classes.
  for(const sign of [-1,1])for(const gap of [false,true]){
   const hist=new Map();for(const s of input)for(const x of s.raw){tick();if(Math.sign(x)!==sign||(Math.abs(x)>=p.gapUs)!==gap)continue;const b=Math.abs(quant(x));hist.set(b,(hist.get(b)||0)+1);}
   const bins=[...hist].filter(([,n])=>n>=p.minSeedSupport||(gap&&n>=1)).sort((a,b)=>a[0]-b[0]);let groups=[];
   for(const [b,n]of bins){tick();let g=groups.at(-1);if(!g||b-g.last>p.seedHoleBins+1||(b-g.first)*16>p.seedSpanUs){g={first:b,last:b,sum:0,n:0};groups.push(g);}g.last=b;g.sum+=b*16*n;g.n+=n;}
   // Merge close seed neighborhoods once, deterministically from low to high.
   for(let i=1;i<groups.length;){const a=groups[i-1],b=groups[i],ca=a.sum/a.n,cb=b.sum/b.n;if((cb-ca)*100<=cb*24&&(b.last-a.first)*16<=p.seedSpanUs){a.last=b.last;a.sum+=b.sum;a.n+=b.n;groups.splice(i,1);}else i++;}
   for(const g of groups){if(report.clusters.length>=p.maxClusters)throw Error('CLUSTER_LIMIT');report.clusters.push({id:report.clusters.length,sign,kind:gap?'GAP_HYPOTHESIS':'DATA_TIMING',seed_center_us:g.sum/g.n,seed_bounds_us:[g.first*16,g.last*16],support:0,origins:[],values:[]});}
  }
  const labels=[];let usable=true;
  for(let si=0;si<input.length;si++){
   const s=input[si],lab=[],ambiguous=[],outliers=[],gaps=[];let alternating=0;
   s.raw.forEach((x,i)=>{tick();if(i&&Math.sign(x)!==Math.sign(s.raw[i-1]))alternating++;const gap=Math.abs(x)>=p.gapUs;if(gap)gaps.push({index:i,duration_us:x,boundary:'HYPOTHESIS'});
    const candidates=report.clusters.filter(c=>c.sign===Math.sign(x)&&(c.kind==='GAP_HYPOTHESIS')===gap&&Math.abs(Math.abs(quant(x))*16-c.seed_center_us)<=Math.max(32,c.seed_center_us*p.assignmentPercent/100));tick(report.clusters.length);
    if(candidates.length!==1){lab.push(-1);(candidates.length?ambiguous:outliers).push({index:i,value_us:x,candidates:candidates.map(c=>c.id)});return;}
    const c=candidates[0];lab.push(c.id);c.values.push(Math.abs(x));if(!c.origins.includes(si))c.origins.push(si);
   });
   const badPolarity=alternating*100<(s.raw.length-1)*95;if(badPolarity)usable=false;
   const bounds=[0,...gaps.flatMap(g=>[g.index,g.index+1]),s.raw.length],segments=[];for(let i=0;i+1<bounds.length;i++)if(bounds[i]<bounds[i+1])segments.push({begin:bounds[i],end:bounds[i+1],kind:gaps.some(g=>g.index===bounds[i])?'GAP':'OBSERVED_SECTION',boundary:'HYPOTHESIS'});
   labels.push(lab);report.samples.push({origin:s.origin,source:s.source??null,sha256:s.sha256??digest(JSON.stringify(s.raw)),pulse_count:s.raw.length,duration_us:s.duration_us,raw:s.raw,labels:lab,gaps,segments,outliers,ambiguous,alternating,polarity_eligible:!badPolarity,unmatched:[]});
  }
  for(const c of report.clusters){c.support=c.values.length;c.origin_support=c.origins.length;if(c.support){c.mean_us=c.values.reduce((a,b)=>a+b,0)/c.support;c.stddev_us=Math.sqrt(c.values.reduce((a,b)=>a+(b-c.mean_us)**2,0)/c.support);c.observed_bounds_us=[Math.min(...c.values),Math.max(...c.values)];}delete c.values;}
  // Longest common contiguous substring via rolling-row DP, all start offsets.
  const seed=labels.reduce((a,b)=>a.length<=b.length?a:b),support=new Uint16Array(seed.length).fill(65535);
  for(const target of labels){let prev=new Uint16Array(target.length+1),next=new Uint16Array(target.length+1);for(let i=0;i<seed.length;i++){next.fill(0);let best=0;for(let j=0;j<target.length;j++){tick();if(seed[i]>=0&&seed[i]===target[j]){next[j+1]=prev[j]+1;best=Math.max(best,next[j+1]);}}support[i]=Math.min(support[i],best);const old=prev;prev=next;next=old;}}
  let best=Math.max(...support);if(best>=p.minMotif){const candidates=[];for(let i=0;i<seed.length;i++)if(support[i]===best){const motif=seed.slice(i-best+1,i+1);if(!candidates.some(c=>c.every((x,j)=>x===motif[j])))candidates.push(motif);if(candidates.length>8)throw Error('CANDIDATE_LIMIT');}
   for(const motif of candidates){const occurrences=[];for(let si=0;si<5;si++)for(let i=0;i+best<=labels[si].length;i++){tick(best);if(motif.every((x,k)=>x===labels[si][i+k])){if(occurrences.length>=p.maxOccurrences)throw Error('OCCURRENCE_LIMIT');occurrences.push({sample:si,begin:i,end:i+best});}}
    const deviations=[];let comparisons=0;for(let a=0;a<occurrences.length;a++)for(let b=a+1;b<occurrences.length;b++)for(let k=0;k<best;k++){tick();comparisons++;const x=occurrences[a],y=occurrences[b],v=input[x.sample].raw[x.begin+k],w=input[y.sample].raw[y.begin+k];if(!near(quant(v),quant(w)))deviations.push({left_sample:x.sample,left_index:x.begin+k,right_sample:y.sample,right_index:y.begin+k,left_us:v,right_us:w,motif_offset:k});if(deviations.length>4096)throw Error('DEVIATION_LIMIT');}
    const distinct=new Set(motif).size,distinctTriples=new Set(motif.slice(2).map((_,i)=>motif.slice(i,i+3).join(','))).size;
    const qualified=usable&&distinct>=p.minDistinctClasses&&distinctTriples>=p.minDistinctTriples&&best*1000>=seed.length*p.minMotifCoveragePermille&&deviations.length*1000<=comparisons*p.maxDeviationPermille&&report.samples.every(s=>(s.outliers.length+s.ambiguous.length)*1000<=s.pulse_count*p.maxUnassignedPermille)&&occurrences.every(o=>o.end<=input[o.sample].raw.length);
    report.motifs.push({length:best,labels:motif,occurrences,distinct_classes:distinct,distinct_triples:distinctTriples,qualified,comparison_count:comparisons,timing_deviations:deviations,interpretation:'COMMON_PARTIAL_MOTIF_NOT_COMPLETE_FRAME'});
   }
  }
  // Repeated observed sections are compared at all gap-derived boundaries.
  for(const s of report.samples){s.repeated_sections=[];const seg=s.segments.filter(x=>x.kind==='OBSERVED_SECTION'&&x.end-x.begin>=p.minMotif);for(let a=0;a<seg.length;a++)for(let b=a+1;b<seg.length;b++){const x=seg[a],y=seg[b],n=x.end-x.begin;if(n!==y.end-y.begin)continue;tick(n);if(s.labels.slice(x.begin,x.end).every((v,k)=>v>=0&&v===s.labels[y.begin+k]))s.repeated_sections.push({left:x,right:y,start_distance:y.begin-x.begin,class_equal:true,completeness:'NOT_PROVEN'});}}
  for(let si=0;si<5;si++){const covered=new Uint8Array(labels[si].length);for(const m of report.motifs)for(const o of m.occurrences)if(o.sample===si)covered.fill(1,o.begin,o.end);let start=0;while(start<covered.length){let end=start+1;while(end<covered.length&&covered[end]===covered[start])end++;if(!covered[start])report.samples[si].unmatched.push({begin:start,end});start=end;}}
  if(report.motifs.some(m=>m.qualified))report.verdict='STRUCTURAL_FAMILY_OBSERVED';
  else if(!report.motifs.length&&usable&&report.samples.every(s=>s.pulse_count>=p.minMotif*2&&s.outliers.length===0&&s.ambiguous.length===0))report.verdict='CONFLICTING_STRUCTURE';
 }catch(e){report.status='INCOMPLETE';report.verdict='INSUFFICIENT_EVIDENCE';report.error=e.message;report.motifs=[];}
 report.work_units=work;report.memory_bound='input <=8192 pulses; labels <=8192; DP two rows <=2049 uint16 each; output caps enforced; JS runtime overhead excluded';return report;
}
function load(dir){const names=['press1','press2-attempt2','press3','press4','press5'];let entries=0;for(const f of fs.readdirSync(dir).filter(f=>f.endsWith('.sha256')))for(const line of fs.readFileSync(path.join(dir,f),'utf8').replace(/^\uFEFF/,'').split(/\r?\n/)){const m=line.match(/^([a-f0-9]{64})  (.+)$/);if(m){if(digest(fs.readFileSync(path.join(dir,m[2])))!==m[1])throw Error('INPUT_HASH_MISMATCH '+m[2]);entries++;}}
 const input=names.map((n,i)=>{const file=path.join(dir,n+'-raw.json'),bytes=fs.readFileSync(file),j=JSON.parse(bytes.toString().replace(/^\uFEFF/,''));return {origin:'user-confirmed-press-'+(i+1),source:n+'-raw.json',sha256:digest(bytes),raw:j.raw,duration_us:j.duration_us};});return {input,verified_manifest_entries:entries};}
module.exports={analyze,load,POLICY,near,quant};
if(require.main===module){const [dir,out]=process.argv.slice(2);if(!dir||!out)throw Error('usage: node tools/raw_preview_321.cjs INPUT_DIRECTORY OUTPUT_JSON');if(fs.existsSync(out))throw Error('OUTPUT_EXISTS');const source=load(dir),r=analyze(source.input);r.verified_manifest_entries=source.verified_manifest_entries;fs.writeFileSync(out,JSON.stringify(r,null,2)+'\n');console.log(r.status,r.verdict,r.work_units);if(r.status!=='COMPLETE')process.exitCode=2;}
