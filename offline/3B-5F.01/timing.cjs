'use strict';
const LIMITS = Object.freeze({pulses:2048, classes:16, frames:128, repeats:64, presses:32, packets:128, bytes:4*1024*1024});
function distribution(values) {
  if (!values.length) return null;
  const s=[...values].sort((a,b)=>a-b);
  const q=f=>s[Math.floor((s.length-1)*f)];
  return {count:s.length,min:s[0],q25:q(.25),median:q(.5),q75:q(.75),max:s.at(-1)};
}
function timing(raw) {
  const classes=[], tokens=Array(raw.length).fill(null), uncertainties=[];
  for (const polarity of [-1,1]) {
    const sorted=raw.map((v,i)=>({v:Math.abs(v),i})).filter(x=>Math.sign(raw[x.i])===polarity).sort((a,b)=>a.v-b.v||a.i-b.i);
    let c=null;
    for (const x of sorted) {
      // Anchored span prevents a chain of intermediate samples merging distant modes.
      if (!c || x.v>c.min*1.25) {
        if(classes.length===LIMITS.classes){uncertainties.push('TIMING_CLASS_LIMIT');break;}
        c={id:classes.length,polarity,min:x.v,max:x.v,count:0,sum:0};classes.push(c);
      }
      c.max=x.v;c.count++;c.sum+=x.v;tokens[x.i]=c.id;
    }
  }
  for(const c of classes){c.mean=c.sum/c.count;delete c.sum;c.support=c.count>=3?'supported':'sparse';}
  return {classes,tokens,distributions:{negative:distribution(raw.filter(x=>x<0).map(Math.abs)),positive:distribution(raw.filter(x=>x>0))},uncertainties};
}
module.exports={LIMITS,distribution,timing};
