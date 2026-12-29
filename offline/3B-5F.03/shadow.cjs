'use strict';
// Adapter for existing canonical chunked diagnostic JSON exports, never a device client.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {discover}=require('../3B-5F.01/discovery.cjs');
const {validate}=require('../3B-5F.02/candidates.cjs');
const {RULES}=require('./model.cjs');
const hash=b=>crypto.createHash('sha256').update(b).digest('hex');
function fromEnvelopes(records){
  if(!Array.isArray(records)||records.length>512)throw Error('SHADOW_RECORD_LIMIT');
  const packets=new Map(),digest=crypto.createHash('sha256');let snapshot=null,totalBytes=0;
  for(const record of records){
    if(typeof record!=='string'||(totalBytes+=Buffer.byteLength(record))>RULES.maxFileBytes||Buffer.byteLength(record)>=4096)throw Error('SHADOW_SIZE_LIMIT');
    digest.update(record);digest.update('\n');
    const text=record.trimEnd(),marker=text.lastIndexOf(',"sha256":');
    if(!text.startsWith('{"payload":')||marker<0)throw Error('NONCANONICAL_SHADOW_ENVELOPE');
    const envelope=JSON.parse(text),payloadText=text.slice('{"payload":'.length,marker),p=envelope.payload;
    if(hash(payloadText)!==envelope.sha256)throw Error('SHADOW_HASH_MISMATCH');
    if(p?.schema!=='SIGVERN-SHADOW-DIAGNOSTIC-1'||p.producer_quiescence_proven!==false)throw Error('SHADOW_SCHEMA');
    const q=p.packet;if(!q)continue;
    const identity=JSON.stringify([p.boot_id,p.session_id,p.revision]);
    if(snapshot===null)snapshot=identity;else if(identity!==snapshot)throw Error('MIXED_SHADOW_SNAPSHOT');
    if(![q.press,q.index,q.count,q.offset,q.copied].every(Number.isSafeInteger)||q.press<0||q.press>=32||q.index<0||q.index>=128||q.count<0||q.count>2048||q.copied<0||q.copied>64||q.offset<0||q.offset+q.copied>q.count||!Array.isArray(q.raw)||q.raw.length!==q.copied||q.raw.some(v=>!Number.isSafeInteger(v)||v<-32768||v>32767))throw Error('SHADOW_CHUNK_BOUNDS');
    const metadata={...q};delete metadata.offset;delete metadata.copied;delete metadata.raw;
    const key=q.press+'/'+q.index,diagnostics=JSON.stringify([p.press,p.contention_drops]);
    if(!packets.has(key)){
      if(packets.size===128)throw Error('SHADOW_PACKET_LIMIT');
      packets.set(key,{metadata,diagnostics,pulses:new Map()});
    }
    const stored=packets.get(key);
    if(JSON.stringify(stored.metadata)!==JSON.stringify(metadata)||stored.diagnostics!==diagnostics)throw Error('CHANGED_SHADOW_METADATA');
    q.raw.forEach((v,i)=>{
      const position=q.offset+i;
      if(stored.pulses.has(position)&&stored.pulses.get(position)!==v)throw Error('CONFLICTING_SHADOW_CHUNK');
      stored.pulses.set(position,v);
    });
  }
  const byPress=new Map();
  for(const {metadata:q,pulses}of packets.values()){
    if(![true,false,0,1].includes(q.valid)||![true,false,0,1].includes(q.complete))throw Error('SHADOW_QUALITY');
    const quality={base_valid:!!q.valid,complete:!!q.complete,quality_flags:q.quality_flags};
    for(const [target,key]of [['rejection_reason','rejection_hex'],['finalize_reason','finalize_hex']]){
      if(q[key]!==undefined){
        if(typeof q[key]!=='string'||! /^(?:[0-9a-f]{2}){0,80}$/i.test(q[key]))throw Error('SHADOW_REASON_HEX');
        quality[target]=Buffer.from(q[key],'hex').toString('utf8');
      }
    }
    let packet={packet:q.index,quality};
    if(pulses.size!==q.count)packet.rejected='INCOMPLETE_SHADOW_CHUNKS';
    else {
      const raw=Array.from({length:q.count},(_,i)=>pulses.get(i));
      try{packet.structure=discover(raw);}catch(e){packet.rejected=e.message;}
    }
    if(!byPress.has(q.press))byPress.set(q.press,[]);byPress.get(q.press).push(packet);
  }
  const result={schema:'generic-structure-1',source_sha256:digest.digest('hex'),
    independent_sample_count:byPress.size,presses:[...byPress].sort((a,b)=>a[0]-b[0]).map(([press,packets])=>({press,independent_sample_count:1,packets:packets.sort((a,b)=>a.packet-b.packet)}))};
  validate(result);return result;
}
function loadShadow(directory){
  const names=fs.readdirSync(directory).filter(n=>/^\d{4}-packet\.json$/.test(n)).sort();
  if(!names.length||names.length>512)throw Error('SHADOW_FILE_COUNT');
  let bytes=0;
  for(const n of names){const size=fs.statSync(path.join(directory,n)).size;if(size>=4096||(bytes+=size)>RULES.maxFileBytes)throw Error('SHADOW_SIZE_LIMIT');}
  return fromEnvelopes(names.map(n=>fs.readFileSync(path.join(directory,n),'utf8')));
}
module.exports={fromEnvelopes,loadShadow};
