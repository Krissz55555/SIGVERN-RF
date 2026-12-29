'use strict';
const fs=require('node:fs'),crypto=require('node:crypto');
const {LIMITS}=require('./timing.cjs');
const {discover}=require('./discovery.cjs');
function load(path){
  if(fs.statSync(path).size>LIMITS.bytes)throw Error('FILE_SIZE_LIMIT');
  const bytes=fs.readFileSync(path),wrapper=JSON.parse(bytes.toString('utf8'));
  let d=wrapper;
  if(typeof wrapper.payload_json==='string'){
    if(wrapper.integrity?.sha256!==crypto.createHash('sha256').update(wrapper.payload_json,'utf8').digest('hex'))throw Error('PAYLOAD_HASH_MISMATCH');
    d=JSON.parse(wrapper.payload_json);
  }
  const presses=Array.isArray(d)?[{packets:[{raw:d}]}]:d.presses;
  if(!Array.isArray(presses)||presses.length>LIMITS.presses)throw Error('PRESS_LIMIT_OR_SCHEMA');
  let count=0;
  const results=presses.map((press,p)=>{
    if(!Array.isArray(press.packets)||press.packets.length>LIMITS.packets)throw Error('PACKET_LIMIT_OR_SCHEMA');
    count+=press.packets.length;if(count>LIMITS.packets)throw Error('TOTAL_PACKET_LIMIT');
    return {press:p,independent_sample_count:1,packets:press.packets.map((packet,k)=>{
      const quality={base_valid:packet.base_valid,complete:packet.complete,quality_flags:packet.quality_flags,rejection_reason:packet.rejection_reason,finalize_reason:packet.finalize_reason};
      try{return {packet:k,quality,structure:discover(packet.raw)};}catch(e){return {packet:k,quality,rejected:e.message};}
    })};
  });
  return {schema:'generic-structure-1',source_sha256:crypto.createHash('sha256').update(bytes).digest('hex'),independent_sample_count:presses.length,presses:results};
}
if(require.main===module){const [input,output]=process.argv.slice(2);if(!input||!output)throw Error('Usage: node io.cjs input.json new-output.json');fs.writeFileSync(output,JSON.stringify(load(input),null,2)+'\n',{flag:'wx'});}
module.exports={load};
