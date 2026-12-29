'use strict';
// Converts an external, already learned library. Never trains or opens capture directories.
const fs=require('node:fs'),path=require('node:path');
const {validateLibrary}=require('../offline/3B-5F.03/model.cjs');
function emitLibrary(lib,namespace='learned_shadow_private'){
  validateLibrary(lib);if(!/^[A-Za-z_][A-Za-z0-9_]*$/.test(namespace))throw Error('INVALID_NAMESPACE');
  const ids=new Map(lib.timing_modes.map((m,i)=>[m.id,i])),symbols=[],templates=[];
  lib.profiles.forEach((p,profile)=>p.templates.forEach(t=>{
    let mask=0;for(const c of t.contrasts)if(c.established)mask|=1<<lib.profiles.findIndex(p=>p.id===c.profile);
    templates.push(`{${t.length},${t.begin},${t.end},${symbols.length},${profile},${t.phase},${t.polarity},${t.anchor==='right'},${t.contrasts.length},${mask}}`);
    for(const s of t.symbols){const [a,b]=s.split(':').map(Number);symbols.push(`{${ids.get(a)},${ids.get(b)}}`);}
  }));
  if(symbols.length>16384)throw Error('TARGET_SYMBOL_LIMIT');
  const text=['#include "learned_shadow_engine.h"',`namespace ${namespace} {`];
  function array(type,name,values){if(values.length)text.push(`static const learned_shadow::${type} ${name}[]={${values.join(',')}};`);}
  array('Mode','modes',lib.timing_modes.map(m=>`{${m.mean_min},${m.mean_max},${m.polarity}}`));
  array('Profile','profiles',lib.profiles.map(p=>`{${p.training_press_count}}`));
  array('Template','templates',templates);array('Symbol','symbols',symbols);
  text.push(`static const learned_shadow::Library library={${lib.timing_modes.length?'modes':'nullptr'},profiles,${templates.length?'templates':'nullptr'},${symbols.length?'symbols':'nullptr'},${lib.timing_modes.length},${lib.profiles.length},${templates.length},${symbols.length}};`,'}');
  return text.join('\n')+'\n';
}
if(require.main===module){
  const [input,output]=process.argv.slice(2);if(!input||!output)throw Error('Usage: compile_shadow_profile.cjs PRIVATE-library.json PRIVATE-header.h');
  const root=path.resolve(__dirname,'..'),target=path.resolve(output),relative=path.relative(root,target);
  if(!relative.startsWith('..'+path.sep)&&!path.isAbsolute(relative)&&!relative.startsWith('.pio'+path.sep)&&!relative.startsWith('tests'+path.sep+'.build'))throw Error('PRIVATE_OUTPUT_LOCATION_REQUIRED');
  if(fs.statSync(input).size>4*1024*1024)throw Error('PROFILE_FILE_LIMIT');
  fs.writeFileSync(output,emitLibrary(JSON.parse(fs.readFileSync(input,'utf8'))),{flag:'wx',mode:0o600});
}
module.exports={emitLibrary};
