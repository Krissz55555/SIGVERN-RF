'use strict';
const fs=require('node:fs'),path=require('node:path');
const {RULES,train}=require('./model.cjs');
const {recognize}=require('./recognize.cjs');
const {loadShadow}=require('./shadow.cjs');
function read(file){
  if(fs.statSync(file).size>RULES.maxFileBytes)throw Error('FILE_SIZE_LIMIT');
  return JSON.parse(fs.readFileSync(file,'utf8').replace(/^\uFEFF/,''));
}
function write(file,value){fs.writeFileSync(file,JSON.stringify(value,null,2)+'\n',{flag:'wx',mode:0o600});}
if(require.main===module){
  const [command,...args]=process.argv.slice(2);
  if(command==='train'&&args.length===2){
    const manifest=read(args[0]);
    if(!Array.isArray(manifest.groups)||manifest.groups.length>RULES.maxProfiles)throw Error('INVALID_GROUP_MANIFEST');
    write(args[1],train(manifest.groups.map(g=>({id:g.id,structure:read(path.resolve(path.dirname(args[0]),g.structure))}))));
  }else if(command==='recognize'&&args.length===3)write(args[2],recognize(read(args[0]),read(args[1])));
  else if(command==='shadow-structure'&&args.length===2)write(args[1],loadShadow(args[0]));
  else throw Error('Usage: cli.cjs train groups.json NEW-profile-library.json | recognize profiles.json structure.json NEW-result.json | shadow-structure export-directory NEW-structure.json');
}
module.exports={read,write};
