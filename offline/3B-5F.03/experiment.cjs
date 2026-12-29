'use strict';
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {train}=require('./model.cjs');
const {recognize}=require('./recognize.cjs');
const {read,write}=require('./cli.cjs');
const {loadShadow}=require('./shadow.cjs');
const root=path.resolve(__dirname,'../..');
const algorithmFiles=['offline/3B-5F.01/discovery.cjs','offline/3B-5F.01/timing.cjs','offline/3B-5F.01/io.cjs',
  'offline/3B-5F.02/candidates.cjs','offline/3B-5F.02/features.cjs',
  'offline/3B-5F.03/model.cjs','offline/3B-5F.03/recognize.cjs','offline/3B-5F.03/shadow.cjs',
  'offline/3B-5F.03/cli.cjs','offline/3B-5F.03/experiment.cjs','offline/3B-5F.03/test.cjs'];
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
function codeHashes(){return algorithmFiles.map(file=>({file,sha256:sha(fs.readFileSync(path.join(root,file)))}));}
function privateDirectory(directory){
  const relative=path.relative(root,path.resolve(directory));
  if(relative===''||!relative.startsWith('..'+path.sep)&&relative!=='..'&&!path.isAbsolute(relative))throw Error('PRIVATE_OUTPUT_MUST_BE_OUTSIDE_REPOSITORY');
}
function freezeTraining(manifestFile,directory,publicFreeze){
  privateDirectory(directory);
  const manifest=read(manifestFile);
  if(!Array.isArray(manifest.groups)||!manifest.groups.length||manifest.groups.length>8)throw Error('INVALID_TRAINING_MANIFEST');
  const inputs=manifest.groups.map(g=>{
    const file=path.resolve(path.dirname(manifestFile),g.structure),structure=read(file);
    if(g.expected_presses!==undefined&&structure.presses.length!==g.expected_presses)throw Error('TRAINING_PRESS_COUNT');
    return {id:g.id,structure,structure_sha256:sha(fs.readFileSync(file))};
  });
  const library=train(inputs),serialized=JSON.stringify(library,null,2)+'\n';
  const freeze={schema:'profile-experiment-freeze-1',rules:library.rules,code:codeHashes(),
    profile_sha256:sha(serialized),training_press_count:library.training_press_count,
    training_groups:inputs.map(g=>({id:g.id,independent_presses:g.structure.presses.length,
      structure_sha256:g.structure_sha256,source_sha256:g.structure.source_sha256})),
    validation_policy:'ONE_SHOT_AFTER_FREEZE_NO_RETRAINING_OR_THRESHOLD_CHANGES'};
  fs.mkdirSync(directory); // exclusive new experiment; prior experiments are never reused
  fs.writeFileSync(path.join(directory,'profiles.json'),serialized,{flag:'wx',mode:0o600});
  write(path.join(directory,'FREEZE.json'),freeze);
  write(publicFreeze,freeze); // hashes and rule constants only, no learned symbols or measurements
  return freeze;
}
function validateOnce(directory,manifestFile){
  privateDirectory(directory);
  const freeze=read(path.join(directory,'FREEZE.json')),profileFile=path.join(directory,'profiles.json');
  const sameCode=()=>JSON.stringify(codeHashes())===JSON.stringify(freeze.code);
  const sameProfile=()=>sha(fs.readFileSync(profileFile))===freeze.profile_sha256;
  if(!sameCode()||!sameProfile())throw Error('FROZEN_CODE_OR_PROFILE_CHANGED');
  const manifest=read(manifestFile);
  if(!Array.isArray(manifest.sources)||!manifest.sources.length||manifest.sources.length>8)throw Error('QUERY_SOURCE_LIMIT');
  const ids=new Set();
  for(const s of manifest.sources){if(!/^[A-Za-z0-9_-]{1,48}$/.test(s.id)||ids.has(s.id)||s.format!=='shadow-directory')throw Error('INVALID_QUERY_SOURCE');ids.add(s.id);}
  const fd=fs.openSync(path.join(directory,'VALIDATION_STARTED.json'),'wx',0o600);
  fs.writeFileSync(fd,JSON.stringify({profile_sha256:freeze.profile_sha256,manifest_sha256:sha(fs.readFileSync(manifestFile)),one_shot:true})+'\n');
  fs.fsyncSync(fd);fs.closeSync(fd);
  const library=read(profileFile),rows=[],errors=[];
  for(const s of manifest.sources){
    try{
      const structure=loadShadow(path.resolve(path.dirname(manifestFile),s.path));
      const result=recognize(library,structure); // one call; every physical press is evaluated exactly once
      write(path.join(directory,s.id+'.private-result.json'),result);
      for(const p of result.presses)rows.push({source:s.id,press:p.press,expected_profile:s.expected_profile,
        status:p.status,matched_profile:p.matched_profile,
        per_profile:Object.fromEntries(p.profiles.map(q=>[q.profile,q.status]))});
    }catch(e){errors.push({source:s.id,error:e.message});}
  }
  if(manifest.expected_total_presses!==undefined&&rows.length!==manifest.expected_total_presses)errors.push({error:'UNEXPECTED_VALIDATION_PRESS_COUNT',observed:rows.length});
  const result={schema:'profile-validation-summary-1',profile_sha256:freeze.profile_sha256,
    physical_presses:rows.length,rows,errors,code_unchanged:sameCode(),profile_unchanged:sameProfile()};
  write(path.join(directory,'VALIDATION.json'),result);
  return result;
}
if(require.main===module){
  const [command,...args]=process.argv.slice(2);
  if(command==='freeze'&&args.length===3){const f=freezeTraining(...args);console.log(JSON.stringify({profile_sha256:f.profile_sha256,training_press_count:f.training_press_count,code_files:f.code.length}));}
  else if(command==='validate'&&args.length===2)console.log(JSON.stringify(validateOnce(...args)));
  else throw Error('Usage: experiment.cjs freeze groups.json NEW-private-directory NEW-public-freeze.json | validate private-directory queries.json');
}
module.exports={freezeTraining,validateOnce,codeHashes};
