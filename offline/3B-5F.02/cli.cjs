'use strict';
const fs=require('node:fs');
const {LIMITS}=require('./candidates.cjs');
const {analyze}=require('./features.cjs');
function loadStructure(file){
  if(fs.statSync(file).size>LIMITS.bytes)throw Error('FILE_SIZE_LIMIT');
  return JSON.parse(fs.readFileSync(file,'utf8').replace(/^\uFEFF/,''));
}
if(require.main===module){
  const [input,output,...extra]=process.argv.slice(2);
  if(!input||!output||extra.length)throw Error('Usage: node cli.cjs 3B-5F.01-result.json new-features.json');
  const result=analyze(loadStructure(input));
  fs.writeFileSync(output,JSON.stringify(result,null,2)+'\n',{flag:'wx'});
}
module.exports={loadStructure};
