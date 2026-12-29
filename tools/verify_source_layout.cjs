'use strict';
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const root=path.resolve(__dirname,'..');
const manifest=JSON.parse(fs.readFileSync(path.join(root,'docs/SOURCE_PROVENANCE.json'),'utf8'));
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
function walk(dir){return fs.readdirSync(path.join(root,dir),{withFileTypes:true}).flatMap(e=>{
  if(e.isSymbolicLink())throw Error('Unexpected symlink: '+dir+'/'+e.name);
  return e.isDirectory()?walk(dir+'/'+e.name):[dir+'/'+e.name];
});}
for(const f of manifest.files)if(sha(fs.readFileSync(path.join(root,f.path)))!==f.sha256)throw Error('Source drift: '+f.path);
for(const dir of ['src','include','data','boards','lib']){
  const expected=manifest.files.filter(f=>f.path.startsWith(dir+'/')).map(f=>f.path).sort();
  const actual=walk(dir).sort();
  if(JSON.stringify(actual)!==JSON.stringify(expected))throw Error('Mixed source tree: '+dir);
}
const ini=fs.readFileSync(path.join(root,'platformio.ini'),'utf8');
if(!/default_envs\s*=\s*esp32s3\s*\r?\n/.test(ini))throw Error('Default firmware environment changed');
for(const dir of ['src','include'])for(const f of walk(dir)){
  if(!/\.(?:cpp|h)$/.test(f))continue;
  const text=fs.readFileSync(path.join(root,f),'utf8');
  if(/3B-5F|offline\//.test(text))throw Error('Premature offline integration: '+f);
  for(const match of text.matchAll(/^\s*#include\s+"([^"\r\n]+)"/gm)){
    if(![path.join(path.dirname(f),match[1]),path.join('include',match[1]),path.join('src',match[1])].some(p=>fs.existsSync(path.join(root,p)))){
      // SDK-generated opt-in header is deliberately not shipped.
      if(match[1]!=='export_http_secret.h')throw Error('Missing local include: '+f+' -> '+match[1]);
    }
  }
}
const header=fs.readFileSync(path.join(root,'include/version.h'),'utf8');
if(!header.includes('"'+manifest.firmware_version+'"'))throw Error('Version mismatch');
console.log(`PASS source provenance: ${manifest.files.length} exact files; firmware trees complete; local includes resolved; offline modules isolated`);
