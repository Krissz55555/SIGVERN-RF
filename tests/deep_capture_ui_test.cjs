'use strict';
const assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs');
const {sha256,same,envelope,validatePacket,verifySgr}=require('../data/deep-capture.js');
let count=0;function test(name,fn){fn();++count;console.log('PASS '+name);}
for(const size of [0,1,3,55,56,63,64,65,1024,196608])test('HTTP-compatible SHA-256 '+size,()=>{
 const bytes=crypto.randomBytes(size);assert.equal(sha256(bytes),crypto.createHash('sha256').update(bytes).digest('hex'));
});
test('UTF-8 envelope integrity and literal data',()=>{
 const payload={raw:[-32768,0,32767],text:'árvíztűrő',approved:true,complete:false};
 const bundle=envelope(payload);assert.deepEqual(JSON.parse(bundle.payload_json),payload);
 assert.equal(bundle.integrity.sha256,crypto.createHash('sha256').update(bundle.payload_json).digest('hex'));
});
test('size cap',()=>assert.throws(()=>envelope({text:'x'.repeat(2*1024*1024)})));
test('boot/session/revision pin',()=>{
 const a={boot_id:'1',session_id:1,revision:2};assert(same(a,{...a}));assert(!same(a,{...a,boot_id:'2'}));assert(!same(a,{...a,revision:3}));
});
const meta={index:0,pulse_count:3,complete:false,quality_flags:4},state={session_id:7,revision:8},press={index:2};
const packet={session_id:7,revision:8,press:2,packet:0,pulse_count:3,raw:[-32768,0,32767]};
test('diagnostic data is not repaired',()=>assert.deepEqual(validatePacket(meta,packet,state,press),{...meta,raw:packet.raw}));
for(const patch of [{revision:9},{session_id:8},{press:3},{packet:1},{pulse_count:2},{raw:[1,2,32768]}])test('reject corrupt or mixed packet '+JSON.stringify(patch),()=>assert.throws(()=>validatePacket(meta,{...packet,...patch},state,press)));
test('existing SGR golden accepted byte-for-byte',()=>verifySgr(fs.readFileSync('tests/fixtures/evidence_v1/minimal.sgr')));
test('SGR corruption rejected',()=>{const b=Buffer.from(fs.readFileSync('tests/fixtures/evidence_v1/minimal.sgr'));b[b.length-1]^=1;assert.throws(()=>verifySgr(b));});
console.log(`PASS ${count} WebUI data/integrity checks`);
