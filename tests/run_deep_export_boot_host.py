from pathlib import Path
import subprocess,os
r=Path(__file__).resolve().parents[1];b=r/'tests/.build_boot_export';b.mkdir(exist_ok=True)
fixture=(r/'tests/deep_evidence_codec_snapshot_test.cpp').read_text().split('int main() {')[0]
(b/'incremental_snapshot_fixture.h').write_text(fixture)
sources=['deep_analyzer','press_capture','deep_evidence','press_capture_json','press_capture_web','deep_evidence_codec','deep_evidence_codec_snapshot','deep_evidence_decoder','deep_evidence_export','deep_export_boot_storage']
flags=['-fsanitize=address,undefined','-fno-omit-frame-pointer']
subprocess.run(['g++','-std=c++11','-Wall','-Wextra','-Werror','-O1','-g','-pthread','-fno-pie','-no-pie',*flags,'-Iinclude','-Itests','-I'+str(b),'-Itests/host/press_api',*['src/'+s+'.cpp' for s in sources],'tests/deep_export_boot_test.cpp','-Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc,--wrap=free','-o',str(b/'boot')],cwd=r,check=True)
subprocess.run([str(b/'boot')],cwd=r,check=True,timeout=180)

original=(r/'tests/deep_evidence_codec_snapshot_test.cpp').read_text()
prefix,main=original.split('int main() {',1)
prefix=prefix.replace('void encodeReady(', 'void legacyEncodeReady(')
wrapper=r"""
#include "deep_export_boot_storage.h"
namespace bx=deep_evidence_export;
alignas(std::max_align_t) uint8_t bootArena[220000];
bool bootPresent(){return true;}
void* bootAlloc(size_t n){static unsigned count=0;assert(++count<=2);return bootArena+(n==bx::Manager::contextBytes()?0:8192);}
void bootRollback(void*){assert(false);}
bool bootRange(const void* p,size_t n){auto x=reinterpret_cast<uintptr_t>(p),a=reinterpret_cast<uintptr_t>(bootArena);return x>=a && x<a+sizeof(bootArena) && n<=a+sizeof(bootArena)-x;}
uintptr_t bootTask(){return 1;}
uint64_t bootClock(){return deepDiscoveryMicros();}
void encodeReady(codec::Workspace& work,const char* name,unsigned packets,unsigned pulses=0) {
  legacyEncodeReady(work,name,packets,pulses);
  static bx::BootStorage provider({bootPresent,bootAlloc,bootRollback,bootRange,bootTask,bootClock});
  if(!provider.ready()){assert(provider.begin());assert(provider.takeOwnership());}
  bx::Manager m;assert(m.attachBoot(provider)==bx::Error::OK);assert(m.start()==bx::Error::OK);
  unsigned steps=0;while(m.status().state==bx::State::PREPARING){assert(++steps<200000);m.tick();}
  auto s=m.status();assert(s.state==bx::State::READY);
  Output ref;assert(codec::encodeSnapshot(work,sink,&ref).error==codec::Error::OK);
  std::vector<uint8_t> out(s.fileBytes);
  for(size_t off=0;off<out.size();off+=128)
    assert(m.readBoot(s.storageGeneration,s.identity.key,off,out.data()+off,std::min(size_t(128),out.size()-off)));
  assert(out==ref.data);write(name,out);
}
"""
(b/'golden.cpp').write_text(prefix+wrapper+'int main() {'+main)
subprocess.run(['g++','-std=c++11','-Wall','-Wextra','-Werror','-O1','-g','-pthread','-fno-pie','-no-pie',*flags,'-Iinclude','-Itests','-Itests/host/press_api',*['src/'+s+'.cpp' for s in sources],str(b/'golden.cpp'),'-o',str(b/'golden')],cwd=r,check=True)
subprocess.run([str(b/'golden')],cwd=b,check=True,timeout=180)
from run_deep_evidence_codec_snapshot_host import check_snapshot
for name,maximum in [('snapshot.sgr',False),('snapshot-max.sgr',True)]:
 check_snapshot(b/name,maximum)
 assert (b/name).read_bytes()==(r/'tests/fixtures/evidence_v1'/name).read_bytes()
print('PASS BORROWED_BOOT byte-identical to both immutable B0.2 goldens and independent Python decoder/hash checks',flush=True)
