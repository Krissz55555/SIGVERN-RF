from pathlib import Path
import os,subprocess
r=Path(__file__).resolve().parents[1];b=r/'tests/.build_export';b.mkdir(exist_ok=True)
fixture=(r/'tests/deep_evidence_codec_snapshot_test.cpp').read_text().split('int main() {')[0]
press=(r/'tests/press_capture_test.cpp').read_text()
press=press.replace('void* allocate(size_t count){','unsigned exportAllocations=0, exportFailAt=0;\nvoid* allocate(size_t count){if(++exportAllocations==exportFailAt)return nullptr;')
(b/'export_press_fixture.h').write_text(press)
fixture=fixture.replace('#include "press_capture_test.cpp"','#include "export_press_fixture.h"')
(b/'incremental_snapshot_fixture.h').write_text(fixture)
san=os.environ.get('PRESS_SANITIZER','address,undefined')
flags=[] if san=='none' else ['-fsanitize='+san,'-fno-omit-frame-pointer']
sources=['deep_analyzer','press_capture','deep_evidence','press_capture_json','press_capture_web','deep_evidence_codec','deep_evidence_codec_snapshot','deep_evidence_decoder','deep_evidence_export','deep_export_boot_storage']
subprocess.run(['g++','-std=c++11','-Wall','-Wextra','-Werror','-O1','-g','-pthread','-fno-pie','-no-pie',*flags,'-Iinclude','-Itests','-I'+str(b),'-Itests/host/press_api',*['src/'+s+'.cpp' for s in sources],'tests/deep_evidence_export_test.cpp','-o',str(b/'export')],cwd=r,check=True)
subprocess.run([str(b/'export')],cwd=r,check=True,timeout=180)
# Run the ORIGINAL lifecycle sequence so session/revision/timestamps match the
# immutable B0.2 goldens; intercept only encodeReady with the manager path.
original=(r/'tests/deep_evidence_codec_snapshot_test.cpp').read_text()
prefix,main=original.split('int main() {',1)
prefix=prefix.replace('void encodeReady(', 'void legacyEncodeReady(')
wrapper='''
#include "deep_evidence_export.h"
void encodeReady(codec::Workspace& work,const char* name,unsigned packets,unsigned pulses=0) {
  legacyEncodeReady(work,name,packets,pulses);
  deep_evidence_export::Manager manager;
  assert(manager.reserve()==deep_evidence_export::Error::OK);
  assert(manager.start()==deep_evidence_export::Error::OK);
  unsigned steps=0;
  while(manager.status().state==deep_evidence_export::State::PREPARING){assert(++steps<200000);manager.tick();}
  auto s=manager.status();assert(s.state==deep_evidence_export::State::READY);
  Output reference;assert(codec::encodeSnapshot(work,sink,&reference).error==codec::Error::OK);
  std::vector<uint8_t> out(s.fileBytes);
  for(size_t off=0;off<out.size();off+=128)
    assert(manager.read(s.identity.key,off,out.data()+off,std::min(size_t(128),out.size()-off)));
  assert(out==reference.data);write(name,out);
}
'''
(b/'golden.cpp').write_text(prefix+wrapper+'int main() {'+main)
subprocess.run(['g++','-std=c++11','-Wall','-Wextra','-Werror','-O1','-g','-pthread','-fno-pie','-no-pie',*flags,'-Iinclude','-Itests','-Itests/host/press_api',*['src/'+s+'.cpp' for s in sources],str(b/'golden.cpp'),'-o',str(b/'golden')],cwd=r,check=True)
subprocess.run([str(b/'golden')],cwd=b,check=True,timeout=180)
from run_deep_evidence_codec_snapshot_host import check_snapshot
for name,maximum in [('snapshot.sgr',False),('snapshot-max.sgr',True)]:
 check_snapshot(b/name,maximum)
 assert (b/name).read_bytes()==(r/'tests/fixtures/evidence_v1'/name).read_bytes()
print('PASS manager outputs byte-identical to both immutable B0.2 snapshot goldens, independent Python CBOR/contentHash checks',flush=True)
