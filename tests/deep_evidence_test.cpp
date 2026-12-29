// Reuse the production collector/HTTP regression fixture and allocation accounting.
#define main press_regression_main
#include "press_capture_test.cpp"
#undef main
#include "deep_evidence.h"
#include "deep_evidence_sha256.h"
namespace ev = deep_evidence;
pc::Press* sourcePresses=nullptr;
void shaTests() {
  auto check=[](ev::Sha256& sha,const char* expected) {
    uint8_t digest[32]; char hex[65]; sha.finish(digest);
    for(unsigned i=0;i<32;++i) std::sprintf(hex+2*i,"%02x",digest[i]);
    assert(std::strcmp(hex,expected)==0);
  };
  ev::Sha256 sha;
  check(sha,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  sha.reset();sha.update("a",1);sha.update("bc",2);
  check(sha,"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  sha.reset();for(unsigned i=0;i<1000000;++i) sha.update("a",1);
  check(sha,"cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}
void five() {
  assert(cmd(pc::Command::START)==pc::Result::OK);
  // Fault injection only: Store's first member is its Press[5] array.
  sourcePresses=static_cast<pc::Press*>(lastAllocation);
  assert(cmd(pc::Command::ARM)==pc::Result::OK);
  for (unsigned i=0;i<5;++i) {
    if(i) assert(cmd(pc::Command::ARM)==pc::Result::OK);
    for(unsigned j=0;j<=i;++j) {
      auto p=pattern(1+i*13+j*7,j); if(j==0) p[0]=0;
      if(i==4&&j==4) { p[0]=INT16_MIN;p[1]=INT16_MAX; }
      submit(p,j!=0,j!=0,ProtocolEngineDecisionState::UNKNOWN,i%2+1,433.92F+i);
    }
    finish(); assert(cmd(pc::Command::ACCEPT)==pc::Result::OK);
  }
}
void ready() {
  unsigned calls=0, previous=0;
  while(ev::status().state!=ev::State::READY && calls++<100) {
    if(std::getenv("EVIDENCE_PAUSE")) for(unsigned i=0;i<17;++i) {
      pc::summary(); ev::status();
    }
    ev::loop(); auto s=ev::status();
    assert(s.copiedPackets-previous<=1); previous=s.copiedPackets;
  }
  assert(calls==22); // allocation + five plans + pool allocation + 15 packet steps
  assert(ev::status().state==ev::State::READY);
}
void exact() {
  const auto s=ev::status();
  assert(s.copiedPackets==15);
  for(uint8_t i=0;i<5;++i) {
    pc::Press a,b; assert(pc::readPress(i,a)); assert(ev::readPress(s.key,i,b));
    assert(std::memcmp(&a,&b,sizeof(a))==0);
    for(uint16_t j=0;j<a.packets;++j) {
      pc::Packet x,y; int16_t p[2048],q[2048];
      assert(pc::readPacket(s.key.session,i,j,x,p,2048));
      assert(ev::readPacket(s.key,i,j,y,q,2048));
      assert(std::memcmp(&x,&y,sizeof(x))==0);
      assert(std::memcmp(p,q,x.raw.pulseCount*2)==0);
      assert(!ev::readPacket(s.key,i,j,y,q,x.raw.pulseCount-1));
    }
  }
  auto stale=s.key; ++stale.revision; pc::Press p;
  assert(!ev::readPress(stale,0,p));
  stale=s.key; ++stale.session;assert(!ev::readPress(stale,0,p));
  stale=s.key; stale.bootId^=1;assert(!ev::readPress(stale,0,p));
  for(int i=0;i<10;++i) ev::loop();
  assert(ev::status().copiedPackets==15);
  assert(std::memcmp(s.contentHash,ev::status().contentHash,32)==0);
}
int main() {
  shaTests();
  press_regression_main();
  five(); ready(); exact();
  const auto old=ev::status().key;
  deepAnalyzerClear(); // external Clear must revoke completed evidence on read
  pc::Press p; assert(!ev::readPress(old,0,p));
  assert(ev::status().allocatedBytes==0); cleanup();
  five(); ev::loop(); ev::loop(); cleanup();
  assert(ev::status().allocatedBytes==0);
  for(unsigned corruption=0;corruption<4;++corruption) {
    five();
    if(corruption==0) sourcePresses[2].packet[0].offset=65535;
    if(corruption==1) sourcePresses[2].packets=65535;
    if(corruption==2) sourcePresses[2].packet[0].raw.pulseCount=65535;
    if(corruption==3) sourcePresses[2].pulses=65535;
    pc::Packet m;int16_t raw[2048];
    assert(!pc::readPacket(pc::summary().session,2,corruption==1?65000:0,m,raw,2048));
    ev::loop(); assert(ev::status().state!=ev::State::READY&&ev::status().allocatedBytes==0);
    cleanup();
  }
  five(); for(int i=0;i<9;++i) ev::loop(); // cancel after two RAW copies
  assert(ev::status().copiedPackets==2);
  auto interrupted=ev::status().key; cleanup();
  five(); assert(!ev::readPress(interrupted,0,p)); ready(); exact(); cleanup();
  five(); ev::loop();
  assert(deepAnalyzerStart()); // independent Step 1 Start during snapshot
  ev::loop(); assert(ev::status().state==ev::State::STALE&&ev::status().allocatedBytes==0); cleanup();
  five(); failAllocation=true; ev::loop();
  assert(ev::status().state==ev::State::NO_MEMORY);
  ev::loop(); assert(ev::status().state==ev::State::NO_MEMORY); cleanup();
  five(); for(int i=0;i<6;++i) ev::loop();
  failAllocation=true; ev::loop();
  assert(ev::status().state==ev::State::NO_MEMORY&&ev::status().allocatedBytes==0); cleanup();
  five(); ready(); exact(); cleanup();
  // Full 40,960-pulse capacity, each source press owns four maximum packets.
  start();
  for(unsigned i=0;i<5;++i) {
    if(i) assert(cmd(pc::Command::ARM)==pc::Result::OK);
    for(unsigned j=0;j<4;++j) submit(pattern(2048,j),false,false);
    finish();assert(cmd(pc::Command::ACCEPT)==pc::Result::OK);
  }
  unsigned steps=0;
  while(ev::status().state!=ev::State::READY&&steps++<100) ev::loop();
  assert(steps==27&&ev::status().pulses==40960&&ev::status().allocatedBytes<=100*1024);
  auto maxKey=ev::status().key;
  for(unsigned i=0;i<5;++i)for(unsigned j=0;j<4;++j) {
    pc::Packet a,b;int16_t p[2048],q[2048];
    assert(pc::readPacket(maxKey.session,i,j,a,p,2048));
    assert(ev::readPacket(maxKey,i,j,b,q,2048));
    assert(std::memcmp(p,q,sizeof(p))==0);
  }
  std::printf("B0.1 max snapshot PSRAM=%zu bytes; source Press=%zu, Packet=%zu; steps=%u\n",
              ev::status().allocatedBytes,sizeof(pc::Press),sizeof(pc::Packet),steps);
  std::printf("B0.1 deterministic digest=");
  for(auto b:ev::status().contentHash) std::printf("%02x",b);
  std::puts("");
  cleanup();
  start();
  for(unsigned i=0;i<5;++i) {
    if(i) assert(cmd(pc::Command::ARM)==pc::Result::OK);
    for(unsigned j=0;j<16;++j) submit(pattern(512,j),false,false);
    finish();assert(cmd(pc::Command::ACCEPT)==pc::Result::OK);
  }
  steps=0;
  while(ev::status().state!=ev::State::READY&&steps++<100) ev::loop();
  assert(steps==87&&ev::status().copiedPackets==80&&ev::status().pulses==40960);
  maxKey=ev::status().key;
  for(unsigned i=0;i<5;++i)for(unsigned j=0;j<16;++j) {
    pc::Packet a,b;int16_t p[2048],q[2048];
    assert(pc::readPacket(maxKey.session,i,j,a,p,2048));
    assert(ev::readPacket(maxKey,i,j,b,q,2048));
    assert(std::memcmp(&a,&b,sizeof(a))==0&&std::memcmp(p,q,512*2)==0);
  }
  cleanup();
  // Bounds/overflow rejection uses the same validator as the live adapter.
  pc::Press bad{}; bad.approved=true; bad.packets=65535; bad.sourcePackets=65535;
  assert(!pc::approvable(bad)); bad.packets=1; bad.pulses=65535;
  assert(!pc::approvable(bad)); bad.pulses=1; bad.packet[0].offset=65535;
  bad.packet[0].raw.pulseCount=1; assert(!pc::approvable(bad));
  std::puts("PASS B0.1 exact RAW/metadata, invalid details, slicing, lifecycle, allocation failures, bounds");
}
