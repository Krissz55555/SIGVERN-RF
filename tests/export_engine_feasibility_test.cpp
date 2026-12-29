// Feasibility probe only. NOT a production export engine or scheduler.
#define main press_regression_main
#include "press_capture_test.cpp"
#undef main
#include "deep_evidence_codec.h"
#include "deep_evidence_decoder.h"
#include <memory>
#include <algorithm>
namespace codec=deep_evidence_codec;
namespace ev=deep_evidence;
using Clock=std::chrono::steady_clock;
static uint64_t elapsed(Clock::time_point a,Clock::time_point b) {
 return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(b-a).count());
}
static void model(unsigned packets,unsigned pulseCount) {
 start();
 for(unsigned i=0;i<5;++i) {
  if(i) assert(cmd(pc::Command::ARM)==pc::Result::OK);
  for(unsigned j=0;j<packets;++j) submit(pattern(pulseCount,j),j!=0,j!=0);
  finish();assert(cmd(pc::Command::ACCEPT)==pc::Result::OK);
 }
 for(unsigned i=0;i<100 && ev::status().state!=ev::State::READY;++i) ev::loop();
 assert(ev::status().state==ev::State::READY);
}
enum class Action { NONE, CANCEL, CLEAR, START, INVALIDATE, ABORT_FIRST };
struct Buffer {
 uint8_t* data=nullptr;size_t used=0,calls=0;
 Action action=Action::NONE;
 Clock::time_point begin,last;
 uint64_t first=0,gap=0;
};
static bool output(void* ctx,const uint8_t* p,size_t n) {
 auto& b=*static_cast<Buffer*>(ctx);const auto now=Clock::now();
 if(!b.calls) b.first=elapsed(b.begin,now);
 b.gap=std::max(b.gap,elapsed(b.last,now));b.last=now;++b.calls;
 assert(n<=128 && n<=codec::MaxFileBytes-b.used);
 if(b.action==Action::ABORT_FIRST)return false;
 std::memcpy(b.data+b.used,p,n);b.used+=n;
 if(b.calls==2) {
  if(b.action==Action::CANCEL)assert(cmd(pc::Command::CANCEL)==pc::Result::OK);
  if(b.action==Action::CLEAR)deepAnalyzerClear();
  if(b.action==Action::START)assert(deepAnalyzerStart());
  if(b.action==Action::INVALIDATE)ev::invalidate();
 }
 return true;
}
struct Counted {
 codec::Source source;unsigned reads=0,presses=0,firstReads=0,firstPresses=0;bool called=false;
};
static bool info(void* c,codec::Info& i) {auto& x=*static_cast<Counted*>(c);return x.source.getInfo(x.source.context,i);}
static bool press(void* c,uint8_t i,pc::Press& p) {auto& x=*static_cast<Counted*>(c);++x.presses;return x.source.readPress(x.source.context,i,p);}
static bool packet(void* c,uint8_t i,uint16_t j,pc::Packet& p,int16_t* r,size_t n) {auto& x=*static_cast<Counted*>(c);++x.reads;return x.source.readPacket(x.source.context,i,j,p,r,n);}
static bool reject(void* c,const uint8_t*,size_t) {
 auto& x=*static_cast<Counted*>(c);x.called=true;x.firstReads=x.reads;x.firstPresses=x.presses;return false;
}
int main() {
 assert(deepAnalyzerBegin());
 auto* w=static_cast<codec::Workspace*>(deep_analyzer_platform::allocate(sizeof(codec::Workspace)));
 assert(w);new(w) codec::Workspace{};
 auto* raw=static_cast<uint8_t*>(deep_analyzer_platform::allocate(codec::MaxFileBytes));assert(raw);
 const size_t persistent=bytes;
 Buffer unavailable;unavailable.data=raw;unavailable.begin=unavailable.last=Clock::now();
 assert(codec::encodeSnapshot(*w,output,&unavailable).error==codec::Error::SOURCE_UNAVAILABLE && !unavailable.calls);
 // The allocator seam deterministically fails; no nullptr sink is ever used.
 failAllocation=true;assert(!deep_analyzer_platform::allocate(codec::MaxFileBytes));assert(bytes==persistent);
 for(unsigned mode=0;mode<3;++mode) {
  const unsigned packets=mode==2?16:mode==1?3:1;
  const unsigned pulseCount=mode==2?512:32;
  model(packets,pulseCount);
  const auto key=ev::status().key;const size_t snapshotBytes=ev::status().allocatedBytes;
  uint64_t maxTotal=0,maxFirst=0,maxGap=0;
  std::unique_ptr<deep_evidence_decoder::Evidence> decoded(new deep_evidence_decoder::Evidence);
  size_t fileBytes=0;
  for(unsigned repeat=0;repeat<12;++repeat) {
   Buffer b;b.data=raw;b.begin=b.last=Clock::now();
   auto result=codec::encodeSnapshot(*w,output,&b);
   const uint64_t total=elapsed(b.begin,Clock::now());
   assert(result.error==codec::Error::OK && result.fileBytes==b.used && ev::status().key==key);
   assert(deep_evidence_decoder::decode(raw,b.used,*decoded)==deep_evidence_decoder::Error::OK);
   fileBytes=b.used;maxTotal=std::max(maxTotal,total);maxFirst=std::max(maxFirst,b.first);maxGap=std::max(maxGap,b.gap);
   assert(bytes==persistent+snapshotBytes+pc::summary().allocatedBytes+deepAnalyzerGetDiagnostics().allocatedBytes);
  }
  Counted count;count.source=decoded->source();codec::Source s;s.context=&count;s.getInfo=info;s.readPress=press;s.readPacket=packet;
  const auto aborted=codec::encode(s,*w,reject,&count);
  assert(aborted.error==codec::Error::SINK_FAILED && !aborted.fileBytes && count.called);
  assert(count.firstReads==2*5*packets && count.firstPresses==10);
  std::printf("PASS mode=%u packets=%u pulses=%u file=%zu snapshot_bytes=%zu output_capacity=%zu workspace=%zu max_call_us=%llu max_first_sink_us=%llu max_sink_gap_us=%llu pre_first_sink_packet_reads=%u pre_first_sink_press_reads=%u\n",mode,5*packets,5*packets*pulseCount,fileBytes,snapshotBytes,codec::MaxFileBytes,sizeof(*w),static_cast<unsigned long long>(maxTotal),static_cast<unsigned long long>(maxFirst),static_cast<unsigned long long>(maxGap),count.firstReads,count.firstPresses);
  std::printf("MEMORY mode=%u live_platform_bytes=%zu peak_platform_bytes=%zu collector_bytes=%zu press_capture_bytes=%zu (host vector/decoder heap excluded)\n",mode,bytes,peak,deepAnalyzerGetDiagnostics().allocatedBytes,pc::summary().allocatedBytes);
  // Byte-exact re-export using the B0.2b decoder's copying Source.
  std::vector<uint8_t> original(raw,raw+fileBytes);Buffer again;again.data=raw;again.begin=again.last=Clock::now();
  assert(codec::encode(decoded->source(),*w,output,&again).error==codec::Error::OK);
  assert(again.used==original.size() && std::memcmp(raw,original.data(),again.used)==0);
  // Probe actual encodeSnapshot cancellation at its first available callback.
  Buffer early;early.data=raw;early.action=Action::ABORT_FIRST;early.begin=early.last=Clock::now();
  const auto abort=codec::encodeSnapshot(*w,output,&early);
  assert(abort.error==codec::Error::SINK_FAILED && !abort.fileBytes && early.calls==1);
  // Release only probe-owned buffers temporarily to reuse fixture cleanup.
  w->~Workspace();deep_analyzer_platform::release(w);deep_analyzer_platform::release(raw);cleanup();
  assert(bytes==0);
  w=static_cast<codec::Workspace*>(deep_analyzer_platform::allocate(sizeof(codec::Workspace)));assert(w);new(w) codec::Workspace{};
  raw=static_cast<uint8_t*>(deep_analyzer_platform::allocate(codec::MaxFileBytes));assert(raw);
 }
 for(auto action:{Action::CANCEL,Action::CLEAR,Action::START,Action::INVALIDATE}) {
  model(3,32);Buffer b;b.data=raw;b.action=action;b.begin=b.last=Clock::now();
  const auto result=codec::encodeSnapshot(*w,output,&b);
  assert(result.error==codec::Error::SOURCE_CHANGED && !result.fileBytes);
  // Partial sink bytes are intentionally inaccessible as a successful file.
  assert(b.used && b.calls==2);
  w->~Workspace();deep_analyzer_platform::release(w);deep_analyzer_platform::release(raw);cleanup();assert(bytes==0);
  w=static_cast<codec::Workspace*>(deep_analyzer_platform::allocate(sizeof(codec::Workspace)));assert(w);new(w) codec::Workspace{};
  raw=static_cast<uint8_t*>(deep_analyzer_platform::allocate(codec::MaxFileBytes));assert(raw);
 }
 w->~Workspace();deep_analyzer_platform::release(w);deep_analyzer_platform::release(raw);assert(bytes==0);
 std::puts("PASS feasibility only: READY gating, checked bounded allocation/failure/release, repeat encoding, decoder byte roundtrip, owner-interleaved Cancel/Clear/Start/invalidate");
 std::puts("BLOCKED production export engine: no resumable/cancellation callback during first two whole-file passes; owner-only snapshot has no worker lifetime contract");
}
