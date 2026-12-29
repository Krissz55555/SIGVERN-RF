#include "deep_recognition.h"
#include "deep_evidence_decoder.h"
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <initializer_list>
using namespace deep_recognition;
static bool forbidAllocation=false;
void* operator new(size_t n) {assert(!forbidAllocation);void* p=std::malloc(n);if(!p) throw std::bad_alloc();return p;}
void* operator new[](size_t n) {return ::operator new(n);}
void operator delete(void* p) noexcept {std::free(p);}
void operator delete[](void* p) noexcept {std::free(p);}
static Workspace w;
static Engine e;
static deep_evidence_decoder::Evidence evidence;
static uint8_t input[192*1024];
static Report expected;
static uint32_t phaseLimits[7]{};
static bool sink(void* p,const char* s,size_t n) {return std::fwrite(s,1,n,static_cast<FILE*>(p))==n;}
struct Bytes {
  char data[64*1024];size_t n=0,calls=0;
  static bool write(void* p,const char* s,size_t n) {auto& b=*static_cast<Bytes*>(p);assert(n<512 && b.n+n<=sizeof(b.data));std::memcpy(b.data+b.n,s,n);b.n+=n;++b.calls;return true;}
};
static Bytes serialized,stepped;
static bool rejectSink(void*,const char*,size_t) {return false;}
struct Adapter {
  deep_evidence_codec::Source underlying;
  unsigned mode=0,reads=0;
  static bool info(void* p,deep_evidence_codec::Info& i) {
    auto& a=*static_cast<Adapter*>(p);if(!a.underlying.getInfo(a.underlying.context,i)) return false;
    if(a.mode==1 && a.reads) ++i.key.revision;
    if(a.mode==9) i.pulses=40961;
    if(a.mode==10) {
      press_capture::Press last;assert(a.underlying.readPress(a.underlying.context,4,last));
      i.packets-=last.packets;i.pulses-=last.pulses;
    }
    return true;
  }
  static bool press(void* p,uint8_t n,press_capture::Press& out) {
    auto& a=*static_cast<Adapter*>(p);
    if(!a.underlying.readPress(a.underlying.context,n,out)) return false;
    if(a.mode==4) out.packets=17;
    if(a.mode==5) out.pulses=8193;
    if(a.mode==6) {out.collectorSession=1;out.attempt=1;}
    if(a.mode==10 && n==4) {out.packets=out.pulses=out.sourcePackets=0;}
    if(a.mode==11 && n==4) out.approved=false;
    return true;
  }
  static bool packet(void* p,uint8_t n,uint16_t k,press_capture::Packet& out,int16_t* raw,size_t cap) {
    auto& a=*static_cast<Adapter*>(p);++a.reads;
    if(a.mode==2) return false;
    if(!a.underlying.readPacket(a.underlying.context,n,k,out,raw,cap)) return false;
    if(a.mode==3) out.offset=8192;
    if(a.mode==7) out.raw.pulseCount=2049;
    if(a.mode==8) out.raw.decision=ProtocolEngineDecisionState(255);
    return true;
  }
  deep_evidence_codec::Source source() {
    deep_evidence_codec::Source s;s.context=this;s.getInfo=info;s.readPress=press;s.readPacket=packet;return s;
  }
};
static void run(deep_evidence_codec::Source s,uint32_t quota,Config c=Config{}) {
  c.synthetic=true;forbidAllocation=true;
  e.begin(s,w,c);
  unsigned calls=0;
  while(e.report().status==Status::RUNNING) {
    uint32_t previous=e.report().workUnits;e.step(quota);
    if(quota==1) for(unsigned i=0;i<7;++i) if(!phaseLimits[i] && e.report().workByCategory[i]) phaseLimits[i]=e.report().workUnits;
    assert(e.report().workUnits-previous<=quota);assert(++calls<65000001);
  }
  forbidAllocation=false;
}
int main(int argc,char** argv) {
  assert(argc==3);
  FILE* f=std::fopen(argv[1],"rb");assert(f);size_t n=std::fread(input,1,sizeof(input),f);std::fclose(f);
  assert(deep_evidence_decoder::decode(input,n,evidence)==deep_evidence_decoder::Error::OK);
  auto s=evidence.source();
  run(s,256);expected=e.report();
  // Padding is deterministic because report is value initialized. Semantic JSON
  // identity is independently checked by the Python harness and golden files.
  for(uint32_t q: {1U,7U,4096U}) {
    run(s,q);assert(std::memcmp(&expected,&e.report(),sizeof(Report))==0);
  }
  f=std::fopen(argv[2],"wb");assert(f);assert(json(e.report(),sink,f));assert(std::fclose(f)==0);
  forbidAllocation=true;
  assert(json(e.report(),Bytes::write,&serialized));
  for(uint16_t quota:{1,3,100}) {
    stepped.n=stepped.calls=0;JsonSerializer writer;assert(writer.begin(e.report(),Bytes::write,&stepped));
    assert(writer.step(0) && stepped.n==0);
    while(!writer.done()) {size_t calls=stepped.calls;assert(writer.step(quota));assert(stepped.calls-calls<=size_t(quota)*84);}
    assert(stepped.n==serialized.n && !std::memcmp(stepped.data,serialized.data,serialized.n));
  }
  JsonSerializer writer;assert(writer.begin(e.report(),rejectSink,nullptr));assert(!writer.step() && writer.done());
  assert(writer.begin(e.report(),Bytes::write,&stepped));writer.cancel();assert(!writer.ok() && writer.done());
  forbidAllocation=false;
  const uint32_t full=e.report().workUnits;
  for(uint32_t limit: {0U,1U,4U,5U,100U,4096U,full/2,full-1}) {
    Config c;c.workLimit=limit;run(s,17,c);
    assert(e.report().status==Status::BUDGET_EXHAUSTED);
    assert(e.report().verdict==Verdict::INSUFFICIENT && e.report().workUnits==limit);
  }
  for(uint32_t limit:phaseLimits) if(limit && limit<full) {
    Config c;c.workLimit=limit;run(s,256,c);
    assert(e.report().status==Status::BUDGET_EXHAUSTED && e.report().verdict==Verdict::INSUFFICIENT);
  }
  e.begin(s,w);e.step(0);assert(e.report().workUnits==0);e.cancel();
  assert(e.report().status==Status::CANCELLED);e.step();assert(e.report().status==Status::CANCELLED);
  for(unsigned m=1;m<=11;++m) {
    Adapter a;a.underlying=s;a.mode=m;run(a.source(),19);
    assert(e.report().verdict!=Verdict::CONSISTENT_STRUCTURE);
    if(m==1 || m==2) assert(e.report().status==Status::SOURCE_CHANGED);
    if(m==3 || m==4 || m==5 || m==7 || m==9) assert(e.report().status==Status::INVALID_INPUT);
  }
  Config invalid;invalid.workLimit=64000001;e.begin(s,w,invalid);assert(e.report().status==Status::INVALID_INPUT);
  invalid=Config{};invalid.periodLimit=1025;e.begin(s,w,invalid);assert(e.report().status==Status::INVALID_INPUT);
  std::printf("PASS quota identity, begin/step allocation guard, exhaustion, cancel, Source faults, bounds; workspace=%zu engine=%zu report=%zu decoder=%zu work=%u\n",sizeof(w),sizeof(e),sizeof(Report),sizeof(evidence),full);
}
