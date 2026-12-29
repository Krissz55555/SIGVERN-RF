#include "deep_recognition_fields.h"
#include "deep_evidence_decoder.h"
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <new>
using namespace deep_recognition_fields;
static bool locked=false;
void* operator new(size_t n) {assert(!locked);void* p=std::malloc(n);if(!p) throw std::bad_alloc();return p;}
void* operator new[](size_t n) {return ::operator new(n);}
void operator delete(void* p) noexcept {std::free(p);}
void operator delete[](void* p) noexcept {std::free(p);}
static Engine engine;
static Workspace workspace;
static deep_evidence_decoder::Evidence evidence;
static uint8_t input[192*1024];
static Report expected;
static uint32_t phaseLimits[5]{};
struct Bytes {
  char bytes[128*1024];size_t size=0;
  static bool sink(void* ctx,const char* p,size_t n) {auto& b=*static_cast<Bytes*>(ctx);assert(n<512 && b.size+n<=sizeof(b.bytes));std::memcpy(b.bytes+b.size,p,n);b.size+=n;return true;}
};
static Bytes golden,actual;
static void run(deep_evidence_codec::Source source,uint32_t quota,deep_recognition::Config config=deep_recognition::Config{}) {
  config.synthetic=true;locked=true;engine.begin(source,workspace,config);
  while(engine.report().status==Status::RUNNING) {
    uint32_t before=engine.report().workUnits;engine.step(quota);assert(engine.report().workUnits-before<=quota);
    if(quota==1) for(unsigned i=0;i<5;++i) if(!phaseLimits[i] && engine.report().workCategories[i]) phaseLimits[i]=engine.report().workUnits;
  }
  locked=false;
}
struct Source {
  deep_evidence_codec::Source underlying;bool revoked=false;
  static bool info(void* c,deep_evidence_codec::Info& i) {auto& s=*static_cast<Source*>(c);return !s.revoked && s.underlying.getInfo(s.underlying.context,i);}
  static bool press(void* c,uint8_t p,press_capture::Press& out) {auto& s=*static_cast<Source*>(c);return s.underlying.readPress(s.underlying.context,p,out);}
  static bool packet(void* c,uint8_t p,uint16_t n,press_capture::Packet& out,int16_t* raw,size_t cap) {auto& s=*static_cast<Source*>(c);return s.underlying.readPacket(s.underlying.context,p,n,out,raw,cap);}
  deep_evidence_codec::Source source() {deep_evidence_codec::Source s;s.context=this;s.getInfo=info;s.readPress=press;s.readPacket=packet;return s;}
};
static bool refuse(void*,const char*,size_t) {return false;}
int main(int argc,char** argv) {
  assert(argc==3);FILE* f=std::fopen(argv[1],"rb");assert(f);size_t n=std::fread(input,1,sizeof(input),f);std::fclose(f);
  assert(deep_evidence_decoder::decode(input,n,evidence)==deep_evidence_decoder::Error::OK);
  auto source=evidence.source();run(source,256);expected=engine.report();
  assert(json(engine,Bytes::sink,&golden));
  for(uint32_t quota:{1U,7U,4096U}) {
    run(source,quota);assert(!std::memcmp(&expected,&engine.report(),sizeof(expected)));
    actual.size=0;assert(json(engine,Bytes::sink,&actual));assert(actual.size==golden.size && !std::memcmp(actual.bytes,golden.bytes,golden.size));
  }
  locked=true;
  for(uint16_t q:{1,3,99}) {
    actual.size=0;JsonSerializer writer;assert(writer.begin(engine,Bytes::sink,&actual));
    assert(writer.step(0) && !actual.size);while(!writer.done()) assert(writer.step(q));
    assert(actual.size==golden.size && !std::memcmp(actual.bytes,golden.bytes,golden.size));
  }
  JsonSerializer writer;assert(writer.begin(engine,refuse,nullptr));assert(!writer.step());
  assert(writer.begin(engine,Bytes::sink,&actual));writer.cancel();assert(writer.done() && !writer.ok());
  locked=false;
  f=std::fopen(argv[2],"wb");assert(f);assert(std::fwrite(golden.bytes,1,golden.size,f)==golden.size);assert(!std::fclose(f));
  uint32_t full=engine.report().workUnits;
  for(uint32_t limit:{0U,1U,full/2,full-1}) {
    deep_recognition::Config c;c.workLimit=limit;run(source,13,c);
    assert(engine.report().status==Status::BUDGET_EXHAUSTED && engine.report().structure==Verdict::INSUFFICIENT && !engine.report().completeEvidence);
  }
  for(uint32_t limit:phaseLimits) if(limit && limit<full) {
    deep_recognition::Config c;c.workLimit=limit;run(source,256,c);
    assert(engine.report().status==Status::BUDGET_EXHAUSTED && engine.report().structure==Verdict::INSUFFICIENT);
  }
  Source adapter;adapter.underlying=source;engine.begin(adapter.source(),workspace);
  while(engine.report().status==Status::RUNNING && engine.baseReport().status!=Status::COMPLETE) engine.step(4096);
  if(engine.report().status==Status::RUNNING) {
    adapter.revoked=true;engine.step();assert(engine.report().status==Status::SOURCE_CHANGED && !engine.report().completeEvidence);
  }
  engine.begin(source,workspace);
  while(engine.report().status==Status::RUNNING && !engine.report().workCategories[1]) engine.step(256);
  if(engine.report().status==Status::RUNNING) {engine.cancel();assert(engine.report().status==Status::CANCELLED && engine.report().structure==Verdict::INSUFFICIENT);}
  engine.begin(source,workspace);engine.step(0);engine.cancel();assert(engine.report().status==Status::CANCELLED);engine.step();assert(engine.report().status==Status::CANCELLED);
  std::printf("PASS quota/golden identity, serializer, allocation guard, phase budgets, Source revoke/cancel; workspace=%zu engine=%zu new_report=%zu base_report=%zu work=%u\n",sizeof(workspace),sizeof(engine),sizeof(Report),sizeof(deep_recognition::Report),full);
}
