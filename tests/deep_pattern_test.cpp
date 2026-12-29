#include "deep_discovery.h"
#include "deep_discovery_web.h"
#include <WebServer.h>
#include "deep_analyzer_platform.h"
#include <algorithm>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {
std::mutex collectorMutex;
std::atomic<bool> initialized{false}, failNextAllocation{false};
std::atomic<uint32_t> clockMs{100};
std::atomic<size_t> liveBytes{0}, peakBytes{0};
union AllocationHeader { size_t bytes; std::max_align_t align; };
}
namespace deep_analyzer_platform {
bool begin(){initialized=true;return true;}
bool lock(bool wait){if(!initialized)return false;if(wait){collectorMutex.lock();return true;}return collectorMutex.try_lock();}
void unlock(){collectorMutex.unlock();}
uint32_t nowMs(){return clockMs;}
void* allocate(size_t bytes){
  if(failNextAllocation.exchange(false))return nullptr;
  auto* p=static_cast<AllocationHeader*>(std::malloc(bytes+sizeof(AllocationHeader)));assert(p);
  p->bytes=bytes;size_t total=liveBytes.fetch_add(bytes)+bytes;
  size_t previous=peakBytes.load();while(previous<total && !peakBytes.compare_exchange_weak(previous,total)){}
  return p+1;
}
void release(void* memory){if(!memory)return;auto* p=static_cast<AllocationHeader*>(memory)-1;liveBytes-=p->bytes;std::free(p);}
}
uint32_t deepDiscoveryMicros(){return std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();}
using deep_pattern::Engine;
using deep_pattern::PairStatus;
using deep_pattern::SectionStatus;
using Pulses=std::vector<int16_t>;
Pulses pattern(size_t n,uint32_t seed=7123){
  Pulses p;for(size_t i=0;i<n;++i){seed=seed*1664525U+1013904223U;int v=((seed>>25)&1)?960:320;p.push_back(i%2?-v:v);}return p;
}
Pulses jitter(const Pulses& p){Pulses r=p;for(size_t i=0;i<p.size();++i)r[i]=int(p[i])*(105+int(i%7))/100;return r;}
Pulses repeat(const Pulses& p,int count){Pulses r;while(count--)r.insert(r.end(),p.begin(),p.end());return r;}
DeepAnalyzerMetadata meta(const Pulses& p,float frequency=433.92F,uint8_t radio=1){
  DeepAnalyzerMetadata m{};m.capturedAtMs=clockMs;m.radioId=radio;m.frequencyMHz=frequency;m.rssiDbm=-45;m.pulseCount=p.size();m.decision=ProtocolEngineDecisionState::UNKNOWN;
  for(auto v:p) m.durationUs+=std::abs(int(v));
  return m;
}
void load(Engine& e,unsigned index,const Pulses& p,float frequency=433.92F,uint8_t radio=1){e.metadata(index)=meta(p,frequency,radio);std::copy(p.begin(),p.end(),e.input(index));}
void run(Engine& e){assert(e.seal());uint32_t loops=0;while(!e.report().complete&&!e.report().budgetExhausted&&!e.report().invalidInput){auto before=e.report().workUnits;e.step();assert(e.report().workUnits-before<=deep_pattern::SliceWork+1);assert(++loops<100000);} }
std::unique_ptr<Engine> analyze(const std::vector<Pulses>& samples){std::unique_ptr<Engine> e(new Engine);assert(e->begin(7,samples.size()));for(unsigned i=0;i<samples.size();++i)load(*e,i,samples[i]);run(*e);assert(e->report().complete);return e;}
void submit(const Pulses& p){const auto m=meta(p);deepAnalyzerObserve(RawCapture(p.data(),p.size(),m.durationUs,m.rssiDbm,m.frequencyMHz,m.radioId,m.capturedAtMs),m.decision,true,true);}
void drain(){for(unsigned i=0;i<100000;++i){auto s=deepDiscoverySummary().state;if(s!=DeepDiscoveryState::QUEUED&&s!=DeepDiscoveryState::SNAPSHOT&&s!=DeepDiscoveryState::ANALYZING)return;deepDiscoveryLoop();}assert(false);}
bool sink(const char* p,size_t n,void* ctx){static_cast<std::string*>(ctx)->append(p,n);return true;}
bool failingSink(const char*,size_t,void*){return false;}
int main(){
  const Pulses base=pattern(128);
  auto e=analyze({base,jitter(base)});
  assert(e->report().pairs[0].groupCompatible && e->report().pairs[0].score>=98);
  assert(e->report().groupCount==1 && e->report().groups[0].sectionStatus==SectionStatus::AVAILABLE);
  assert(std::equal(base.begin(),base.end(),e->input(0)));
  for(int shift=1;shift<=2;++shift){Pulses offset=base;offset.insert(offset.begin(),shift,777);e=analyze({base,offset});assert(e->report().pairs[0].shift==shift && e->report().pairs[0].groupCompatible);e=analyze({offset,base});assert(e->report().pairs[0].shift==-shift&&e->report().pairs[0].groupCompatible);}
  Pulses different=pattern(128,499),preamble=different;std::copy(base.begin(),base.begin()+16,preamble.begin());
  e=analyze({base,preamble});assert(!e->report().pairs[0].groupCompatible&&e->report().pairs[0].score<85);
  Pulses inverted=base;for(auto& v:inverted)v=-v;e=analyze({base,inverted});assert(!e->report().pairs[0].groupCompatible);
  e=analyze({base,pattern(57)});assert(e->report().pairs[0].status==PairStatus::POOR_ALIGNMENT);
  Pulses variable=base;variable[40]=variable[40]>500?320:960;variable[41]=variable[41]<-500?-320:-960;
  e=analyze({base,variable});assert(e->report().pairs[0].groupCompatible);bool found=false;for(unsigned i=0;i<e->report().groups[0].sectionCount;++i)found|=!e->report().groups[0].sections[i].stable;assert(found);
  Pulses frame=pattern(64,888);e=analyze({repeat(frame,3),jitter(repeat(frame,4))});
  assert(e->report().features[0].repeatPeriod==64 && e->report().features[0].repeatCount==3);
  assert(e->report().features[1].repeatCount==4 && e->report().pairs[0].groupCompatible);
  e.reset(new Engine);assert(e->begin(1,4));load(*e,0,base);load(*e,1,base,868.35F);load(*e,2,base,433.92F,2);load(*e,3,base,434.2F);run(*e);
  for(unsigned i=0;i<e->report().pairCount;++i)assert(!e->report().pairs[i].groupCompatible);
  assert(e->report().groupCount==4);
  e=analyze({base});assert(e->report().pairCount==0&&e->report().groups[0].sectionStatus==SectionStatus::INSUFFICIENT);
  // Complete link, not transitive closure: A~B and B~C, but A!~C.
  auto b=base,c=base;
  for(unsigned i=20;i<32;++i){c[i]=c[i]>0?(c[i]>500?320:960):(c[i]<-500?-320:-960);if(i<26)b[i]=c[i];}
  e=analyze({base,b,c});assert(e->report().pairs[0].groupCompatible);assert(!e->report().pairs[1].groupCompatible);assert(e->report().pairs[2].groupCompatible);assert(e->report().groupCount==2&&e->report().groups[0].members==3);
  // Poorly constrained repetitive timing: do not invent alignment/sections.
  Pulses flat(128);for(unsigned i=0;i<flat.size();++i)flat[i]=i%2?-320:320;
  e=analyze({flat,flat});assert(e->report().features[0].timingPeriodOnly);assert(e->report().pairs[0].status==PairStatus::UNCERTAIN);assert(e->report().groups[0].sectionCount==0);
  Pulses longA=pattern(2048,918),longB=pattern(2048,517);std::copy(longA.begin(),longA.begin()+512,longB.begin());
  e=analyze({longA,longB});assert(e->report().pairs[0].score<85);assert(e->report().features[0].effectiveCount==2048);
  Pulses fragmented=longA;for(unsigned i=30;i<70;++i){unsigned k=i*10;fragmented[k]=fragmented[k]>500?320:960;}
  e=analyze({longA,fragmented});assert(e->report().pairs[0].groupCompatible);assert(e->report().groups[0].sectionStatus==SectionStatus::TOO_FRAGMENTED&&e->report().groups[0].sectionCount==0);
  std::vector<Pulses> maximum(16,longA);e=analyze(maximum);assert(e->report().pairCount==120&&e->report().processedCount==16&&e->report().groupCount==1);
  for(unsigned i=0;i<16;++i)assert(std::equal(longA.begin(),longA.end(),e->input(i)));
  const auto maxWork=e->report().workUnits;
  DeepDiscoverySummary jsonSummary;jsonSummary.state=DeepDiscoveryState::READY;jsonSummary.sessionId=7;jsonSummary.inputCount=16;
  std::string json;assert(deepDiscoveryJson(jsonSummary,&e->report(),sink,&json));assert(json.size()<65536);assert(!deepDiscoveryJson(jsonSummary,&e->report(),failingSink,nullptr));
  FILE* file=std::fopen("tests/.build_deep_pattern/report.json","wb");assert(file);std::fwrite(json.data(),1,json.size(),file);std::fclose(file);
  // Algorithm outputs are byte-for-byte deterministic at the JSON level.
  auto duplicate=analyze(maximum);std::string json2;assert(deepDiscoveryJson(jsonSummary,&duplicate->report(),sink,&json2));assert(json==json2);
  assert(!e->begin(1,17));assert(!e->begin(1,0));assert(e->begin(1,1,20));load(*e,0,base);run(*e);assert(e->report().budgetExhausted&&!e->report().complete);
  assert(e->begin(1,1));load(*e,0,base);e->metadata(0).pulseCount=2049;assert(!e->seal());
  assert(e->begin(1,1));load(*e,0,base);e->input(0)[3]=0;run(*e);assert(e->report().invalidInput);
  // Deterministic boundary/fuzz cases, including negative max int16 duration.
  for(unsigned i=0;i<50;++i){
    auto a=pattern(1+(i*43)%2048,91+i),b=pattern(1+(i*71)%2048,101+i);
    if(i==49)a[0]=-32768;
    auto fuzz=analyze({a,b});assert(fuzz->report().complete);
  }
  // Service lifecycle uses the actual Step 1 collector and real production engine.
  assert(deepDiscoveryRequest()==DeepDiscoveryRequest::UNAVAILABLE);assert(deepAnalyzerBegin());
  assert(deepDiscoveryRequest()==DeepDiscoveryRequest::NOT_CLOSED);
  assert(deepAnalyzerStart());assert(deepDiscoveryRequest()==DeepDiscoveryRequest::NOT_CLOSED);deepAnalyzerStop();assert(deepDiscoveryRequest()==DeepDiscoveryRequest::EMPTY);
  assert(deepAnalyzerStart());submit(base);submit(jitter(base));deepAnalyzerStop();
  const auto firstSession=deepAnalyzerGeneration();
  assert(deepDiscoveryRequest()==DeepDiscoveryRequest::ACCEPTED);
  assert(deepDiscoverySummary().allocatedBytes==0);
  assert(deepDiscoveryRequest()==DeepDiscoveryRequest::BUSY);
  drain();assert(deepDiscoverySummary().state==DeepDiscoveryState::READY);assert(deepDiscoveryReport()->sessionId==firstSession);
  assert(deepDiscoveryRequest()==DeepDiscoveryRequest::ALREADY_READY);
  int16_t raw[2048];DeepAnalyzerMetadata m;assert(deepAnalyzerReadSample(0,m,raw,2048));assert(std::equal(base.begin(),base.end(),raw));
  deepAnalyzerClear();assert(deepDiscoveryReport()==nullptr&&deepDiscoverySummary().state==DeepDiscoveryState::STALE);
  assert(liveBytes==0);
  assert(!deepAnalyzerReadSample(0,m,raw,2048,firstSession));
  // Same millisecond Start still changes identity. No uptime-based identity collision.
  assert(deepAnalyzerStart());submit(base);deepAnalyzerStop();assert(deepAnalyzerGeneration()!=firstSession);
  assert(deepDiscoveryRequest()==DeepDiscoveryRequest::ACCEPTED);failNextAllocation=true;deepDiscoveryLoop();assert(deepDiscoverySummary().state==DeepDiscoveryState::NO_MEMORY);assert(deepAnalyzerGetDiagnostics().sampleCount==1);
  assert(deepDiscoveryRequest()==DeepDiscoveryRequest::ACCEPTED);deepDiscoveryLoop();assert(deepDiscoverySummary().state==DeepDiscoveryState::SNAPSHOT);
  assert(deepAnalyzerStart());submit(different);deepAnalyzerStop();deepDiscoveryLoop();assert(deepDiscoverySummary().state==DeepDiscoveryState::STALE);
  assert(deepDiscoveryRequest()==DeepDiscoveryRequest::ACCEPTED);deepDiscoveryCancel();deepDiscoveryLoop();assert(deepDiscoverySummary().state==DeepDiscoveryState::CANCELLED);
  // Concurrent Clear/Start invalidates snapshot/processing safely, including same tick.
  for(unsigned iteration=0;iteration<20;++iteration){
    deepAnalyzerClear();assert(deepAnalyzerStart());submit(longA);submit(longA);deepAnalyzerStop();
    assert(deepDiscoveryRequest()==DeepDiscoveryRequest::ACCEPTED);
    for(unsigned t=0;t<iteration%6;++t)deepDiscoveryLoop();
    std::thread controls([&](){deepAnalyzerClear();deepAnalyzerStart();submit(base);deepAnalyzerStop();});
    deepDiscoveryLoop();controls.join();deepDiscoveryLoop();assert(deepDiscoverySummary().state==DeepDiscoveryState::STALE);assert(!deepDiscoveryReport());
  }
  deepAnalyzerClear();assert(deepAnalyzerStart());for(unsigned i=0;i<16;++i)submit(longA);
  assert(deepAnalyzerGetDiagnostics().state==DeepAnalyzerState::FULL);
  assert(deepDiscoveryRequest()==DeepDiscoveryRequest::ACCEPTED);
  std::atomic<bool> stop{false};std::atomic<unsigned> rfProgress{0};
  std::thread rf([&](){while(!stop){submit(base);++rfProgress;}});
  drain();stop=true;rf.join();assert(rfProgress>0);assert(deepDiscoverySummary().state==DeepDiscoveryState::READY);
  assert(deepAnalyzerGetDiagnostics().sampleCount==16);
  WebServer maximumServer;deepDiscoveryWebBegin(maximumServer);
  maximumServer.invoke("/api/deep-analyzer/report",HTTP_GET);
  assert(maximumServer.status==200&&maximumServer.length==maximumServer.body.size());
  deepDiscoveryCancel();deepDiscoveryLoop();deepAnalyzerClear();assert(liveBytes==0);
  assert(peakBytes<=66*1024+90*1024+64*1024);
  WebServer server;deepDiscoveryWebBegin(server);
  server.invoke("/api/deep-analyzer/analyze",HTTP_GET);assert(server.status==404);
  server.invoke("/api/deep-analyzer/analyze",HTTP_POST);assert(server.status==409);
  assert(deepAnalyzerStart(1));submit(base);clockMs+=2;
  server.invoke("/api/deep-analyzer/analyze",HTTP_POST);assert(server.status==202);
  assert(deepDiscoverySummary().state==DeepDiscoveryState::QUEUED&&deepDiscoverySummary().allocatedBytes==0);
  server.invoke("/api/deep-analyzer/analyze",HTTP_POST);assert(server.status==409);
  drain();server.invoke("/api/deep-analyzer/report",HTTP_GET);
  assert(server.status==200&&server.length==server.body.size()&&server.cache=="no-store");
  file=std::fopen("tests/.build_deep_pattern/api-report.json","wb");assert(file);std::fwrite(server.body.data(),1,server.body.size(),file);std::fclose(file);
  failNextAllocation=true;server.invoke("/api/deep-analyzer/report",HTTP_GET);assert(server.status==503);
  server.invoke("/api/deep-analyzer/analyze",HTTP_POST);assert(server.status==200);
  deepAnalyzerClear();server.invoke("/api/deep-analyzer/report",HTTP_GET);assert(server.status==200&&server.body.find("stale")!=std::string::npos&&server.body.find("\"report\":null")!=std::string::npos);
  assert(liveBytes==0);
  printf("PASS engine + lifecycle: max dataset work=%u, workspace=%zu, JSON=%zu bytes, peak PSRAM model=%zu; RF stub progressed\n",maxWork,sizeof(Engine),json.size(),peakBytes.load());
}
