#include "press_capture.h"
#include "deep_evidence.h"
#include "press_capture_web.h"
#include "deep_analyzer_platform.h"
#include <WebServer.h>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>
namespace {
std::mutex mutex;
std::atomic<bool> initialized{false},failAllocation{false};
std::atomic<uint32_t> now{100};
size_t bytes=0,peak=0;
void* lastAllocation=nullptr;
union Header {size_t size;std::max_align_t alignment;};
}
namespace deep_analyzer_platform {
uint64_t bootId(){return 0x123456789abcdefULL;}
bool begin(){initialized=true;return true;}
bool lock(bool wait){if(!initialized)return false;if(wait){mutex.lock();return true;}return mutex.try_lock();}
void unlock(){mutex.unlock();}
uint32_t nowMs(){return now;}
void* allocate(size_t count){if(failAllocation.exchange(false))return nullptr;auto p=static_cast<Header*>(std::malloc(sizeof(Header)+count));assert(p);p->size=count;bytes+=count;if(bytes>peak)peak=bytes;lastAllocation=p+1;return p+1;}
void release(void* ptr){if(!ptr)return;auto p=static_cast<Header*>(ptr)-1;bytes-=p->size;std::free(p);}
}
uint32_t deepDiscoveryMicros(){return std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();}
namespace pc=press_capture;
using Pulses=std::vector<int16_t>;
Pulses pattern(unsigned count,int variant=0){Pulses p;for(unsigned i=0;i<count;++i)p.push_back((i%2?-1:1)*((i+variant)%3?320:960));return p;}
void submit(const Pulses& p,bool valid=true,bool complete=true,ProtocolEngineDecisionState decision=ProtocolEngineDecisionState::UNKNOWN,uint8_t radio=1,float freq=433.92F,uint32_t advance=100){
 now+=advance;uint32_t duration=0;for(auto v:p)duration+=std::abs(int(v));
 deepAnalyzerObserve(RawCapture(p.data(),p.size(),duration,-45,freq,radio,now),decision,valid,complete);
}
pc::Result cmd(pc::Command c){auto s=pc::summary();return pc::command(c,s.session,s.revision);}
void drain(){for(unsigned i=0;i<20&&pc::summary().state==pc::State::COPYING;++i)pc::loop();assert(pc::summary().state!=pc::State::COPYING);}
void finish(){assert(cmd(pc::Command::FINISH)==pc::Result::OK);drain();assert(pc::summary().state==pc::State::REVIEW);}
void start(){assert(cmd(pc::Command::START)==pc::Result::OK);assert(cmd(pc::Command::ARM)==pc::Result::OK);}
void cleanup(){assert(cmd(pc::Command::CANCEL)==pc::Result::OK);deepAnalyzerClear();deep_evidence::status();assert(bytes==0);}
void issue(uint32_t flag){pc::Press p;assert(pc::readPress(pc::summary().approved,p));assert(p.issues&flag);assert(pc::approvable(p)==(flag!=pc::EMPTY&&flag!=pc::READ_FAILED));}
void verify(unsigned press,unsigned packet,const Pulses& expected){pc::Packet m;int16_t raw[2048];assert(pc::readPacket(pc::summary().session,press,packet,m,raw,2048));assert(m.raw.pulseCount==expected.size());assert(std::memcmp(raw,expected.data(),expected.size()*2)==0);}
void webCommand(WebServer& server,const char* action){auto s=pc::summary();server.arguments["session_id"]=std::to_string(s.session);server.arguments["revision"]=std::to_string(s.revision);server.invoke(action,HTTP_POST);}
int main(){
 assert(pc::summary().state==pc::State::INACTIVE&&bytes==0);
 assert(cmd(pc::Command::START)==pc::Result::UNAVAILABLE);assert(deepAnalyzerBegin());
 failAllocation=true;assert(cmd(pc::Command::START)==pc::Result::NO_MEMORY);assert(bytes==0);
 assert(deepAnalyzerStart());assert(cmd(pc::Command::START)==pc::Result::COLLECTOR_BUSY);deepAnalyzerClear();
 const auto a=pattern(50),b=pattern(30,1),c=pattern(30,2);
 // Five USER approvals, not five frames. Each three-packet burst is one attempt.
 start();auto token=pc::summary();submit(a);submit(b);submit(c);finish();
 assert(pc::summary().approved==0);assert(pc::command(pc::Command::ACCEPT,token.session,token.revision)==pc::Result::BAD_TOKEN);
 assert(cmd(pc::Command::ARM)==pc::Result::BAD_STATE);
 verify(0,0,a);verify(0,1,b);verify(0,2,c);
 pc::Press p;assert(pc::readPress(0,p)&&p.packets==3&&p.pulses==110&&p.packet[1].finalizedDeltaMs==100);
 token=pc::summary();assert(cmd(pc::Command::ACCEPT)==pc::Result::OK);
 assert(pc::command(pc::Command::ACCEPT,token.session,token.revision)==pc::Result::BAD_TOKEN);
 assert(pc::summary().approved==1&&pc::summary().state==pc::State::AWAIT_PRESS);
 submit(a);assert(pc::summary().approved==1); // while waiting, no automatic next capture
 for(unsigned i=1;i<5;++i){assert(cmd(pc::Command::ARM)==pc::Result::OK);submit(a);submit(b);submit(c);finish();assert(cmd(pc::Command::ACCEPT)==pc::Result::OK);}
 assert(pc::summary().state==pc::State::COMPLETE&&pc::summary().approved==5);
 for(unsigned i=0;i<5;++i){verify(i,0,a);verify(i,1,b);verify(i,2,c);}
 assert(cmd(pc::Command::ARM)==pc::Result::BAD_STATE);assert(cmd(pc::Command::START)==pc::Result::BAD_STATE);
 const uint32_t oldSession=pc::summary().session;cleanup();
 // No retained RAW means no approval, even when invalid reception was observed.
 start();now+=100;
 deepAnalyzerObserve(RawCapture(nullptr,3,0,-45,433.92F,1,now),ProtocolEngineDecisionState::UNKNOWN,false,false,"too_few_pulses","stale_partial");
 finish();assert(pc::readPress(0,p)&&p.unsafeDetails==1&&!p.packets);
 assert(cmd(pc::Command::ACCEPT)==pc::Result::REJECTED);cleanup();
 // Integrity failures block approval even if a descriptor claims stored RAW.
 pc::Press corrupt{};corrupt.packets=1;corrupt.sourcePackets=1;corrupt.pulses=1;
 corrupt.packet[0].raw.pulseCount=1;corrupt.packet[0].offset=2;
 assert(!pc::approvable(corrupt));corrupt.packet[0].offset=0;corrupt.issues=pc::READ_FAILED;
 assert(!pc::approvable(corrupt));
 // Original rejection/finalization labels and unsafe vs invalid distinction.
 start();now+=100;
 deepAnalyzerObserve(RawCapture(a.data(),a.size(),30000,-45,433.92F,1,now),ProtocolEngineDecisionState::UNKNOWN,false,false,"random_timing_pattern","stale_partial");
 deepAnalyzerObserve(RawCapture(nullptr,3,0,-45,433.92F,1,now),ProtocolEngineDecisionState::UNKNOWN,false,false,"too_few_pulses","stale_partial");
 finish();verify(0,0,a);assert(pc::readPress(0,p)&&p.unsafeDetails==1&&p.packets==1);
 assert(!std::strcmp(p.packet[0].raw.rejectionReason,"random_timing_pattern"));
 assert(!std::strcmp(p.packet[0].raw.finalizeReason,"stale_partial"));
 assert((p.packet[0].raw.qualityFlags&11)==11);
 assert(cmd(pc::Command::ACCEPT)==pc::Result::OK);cleanup();
 // DSC-like rejected packets remain exact, independently approved evidence.
 start();
 for(unsigned i=0;i<5;++i){
   if(i)assert(cmd(pc::Command::ARM)==pc::Result::OK);
   submit(a,i==0);submit(b,i==0);
   if(i==0){submit(c);submit(a);}
   finish();verify(i,0,a);verify(i,1,b);
   assert(pc::readPress(i,p)&&p.retainedInvalid==(i==0?0U:2U)&&p.packets==(i==0?4:2));
   if(i)assert(!p.packet[1].raw.baseValid&&p.packet[1].raw.qualityFlags==1);
   DeepAnalyzerMetadata excluded;int16_t raw[2048];
   assert(!deepAnalyzerReadSample(0,excluded,raw,2048));
   assert(!deepAnalyzerReadSample(0,excluded,raw,2048,pc::summary().collectorSession));
   assert(cmd(pc::Command::ACCEPT)==pc::Result::OK);
 }
 assert(pc::summary().approved==5);cleanup();
 // Single packet forms of different lengths and timing are stored losslessly.
 start();assert(pc::summary().session!=oldSession);
 for(unsigned i=0;i<5;++i){if(i)assert(cmd(pc::Command::ARM)==pc::Result::OK);auto x=pattern(i%2?180:50);for(auto& v:x)v=v*(100+int(i))/100;submit(x,true,true,ProtocolEngineDecisionState::UNKNOWN,1,433.92F,300);finish();verify(i,0,x);assert(cmd(pc::Command::ACCEPT)==pc::Result::OK);}cleanup();
 // Retry replaces only the draft; accepted evidence remains exact.
 start();submit(a);finish();assert(cmd(pc::Command::ACCEPT)==pc::Result::OK);
 assert(cmd(pc::Command::ARM)==pc::Result::OK);submit(c);finish();assert(cmd(pc::Command::RETRY)==pc::Result::OK);
 assert(pc::summary().approved==1);verify(0,0,a);assert(cmd(pc::Command::ARM)==pc::Result::OK);submit(b);finish();verify(1,0,b);assert(cmd(pc::Command::ACCEPT)==pc::Result::OK);cleanup();
 start();finish();issue(pc::EMPTY);cleanup();
 start();submit(a,false);submit(a);finish();issue(pc::INVALID);cleanup();
 start();submit(a,true,false);submit(a);finish();issue(pc::INCOMPLETE);cleanup();
 start();submit(a,true,true,ProtocolEngineDecisionState::KNOWN);submit(a);finish();issue(pc::KNOWN_SEEN);cleanup();
 start();submit(a);submit(a,true,true,ProtocolEngineDecisionState::UNKNOWN,2);finish();issue(pc::MIXED_SOURCE);cleanup();
 start();submit(a);submit(a,true,true,ProtocolEngineDecisionState::UNKNOWN,1,868.35F);finish();issue(pc::MIXED_SOURCE);cleanup();
 // AMBIGUOUS is evidence only; no learnability or routing is generated in 3A.
 start();submit(a,true,true,ProtocolEngineDecisionState::AMBIGUOUS);finish();assert(cmd(pc::Command::ACCEPT)==pc::Result::OK);cleanup();
 start();submit(a,true,true,ProtocolEngineDecisionState::UNKNOWN,1,433.92F,0);finish();issue(pc::BOUNDARY);cleanup();
 start();submit(a);now+=pc::CaptureWindowMs;pc::loop();drain();issue(pc::TIMED_OUT);cleanup();
 start();submit(a);deepAnalyzerStop();pc::loop();drain();issue(pc::EXTERNAL_STOP);cleanup();
 start();submit(a);mutex.lock();std::thread dropped([&](){submit(a);});dropped.join();mutex.unlock();finish();issue(pc::BUSY_DROP);cleanup();
 start();for(unsigned i=0;i<16;++i)submit(b);pc::loop();drain();issue(pc::CAPACITY);assert(pc::readPress(0,p)&&p.packets==16);cleanup();
 const auto longRaw=pattern(2048);
 start();for(unsigned i=0;i<4;++i)submit(longRaw,true,true,ProtocolEngineDecisionState::UNKNOWN,1,433.92F,1500);finish();assert(pc::readPress(0,p)&&p.pulses==8192&&!p.issues);verify(0,3,longRaw);assert(cmd(pc::Command::ACCEPT)==pc::Result::OK);cleanup();
 start();for(unsigned i=0;i<5;++i)submit(longRaw,true,true,ProtocolEngineDecisionState::UNKNOWN,1,433.92F,1500);finish();issue(pc::CAPACITY);assert(pc::readPress(0,p)&&p.packets==4&&p.sourcePackets==5);cleanup();
 // Capacity is a warning; actual post-full arrivals are counted separately.
 start();for(unsigned i=0;i<18;++i)submit(b);pc::loop();drain();
 assert(pc::readPress(0,p)&&p.packets==16&&p.storageLostPackets==2);
 assert(cmd(pc::Command::ACCEPT)==pc::Result::OK);cleanup();
 // Allocation failure on ARM never advances or discards approved presses.
 assert(cmd(pc::Command::START)==pc::Result::OK);failAllocation=true;assert(cmd(pc::Command::ARM)==pc::Result::NO_MEMORY);assert(pc::summary().approved==0);assert(cmd(pc::Command::ARM)==pc::Result::OK);submit(a);finish();cleanup();
 // Clear/Start in each phase: compare-and-control never stops a newer collector.
 for(unsigned phase=0;phase<5;++phase){
   start();submit(a);if(phase>=1){assert(cmd(pc::Command::FINISH)==pc::Result::OK);if(phase>=2)drain();if(phase>=3)assert(cmd(pc::Command::ACCEPT)==pc::Result::OK);}
   const auto generation=deepAnalyzerGeneration();
   std::thread change([&](){deepAnalyzerClear();assert(deepAnalyzerStart());});pc::loop();change.join();pc::loop();
   assert(pc::summary().state==pc::State::STALE);
   if(phase>=3)verify(0,0,a);
   assert(!deepAnalyzerStopSession(generation));assert(!deepAnalyzerClearSession(generation));
   assert(cmd(pc::Command::CANCEL)==pc::Result::OK);assert(deepAnalyzerGetDiagnostics().state==DeepAnalyzerState::COLLECTING);deepAnalyzerClear();assert(bytes==0);
 }
 // Concurrent producer keeps running while Core 0 polls; overflow/loss is
 // reported; explicit approval retains the loss warning. Not a hardware latency test.
 start();std::atomic<unsigned> produced{0};std::atomic<bool> producerDone{false};
 std::thread producer([&](){for(unsigned i=0;i<500;++i){submit(b,true,true,ProtocolEngineDecisionState::UNKNOWN,1,433.92F,1);++produced;}producerDone=true;});
 while(!producerDone) { pc::loop(); }
 producer.join();
 if(pc::summary().state==pc::State::CAPTURING)finish();else drain();
 assert(produced==500&&pc::summary().approved==0);assert(cmd(pc::Command::ACCEPT)==pc::Result::OK);cleanup();
 // Uptime wrap, same-millisecond generations and buffer read boundaries.
 now=UINT32_MAX-50;start();submit(a);finish();verify(0,0,a);
 pc::Packet m;int16_t small[2]={7,9};assert(!pc::readPacket(pc::summary().session,0,0,m,small,2)&&small[0]==7);
 assert(!pc::readPacket(oldSession,0,0,m,small,2));assert(!pc::readPacket(pc::summary().session,5,0,m,small,2));cleanup();
 // Real production HTTP handlers: tokens, methods, bilingual JSON, no save endpoint.
 WebServer server;pressCaptureWebBegin(server);
 server.invoke("/api/deep-analyzer/press/start",HTTP_GET);assert(server.status==404);
 server.invoke("/api/deep-analyzer/press/start",HTTP_POST);assert(server.status==400);
 server.arguments["session_id"]="4294967296";server.arguments["revision"]="0";
 server.invoke("/api/deep-analyzer/press/start",HTTP_POST);assert(server.status==400);
 webCommand(server,"/api/deep-analyzer/press/start");assert(server.status==200);
 server.invoke("/api/deep-analyzer/press/start",HTTP_POST);assert(server.status==409);
 for(unsigned i=0;i<5;++i){webCommand(server,"/api/deep-analyzer/press/arm");assert(server.status==200);for(unsigned j=0;j<15;++j)submit(b);webCommand(server,"/api/deep-analyzer/press/finish");assert(server.status==200);drain();webCommand(server,"/api/deep-analyzer/press/accept");assert(server.status==200);}
 for(const char* language:{"hu","en"}) {
   server.arguments["lang"]=language;server.invoke("/api/deep-analyzer/press/status",HTTP_GET);
   assert(server.status==200&&server.length==server.body.size()&&server.cache=="no-store");
   assert(server.body.find("\"can_save\":false")!=std::string::npos&&server.body.size()<65536);
   const std::string name=std::string("tests/.build_press/press-")+language+".json";FILE* file=std::fopen(name.c_str(),"wb");assert(file);std::fwrite(server.body.data(),1,server.body.size(),file);std::fclose(file);
 }
 failAllocation=true;server.invoke("/api/deep-analyzer/press/status",HTTP_GET);assert(server.status==503);
 server.arguments["lang"]="invalid";server.invoke("/api/deep-analyzer/press/status",HTTP_GET);assert(server.status==400);
 server.invoke("/api/deep-analyzer/press/save",HTTP_POST);assert(server.status==404);
 server.arguments["lang"]="hu";webCommand(server,"/api/deep-analyzer/press/arm");assert(server.status==409&&server.body.find("állapotban")!=std::string::npos);
 cleanup();assert(peak<400*1024); // bounded retry history increases the owned PSRAM slab
 printf("PASS PressCapture: 5 approvals, multipacket boundaries, retry, limits, allocation, loss, cancellation, concurrency, wrap, HTTP, HU/EN; peak=%zu bytes\n",peak);
 return 0;
}
