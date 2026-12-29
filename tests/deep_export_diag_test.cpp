#include "boot_runtime_fixture.h"
#include "deep_export_diag.h"
#include <string>
namespace rt=deep_export_runtime;
namespace deep_export_runtime {
void samplePlatform(DiagnosticSample& d){d.rfDepth=2;d.rfProcessed=123;d.rfDropped=4;d.freePsram=456;}
}
int main(){
  assert(deepAnalyzerBegin());reset();ex::BootStorage p(ops());assert(p.begin());
  rt::Mailbox box;rt::Runtime runtime(box,task,micros);
#if SIGVERN_EXPORT_RUNTIME_ENABLE
  assert(runtime.begin(p));rt::bindOwner(&runtime);
#else
  assert(!runtime.begin(p));assert(!p.claimed());
#endif
  deep_export_diag::Bridge bridge(box);uint32_t time=1000;bool exerciseGuard=false;
  auto send=[&](const std::string& text){time+=300;for(char c:text)bridge.input(c,time);};
  auto collect=[&](){bridge.service(time);std::string out(bridge.output(),bridge.available());bridge.consumed(bridge.available());return out;};
  auto exchange=[&](const std::string& text){send(text+"\n");guarded(exerciseGuard);runtime.cycle(true);bridge.service(time);guarded(false);return collect();};
  assert(exchange("EXPORT STATUS").find("\"rf\":[2,123,4]")!=std::string::npos);
  assert(runtime.metrics().ticks==0);
  // Actual per-poll TX helper: short/zero writes and a slow receiver retain
  // exact bytes and never attempt more than 32 bytes or one write per call.
  struct Port {
    int space=0;size_t limit=0,calls=0;std::string data;
    int availableForWrite(){return space;}
    size_t write(const uint8_t* p,size_t n){assert(n<=32 && n<=size_t(space));++calls;
      size_t k=n<limit?n:limit;data.append(reinterpret_cast<const char*>(p),k);return k;}
  } port;
  for(unsigned id=1000;id<1100;++id){
    send("EXPORT "+std::to_string(id)+" STATUS\n");runtime.cycle(true);bridge.service(time);
    const std::string expected(bridge.output(),bridge.available());
    assert(expected.find("\"id\":"+std::to_string(id)+",")!=std::string::npos);
    assert(expected.find("\"transport\":")!=std::string::npos);
    port.data.clear();unsigned polls=0;
    while(bridge.available()){
      assert(++polls<1000);const size_t calls=port.calls;
      port.space=polls%3?11:0;port.limit=polls%5?7:0;
      bridge.transmit(port);assert(port.calls-calls<=1);
      if(polls==1){send("EXPORT 999 START 1 2 3 4\n");}
      bridge.service(++time);
    }
    assert(port.data==expected && polls>expected.size()/32);
  }
  // Real SystemTask snapshot loop runs faster than the serial consumer. Idle
  // invalidation must not continuously revoke initial discovery responses.
  send("EXPORT STATUS\n");runtime.cycle(true);
  for(unsigned i=0;i<20;++i){ev::loop();runtime.cycle(true);}
  assert(collect().find("\"error\":7")==std::string::npos);
  assert(exchange("EXPORT METRICS").find("\"buffer_external\":1")!=std::string::npos);
  for(const auto& bad:{"EXPORT START", "EXPORT READ", "EXPORT STATUS ", "EXPORT START -1 2 3 4", "EXPORT START 1 2 4294967296 4", "EXPORT START 18446744073709551616 2 3 4", "EXPORT START 1 2 3 4 extra"})
    assert(exchange(bad).find("\"error\":\"")!=std::string::npos);
  send(std::string(1000,'x')+"\n");assert(collect().find("line_discarded")!=std::string::npos);
  send("EXPORT STA");bridge.service(time+1001);send("TUS\n");assert(collect().find("line_discarded")!=std::string::npos);
  assert(exchange("EXPORT STATUS").find("\"id\":")!=std::string::npos);
  for(char c:std::string("EXPORT STATUS\n"))bridge.input(c,time);
  assert(collect().find("rate_limited")!=std::string::npos);
  // Responses retain their slots; saturation is immediate and recoverable.
  unsigned tickets[4];for(auto& t:tickets)assert(box.submit(rt::Command{},t));
  assert(exchange("EXPORT STATUS").find("mailbox_full")!=std::string::npos);
  rt::Response response;for(auto t:tickets)assert(box.take(t,response));
#if SIGVERN_EXPORT_RUNTIME_ENABLE
  captures();ready(15);
  auto query=[&](){unsigned t;assert(box.submit(rt::Command{},t));runtime.cycle(true);assert(box.take(t,response));};query();
  auto key=response.snapshot.key;auto generation=response.status.storageGeneration;
  auto token=[&](const char* op,uint64_t g){return std::string("EXPORT ")+op+" "+std::to_string(g)+" "+std::to_string(key.bootId)+" "+std::to_string(key.session)+" "+std::to_string(key.revision);};
  exerciseGuard=true;
  assert(exchange(token("START",generation)).find("\"error\":0")!=std::string::npos);
  query();auto current=response.status.storageGeneration;
  assert(exchange(token("CANCEL",generation)).find("\"error\":7")!=std::string::npos);
  unsigned iterations=0;
  do{assert(++iterations<200000);guarded(true);runtime.cycle(false);guarded(false);query();}while(response.status.state==ex::State::PREPARING);
  assert(response.status.state==ex::State::READY);
  assert(exchange("EXPORT METRICS").find("\"verify\":[0,")==std::string::npos);
  assert(exchange(token("CANCEL",current)).find("\"error\":0")!=std::string::npos);
  exerciseGuard=false;
  // Revocation between owner response and serial take cannot expose old success.
  send("EXPORT STATUS\n");runtime.cycle(true);runtime.revoke();
  assert(collect().find("\"error\":7")!=std::string::npos);
  cleanup();rt::bindOwner(nullptr);
#else
  assert(exchange("EXPORT STATUS").find("\"runtime_enabled\":0")!=std::string::npos);
  assert(runtime.metrics().ticks==0);
#endif
  // A stalled transmitter bounds memory; input cannot replace the pending reply.
  send("EXPORT STATUS\n");runtime.cycle(true);bridge.service(time);
  std::string retained(bridge.output(),bridge.available());
  for(unsigned i=0;i<100;++i)send("EXPORT START 1 2 3 4\n");
  assert(retained==std::string(bridge.output(),bridge.available()));
  assert(allocs==2 && rollbacks==0);
  std::puts("PASS diagnostic exact parser, overflow, timeout, rate, backpressure, mailbox saturation, explicit lifecycle, copied telemetry, heap guards");
}
