#include "deep_export_diag.h"
#include <Arduino.h>
#include <cstdio>
FakeSerial Serial;FakeESP ESP;
TaskHandle_t fakeTask=reinterpret_cast<void*>(1);
uint32_t fakeNow=1000;
unsigned fakeFlushes=0,fakeArms=0;
namespace deep_export_runtime {
static Response reply;static bool ready=false;
Mailbox& diagnostics(){static Mailbox box;return box;}
bool Mailbox::submit(const Command& c,unsigned& ticket){
  assert(!ready);ticket=0;reply=Response{};reply.id=c.id;ready=true;return true;
}
bool Mailbox::take(unsigned,Response& r){if(!ready)return false;r=reply;ready=false;return true;}
}
int main(){
  assert(sigvernExportDiagWriteAllowed()); // setup logs allowed
  deep_export_diag::begin();
  auto poll=[](){
    const auto reads=Serial.reads,writes=Serial.writes;
    deep_export_diag::poll();
    assert(Serial.reads-reads<=32 && Serial.writes-writes<=1 && Serial.timeout==0);
    fakeNow+=10;
  };
  Serial.connected=false;Serial.rx="EXPORT 41 STATUS\n";poll();poll();
  assert(Serial.tx.empty()); // prepared response survives disconnect
  assert(!sigvernExportDiagWriteAllowed()); // loop logs outside TX suppressed
  fakeTask=reinterpret_cast<void*>(2);assert(!sigvernExportDiagWriteAllowed());
  fakeTask=reinterpret_cast<void*>(1);
  Serial.connected=true;Serial.space=0;poll();assert(Serial.tx.empty());
  Serial.space=32;Serial.limit=0;poll();assert(Serial.tx.empty());
  Serial.limit=1;poll();assert(Serial.tx=="\n"); // startup synchronization
  Serial.limit=5;
  unsigned attempts=0;
  while(Serial.tx.size()<2 || Serial.tx.back()!='\n'){
    assert(++attempts<1000);poll();
  }
  assert(Serial.tx.find("ED {\"id\":41,")!=std::string::npos);
  assert(Serial.tx.find("\"short_writes\":")!=std::string::npos);
  const auto bytes=Serial.tx.size();const auto arms=fakeArms;
  poll(); // final driver-queued bytes still receive an autonomous progress kick
  assert(Serial.tx.size()==bytes && fakeArms==arms+1 && fakeFlushes==fakeArms);
  deep_export_runtime::DiagnosticSample sample;
  deep_export_runtime::samplePlatform(sample);
  assert(sample.rfDepth==1 && sample.rfProcessed==2 && sample.rfDropped==3);
  std::puts("PASS actual platform poll: RX/TX quotas, disconnect/zero/short retention, startup LF, console isolation, final TX kick");
}
