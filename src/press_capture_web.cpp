#include <WebServer.h>
#include "press_capture_web.h"
#include "press_capture.h"
#include "deep_analyzer_platform.h"
#include <cstring>
#include <cstdio>
namespace {
constexpr size_t MaxJson = 131072; // five steps + at most five archived attempts
struct Buffer { char* bytes=nullptr; size_t size=0,capacity=MaxJson; };
bool append(const char* data,size_t n,void* ctx) {
  auto& b=*static_cast<Buffer*>(ctx);
  if(n>b.capacity-b.size)return false;
  if(b.bytes)std::memcpy(b.bytes+b.size,data,n);
  b.size+=n;return true;
}
bool number(const char* text,uint32_t& value) {
  if(!text||!*text)return false;
  uint32_t n=0;unsigned count=0;
  for(;*text;++text) {
    if(++count>10||*text<'0'||*text>'9')return false;
    const unsigned digit=*text-'0';if(n>(UINT32_MAX-digit)/10U)return false;
    n=n*10U+digit;
  }value=n;return true;
}
bool sameBoot(WebServer& server,bool required) {
  const auto provided=server.arg("boot_id");
  if(!required&&!provided.length())return true; // legacy controls retain their contract
  char expected[24];snprintf(expected,sizeof expected,"%llu",(unsigned long long)deep_analyzer_platform::bootId());
  return provided==expected;
}
void status(WebServer& server) {
  const auto language=server.arg("lang");
  const bool hu=language=="hu";
  if(language.length()&&language!="hu"&&language!="en") {server.send(400,"application/json","{\"error\":\"invalid_language\"}");return;}
  const auto before=press_capture::summary();
  Buffer measured;
  if(!press_capture::json(append,&measured,hu)){server.send(500,"application/json","{\"error\":\"report_too_large\"}");return;}
  char* memory=static_cast<char*>(deep_analyzer_platform::allocate(measured.size));
  if(!memory){server.send(503,"application/json","{\"error\":\"no_memory\"}");return;}
  Buffer out;out.bytes=memory;out.capacity=measured.size;
  const bool ok=press_capture::json(append,&out,hu);
  const auto after=press_capture::summary();
  if(!ok||before.session!=after.session||before.revision!=after.revision) {
    deep_analyzer_platform::release(memory);server.send(409,"application/json","{\"error\":\"session_changed\"}");return;
  }
  server.sendHeader("Cache-Control","no-store");server.setContentLength(out.size);
  server.send(200,"application/json","");server.client().write(reinterpret_cast<const uint8_t*>(memory),out.size);
  deep_analyzer_platform::release(memory);
}
void control(WebServer& server,press_capture::Command command) {
  if(!sameBoot(server,false)){server.send(409,"application/json","{\"error\":\"boot_changed\"}");return;}
  const auto language=server.arg("lang");
  if(language.length()&&language!="hu"&&language!="en") {server.send(400,"application/json","{\"error\":\"invalid_language\"}");return;}
  const bool hu=language=="hu";
  uint32_t session=0,revision=0;
  if(!number(server.arg("session_id").c_str(),session)||!number(server.arg("revision").c_str(),revision)) {
    server.send(400,"application/json","{\"error\":\"invalid_token\"}");return;
  }
  const auto result=press_capture::command(command,session,revision);
  const auto s=press_capture::summary();
  const int http=result==press_capture::Result::OK?200:
    result==press_capture::Result::NO_MEMORY||result==press_capture::Result::UNAVAILABLE?503:
    result==press_capture::Result::REJECTED?422:409;
  char output[384];
  snprintf(output,sizeof output,"{\"result\":\"%s\",\"state\":\"%s\",\"session_id\":%lu,\"revision\":%lu,\"message\":\"%s\"}",
           press_capture::resultName(result),press_capture::stateName(s.state),(unsigned long)s.session,(unsigned long)s.revision,
           press_capture::resultMessage(result,hu));
  server.sendHeader("Cache-Control","no-store");server.send(http,"application/json",output);
}
void packet(WebServer& server) {
  if(!sameBoot(server,true)){server.send(409,"application/json","{\"error\":\"boot_changed\"}");return;}
  uint32_t session=0,revision=0,index=0,packetIndex=0;
  if (!number(server.arg("session_id").c_str(),session) ||
      !number(server.arg("revision").c_str(),revision) ||
      !number(server.arg("press").c_str(),index) ||
      !number(server.arg("packet").c_str(),packetIndex) ||
      index>=press_capture::RequiredPresses+press_capture::MaxArchivedAttempts ||
      packetIndex>=press_capture::MaxPackets) {
    server.send(400,"application/json","{\"error\":\"invalid_token_or_index\"}");return;
  }
  const auto before=press_capture::summary();
  if (before.session!=session || before.revision!=revision) {
    server.send(409,"application/json","{\"error\":\"session_changed\"}");return;
  }
  // PSRAM scratch, not the small SystemTask stack. One bounded packet per GET.
  constexpr size_t Capacity=16384;
  char* memory=static_cast<char*>(deep_analyzer_platform::allocate(Capacity+kDeepAnalyzerMaxPulses*sizeof(int16_t)));
  if (!memory) {server.send(503,"application/json","{\"error\":\"no_memory\"}");return;}
  auto* raw=reinterpret_cast<int16_t*>(memory+Capacity);
  press_capture::Packet metadata;
  if (!press_capture::readStoredPacket(session,uint8_t(index),uint16_t(packetIndex),metadata,raw,kDeepAnalyzerMaxPulses)) {
    deep_analyzer_platform::release(memory);server.send(409,"application/json","{\"error\":\"packet_unavailable\"}");return;
  }
  size_t size=size_t(snprintf(memory,Capacity,"{\"schema\":\"SIGVERN-DIAGNOSTIC-RAW-PACKET-1\",\"session_id\":%lu,\"revision\":%lu,\"press\":%lu,\"packet\":%lu,\"pulse_count\":%u,\"raw\":[",
    (unsigned long)session,(unsigned long)revision,(unsigned long)index,(unsigned long)packetIndex,metadata.raw.pulseCount));
  bool ok=size<Capacity;
  for (uint16_t i=0;ok&&i<metadata.raw.pulseCount;++i) {
    const int n=snprintf(memory+size,Capacity-size,"%s%d",i?",":"",int(raw[i]));
    ok=n>0&&size_t(n)<Capacity-size;if(ok)size+=size_t(n);
  }
  if(ok&&size+2<Capacity){memory[size++]=']';memory[size++]='}';}else ok=false;
  const auto after=press_capture::summary();
  if(!ok||before.session!=after.session||before.revision!=after.revision) {
    deep_analyzer_platform::release(memory);server.send(409,"application/json","{\"error\":\"session_changed\"}");return;
  }
  server.sendHeader("Cache-Control","no-store");server.setContentLength(size);
  server.send(200,"application/json","");server.client().write(reinterpret_cast<const uint8_t*>(memory),size);
  deep_analyzer_platform::release(memory);
}
}
void pressCaptureWebBegin(WebServer& s) {
  using press_capture::Command;
  s.on("/api/deep-analyzer/press/status",HTTP_GET,[&s](){status(s);});
  s.on("/api/deep-analyzer/press/packet",HTTP_GET,[&s](){packet(s);});
  s.on("/api/deep-analyzer/press/start",HTTP_POST,[&s](){control(s,Command::START);});
  s.on("/api/deep-analyzer/press/arm",HTTP_POST,[&s](){control(s,Command::ARM);});
  s.on("/api/deep-analyzer/press/finish",HTTP_POST,[&s](){control(s,Command::FINISH);});
  s.on("/api/deep-analyzer/press/accept",HTTP_POST,[&s](){control(s,Command::ACCEPT);});
  s.on("/api/deep-analyzer/press/retry",HTTP_POST,[&s](){control(s,Command::RETRY);});
  s.on("/api/deep-analyzer/press/cancel",HTTP_POST,[&s](){control(s,Command::CANCEL);});
}
