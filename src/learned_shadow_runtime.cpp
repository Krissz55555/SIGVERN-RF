#include "learned_shadow_runtime.h"
#if SIGVERN_LEARNED_SHADOW_ENABLE
#include "quick_shadow_platform.h"
#include <new>
namespace learned_shadow_runtime {
namespace {
namespace platform=quick_shadow_platform;
struct Workspace { learned_shadow::Engine engine;quick_shadow::Metadata metadata;int16_t chunk[32]; };
static_assert(sizeof(Workspace)<32*1024,"Learned query workspace PSRAM ceiling");
Workspace* workspace=nullptr;Summary status;learned_shadow::Library library;
uint32_t started=0,pinnedDrops=0;uint16_t packets[2]={},packet=0,offset=0;
uint8_t press=0;bool receiving=false;
void noDecision(learned_shadow::Failure failure=learned_shadow::Failure::NONE){for(auto& r:status.press){r.decision=learned_shadow::Decision::INSUFFICIENT_EVIDENCE;r.matched=255;r.profiles=r.candidates=0;r.failure=failure;r.work=r.comparisons=0;}}
struct CallTimer {
  uint32_t start=platform::nowUs();
  ~CallTimer(){const uint32_t elapsed=platform::nowUs()-start;
    if(elapsed>status.maxCore0CallUs)status.maxCore0CallUs=elapsed;
    if(elapsed>750){++status.over750Calls;if(status.state==State::RUNNING||status.state==State::COMPLETE){status.state=State::FAILED;noDecision(learned_shadow::Failure::LIMIT);}}
  }
};
bool current(const quick_shadow::Summary& s){return s.session==status.session&&s.revision==status.revision&&
  s.state==quick_shadow::State::COMPLETE&&s.contentionDrops==pinnedDrops&&s.press[0].packets==packets[0]&&s.press[1].packets==packets[1];}
void stale(){status.state=State::STALE;noDecision();}
}
bool begin(){
  if(!platform::owner())return false;
  CallTimer timer;
  if(status.state==State::DISABLED){library=learnedShadowLibrary();status.profiles=library.profileCount;status.state=State::IDLE;noDecision();}
  return true;
}
quick_shadow::Result start(uint32_t s,uint32_t r){
  if(!platform::owner())return quick_shadow::Result::WRONG_OWNER;
  CallTimer timer;
  if(status.state!=State::IDLE&&status.state!=State::CANCELLED)return quick_shadow::Result::BAD_STATE;
  quick_shadow::Summary source;const auto got=quick_shadow::summary(source);if(got!=quick_shadow::Result::OK)return got;
  if(source.session!=s||source.revision!=r)return quick_shadow::Result::BAD_TOKEN;
  if(source.state!=quick_shadow::State::COMPLETE)return quick_shadow::Result::BAD_STATE;
  status.session=s;status.revision=r;pinnedDrops=source.contentionDrops;
  packets[0]=source.press[0].packets;packets[1]=source.press[1].packets;
  status.copiedPulses=0;noDecision();
  if(!library.profileCount){status.state=State::COMPLETE;return quick_shadow::Result::OK;}
  if(!workspace){void* memory=platform::allocate(sizeof(Workspace));if(!memory)return quick_shadow::Result::NO_MEMORY;workspace=new(memory) Workspace;status.allocatedBytes=sizeof(Workspace);}
  workspace->engine.begin(library);press=0;packet=offset=0;receiving=false;started=platform::nowMs();status.state=State::RUNNING;
  return quick_shadow::Result::OK;
}
quick_shadow::Result cancel(){
  if(!platform::owner())return quick_shadow::Result::WRONG_OWNER;
  CallTimer timer;status.state=State::CANCELLED;return quick_shadow::Result::OK;
}
quick_shadow::Result summary(Summary& out){
  if(!platform::owner())return quick_shadow::Result::WRONG_OWNER;
  CallTimer timer;
  if(status.state==State::RUNNING||status.state==State::COMPLETE){
    quick_shadow::Summary source;const auto got=quick_shadow::summary(source);
    if(got!=quick_shadow::Result::OK)return got;
    if(!current(source))stale();
  }
  out=status;return quick_shadow::Result::OK;
}
void webCallCompleted(uint32_t elapsed){
  if(!platform::owner())return;
  if(elapsed>status.maxWebHandlerUs)status.maxWebHandlerUs=elapsed;
  if(elapsed>750)++status.over750WebCalls;
}
void loop(bool rfBusy){
  if(!platform::owner())return;
  CallTimer timer;
  if(status.state!=State::RUNNING&&status.state!=State::COMPLETE)return;
  quick_shadow::Summary source;const auto got=quick_shadow::summary(source);
  if(got==quick_shadow::Result::BUSY){++status.busy;return;}
  if(got!=quick_shadow::Result::OK||!current(source)){stale();return;}
  if(status.state==State::COMPLETE)return;
  if(uint32_t(platform::nowMs()-started)>120000){status.state=State::FAILED;noDecision(learned_shadow::Failure::LIMIT);return;}
  if(rfBusy){++status.rfDeferred;return;}
  auto& e=workspace->engine;
  if(e.complete()){
    status.press[press]=e.result();
    if(e.result().failure!=learned_shadow::Failure::NONE){status.state=State::FAILED;noDecision(e.result().failure);return;}
    if(++press==2){status.state=State::COMPLETE;return;}
    packet=offset=0;receiving=false;e.begin(library);return;
  }
  if(e.ready()){
    if(packet==packets[press]){e.finishPress();return;}
    unsigned copied=0;const auto read=quick_shadow::readPacket(status.session,status.revision,press,packet,workspace->metadata,0,workspace->chunk,32,copied);
    if(read==quick_shadow::Result::BUSY){++status.busy;return;}
    if(read!=quick_shadow::Result::OK){stale();return;}
    if(!e.packet(workspace->metadata.count)||!e.append(workspace->chunk,copied)){status.state=State::FAILED;noDecision();return;}
    offset=copied;status.copiedPulses+=copied;receiving=true;return;
  }
  if(receiving){
    if(offset==workspace->metadata.count){e.finishPacket();++packet;receiving=false;return;}
    unsigned copied=0;const auto read=quick_shadow::readPacket(status.session,status.revision,press,packet,workspace->metadata,offset,workspace->chunk,32,copied);
    if(read==quick_shadow::Result::BUSY){++status.busy;return;}
    if(read!=quick_shadow::Result::OK||!copied||!e.append(workspace->chunk,copied)){stale();return;}
    offset+=copied;status.copiedPulses+=copied;return;
  }
  const uint32_t began=platform::nowUs();
  for(unsigned i=0;i<16&&uint32_t(platform::nowUs()-began)<200;++i)e.step(1);
}
}
#else
namespace learned_shadow_runtime {
bool begin(){return false;}void loop(bool){}
void webCallCompleted(uint32_t){}
quick_shadow::Result start(uint32_t,uint32_t){return quick_shadow::Result::DISABLED;}
quick_shadow::Result cancel(){return quick_shadow::Result::DISABLED;}
quick_shadow::Result summary(Summary& out){out=Summary();return quick_shadow::Result::DISABLED;}
}
#endif
