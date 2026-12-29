#include "quick_shadow.h"
#include "quick_shadow_platform.h"
#include "quick_shadow_match.h"
#include <atomic>
#include <cstring>
#include <new>
#include <cmath>
namespace quick_shadow {
#if SIGVERN_QUICK_SHADOW_ENABLE
namespace {
namespace platform=quick_shadow_platform;
struct Packet { Metadata meta;int16_t raw[MaxRaw];Prepared prepared; };
struct Workspace {
 Packet packet[2][MaxPackets];Pair pair[MaxPackets*MaxPackets];
 PrepareJob prepare;CompareJob compare;
 unsigned prepPress=0,prepPacket=0,left=0,right=0,phase=0,position=0,sample=0;
 bool preparing=false,comparing=false,ambiguous=false,known=false,bad=false,sourceChanged=false;
 Pair pending;
};
static_assert(sizeof(Workspace)<=128*1024,"Quick shadow PSRAM hard ceiling");
Workspace* store=nullptr;Summary status;
static_assert(ATOMIC_INT_LOCK_FREE==2 && ATOMIC_BOOL_LOCK_FREE==2,
              "Capture tap requires lock-free scalar publication and counters");
std::atomic<bool> active(false);
std::atomic<uint32_t> losses(0);
uint32_t lossBaseline=0,sessionLossBaseline=0,timeoutMs=10000,analysisStarted=0;
bool initialized=false;
uint32_t maxCore0CallUs=0,core0Busy=0;
std::atomic<uint32_t> maxObserveCallUs(0);
struct Core0Timer {
 uint32_t began=platform::nowUs();
 ~Core0Timer(){const uint32_t elapsed=platform::nowUs()-began;if(elapsed>maxCore0CallUs)maxCore0CallUs=elapsed;}
};
struct ObserveTimer {
 uint32_t began=platform::nowUs();
 ~ObserveTimer(){const uint32_t elapsed=platform::nowUs()-began;
  if(elapsed>maxObserveCallUs.load(std::memory_order_relaxed))maxObserveCallUs.store(elapsed,std::memory_order_relaxed);}
};
struct Guard {bool held;Guard():held(platform::lock()){}~Guard(){if(held)platform::unlock();}};
bool armed(){return status.state==State::ARM1||status.state==State::ARM2;}
unsigned pressIndex(){return status.state==State::ARM1||status.state==State::REVIEW1?0:1;}
void transition(State s){status.state=s;++status.revision;}
bool tokens(uint32_t s,uint32_t r){return s==status.session&&r==status.revision;}
void close(bool expired){
 active.store(false,std::memory_order_release);
 auto& p=status.press[pressIndex()];p.closedMs=platform::nowMs();p.timedOut=expired;
 p.lost+=losses.load(std::memory_order_relaxed)-lossBaseline;
 transition(pressIndex()?State::REVIEW2:State::REVIEW1);
}
void expire(){if(armed() && uint32_t(platform::nowMs()-status.press[pressIndex()].armedMs)>=timeoutMs)close(true);}
bool text(char* dst,size_t cap,const char* src){size_t n=0;if(src)while(n+1<cap&&src[n]){dst[n]=src[n];++n;}dst[n]=0;return src&&src[n];}
uint32_t magnitude(int16_t x){return x<0?uint32_t(-int32_t(x)):uint32_t(x);}
bool different(int16_t a,int16_t b){uint32_t x=magnitude(a),y=magnitude(b),m=x>y?x:y,d=x>y?x-y:y-x;return d*100>m*25;}
bool usable(const Packet& p){
 const auto& m=p.meta;
 return m.valid && m.complete && !m.textTruncated && !m.qualityFlags && m.count>=12 && m.count<=512 &&
        p.prepared.count>=12 && !p.prepared.invalidPulse && m.radio &&
        m.frequencyMHz>0 && std::isfinite(m.frequencyMHz);
}
void aggregate(){
 if(store->ambiguous){status.verdict=Verdict::INCONCLUSIVE;status.deepRecommended=false;}
 else if(store->known){status.verdict=Verdict::KNOWN_PROTOCOL;status.deepRecommended=false;status.deepDiagnosticAllowed=false;}
 else if(store->bad || !status.press[0].packets || !status.press[1].packets ||
         status.press[0].lost || status.press[1].lost || losses.load(std::memory_order_relaxed)!=sessionLossBaseline || status.press[0].overflow || status.press[1].overflow){
  status.verdict=Verdict::CAPTURE_RETRY;status.deepRecommended=false;
 }else if(store->sourceChanged){status.verdict=Verdict::INCONCLUSIVE;status.deepRecommended=true;}
 transition(State::COMPLETE);
}
// Exactly one bounded elementary operation per call.
void step(){
 auto& w=*store;
 if(w.phase==0){
  if(w.prepPress==2){w.phase=1;return;}
  if(w.prepPacket==status.press[w.prepPress].packets){++w.prepPress;w.prepPacket=0;return;}
  auto& p=w.packet[w.prepPress][w.prepPacket];
  if(!w.preparing){w.prepare.begin(p.raw,p.meta.count,p.prepared);w.preparing=true;return;}
  if(w.prepare.step()){
   w.preparing=false;++w.prepPacket;
   const auto& m=p.meta;
   w.ambiguous|=m.decision==ProtocolEngineDecisionState::AMBIGUOUS;
   w.known|=m.decision==ProtocolEngineDecisionState::KNOWN;
   w.bad|=!usable(p);
   if(status.press[0].packets){const auto& a=w.packet[0][0].meta;
    // Do not round float metadata into an apparent same-source match.
    w.sourceChanged|=m.radio!=a.radio||m.frequencyMHz!=a.frequencyMHz;
   }
  }
  return;
 }
 if(!status.press[0].packets||!status.press[1].packets||w.left==status.press[0].packets){aggregate();return;}
 auto& a=w.packet[0][w.left];auto& b=w.packet[1][w.right];auto& p=w.pending;
 if(w.phase==1){
  p=Pair();p.prepared[0]=a.prepared.count;p.prepared[1]=b.prepared.count;
  p.reduced[0]=a.prepared.reduced;p.reduced[1]=b.prepared.reduced;
  w.compare.begin(a.prepared,b.prepared);w.phase=2;return;
 }
 if(w.phase==2){
  if(w.compare.step()){
   p.matcher=w.compare.result;p.comparable=a.prepared.count>=12&&a.prepared.count==b.prepared.count;
   w.position=0;w.phase=3;
  }return;
 }
 if(w.phase==3){
  if(p.comparable && w.position<a.prepared.count){
   auto x=a.prepared.pulse[w.position],y=b.prepared.pulse[w.position];
   if((x<0)!=(y<0))p.comparable=false;
   ++w.position;return;
  }w.position=0;w.phase=4;return;
 }
 if(w.phase==4){
  if(p.comparable && w.position<a.prepared.count){
   if(different(a.prepared.pulse[w.position],b.prepared.pulse[w.position]))++p.changed;
   ++w.position;return;
  }w.sample=0;w.position=a.prepared.count;w.phase=5;return;
 }
 if(w.phase==5){
  const auto& q=w.sample?b.prepared:a.prepared;
  if(q.reduced && w.position<q.normalized){
   const auto x=q.pulse[w.position%q.count],y=q.pulse[w.position];
   if((x<0)!=(y<0)||different(x,y))p.repeatUncertain=true;
   ++w.position;return;
  }
  if(!w.sample){w.sample=1;w.position=b.prepared.count;return;}
  w.phase=6;return;
 }
 if(w.phase==6){
  if(a.meta.decision==ProtocolEngineDecisionState::AMBIGUOUS||b.meta.decision==ProtocolEngineDecisionState::AMBIGUOUS)p.verdict=Verdict::INCONCLUSIVE;
  else if(a.meta.decision==ProtocolEngineDecisionState::KNOWN||b.meta.decision==ProtocolEngineDecisionState::KNOWN)p.verdict=Verdict::KNOWN_PROTOCOL;
  else if(!usable(a)||!usable(b))p.verdict=Verdict::CAPTURE_RETRY;
  else if(a.meta.radio!=b.meta.radio||a.meta.frequencyMHz!=b.meta.frequencyMHz)p.verdict=Verdict::INCONCLUSIVE;
  else if(!p.matcher.matched||p.changed||p.repeatUncertain)p.verdict=Verdict::DEEP_RECOMMENDED;
  else p.verdict=p.comparable?Verdict::RAW_CANDIDATE:Verdict::INCONCLUSIVE;
  w.pair[status.pairs++]=p;
  if(p.verdict==Verdict::DEEP_RECOMMENDED){status.verdict=p.verdict;status.deepRecommended=true;}
  else if(p.verdict==Verdict::INCONCLUSIVE&&status.verdict==Verdict::RAW_CANDIDATE){status.verdict=p.verdict;status.deepRecommended=true;}
  if(++w.right==status.press[1].packets){w.right=0;++w.left;}
  w.phase=1;
 }
}
}
bool begin(){
 if(!platform::begin()||!platform::owner())return false;
 if(!initialized){status.state=State::IDLE;initialized=true;}
 return true;
}
size_t workspaceBytes(){return sizeof(Workspace);}
Result start(uint32_t s,uint32_t r,uint32_t timeout){
 if(!platform::owner())return Result::WRONG_OWNER;
 Core0Timer timer;
 if(!initialized)return Result::BAD_STATE;
 if(!tokens(s,r))return Result::BAD_TOKEN;
 if(status.state!=State::IDLE)return Result::BAD_STATE;
 if(!timeout||timeout>60000||status.session==UINT32_MAX)return Result::BAD_ARGUMENT;
 void* memory=platform::allocate(sizeof(Workspace));if(!memory)return Result::NO_MEMORY;
 Workspace* next=new(memory) Workspace;
 Guard g;if(!g.held){++core0Busy;next->~Workspace();platform::release(next);return Result::BUSY;}
 store=next;timeoutMs=timeout;sessionLossBaseline=losses.load(std::memory_order_relaxed);
 ++status.session;status.allocatedBytes=sizeof(Workspace);transition(State::READY1);return Result::OK;
}
Result command(Command c,uint32_t s,uint32_t r,bool attested){
 if(!platform::owner())return Result::WRONG_OWNER;
 Core0Timer timer;
 Guard g;if(!g.held){++core0Busy;return Result::BUSY;}
 if(!tokens(s,r))return Result::BAD_TOKEN;
 if(c==Command::DISCARD){
  if(armed()||status.state==State::ANALYZING||!store)return Result::BAD_STATE;
  active.store(false,std::memory_order_release);store->~Workspace();platform::release(store);store=nullptr;
  const uint32_t id=status.session,rev=status.revision;status=Summary();status.session=id;status.revision=rev;transition(State::IDLE);return Result::OK;
 }
 if(c==Command::CANCEL){
  if(!store||status.state==State::CANCELLED||status.state==State::COMPLETE||status.state==State::FAILED)return Result::BAD_STATE;
  if(armed())close(uint32_t(platform::nowMs()-status.press[pressIndex()].armedMs)>=timeoutMs);
  active.store(false,std::memory_order_release);transition(State::CANCELLED);return Result::OK;
 }
 if(c==Command::ARM){
  if(!attested||(status.state!=State::READY1&&status.state!=State::READY2))return Result::BAD_STATE;
  const unsigned i=status.state==State::READY1?0:1;
  if(i&&int32_t(platform::nowMs()-status.press[0].closedMs)<=0)return Result::BAD_ARGUMENT;
  status.press[i].armedMs=platform::nowMs();lossBaseline=losses.load(std::memory_order_relaxed);
  transition(i?State::ARM2:State::ARM1);active.store(true,std::memory_order_release);return Result::OK;
 }
 if(c==Command::FINISH){if(!armed())return Result::BAD_STATE;close(uint32_t(platform::nowMs()-status.press[pressIndex()].armedMs)>=timeoutMs);return Result::OK;}
 if(c==Command::APPROVE){
  if(status.state!=State::REVIEW1&&status.state!=State::REVIEW2)return Result::BAD_STATE;
  unsigned i=pressIndex();status.press[i].approved=true;
  if(!i)transition(State::READY2);
  else {status.deepDiagnosticAllowed=true;status.verdict=Verdict::RAW_CANDIDATE;analysisStarted=platform::nowMs();transition(State::ANALYZING);}
  return Result::OK;
 }
 return Result::BAD_ARGUMENT;
}
void observe(const RawCapture& raw,ProtocolEngineDecisionState decision,bool valid,bool complete,const char* rejection,const char* finalize){
 ObserveTimer timer;
 if(!active.load(std::memory_order_acquire))return;
 Guard g;if(!g.held){losses.fetch_add(1,std::memory_order_relaxed);return;}
 if(!armed()||!store)return;
 const uint32_t now=platform::nowMs();auto& press=status.press[pressIndex()];
 if(uint32_t(now-press.armedMs)>=timeoutMs){close(true);return;}
 if(int32_t(raw.capturedAtMs()-press.armedMs)<0||int32_t(now-raw.capturedAtMs())<0){++press.lost;return;}
 if(!raw.data()||raw.pulseCount()>MaxRaw||press.packets==MaxPackets){press.overflow=true;++press.lost;return;}
 const uint32_t began=platform::nowUs();auto& p=store->packet[pressIndex()][press.packets];auto& m=p.meta;
 m.count=raw.pulseCount();m.durationUs=raw.durationUs();m.atMs=raw.capturedAtMs();m.radio=raw.radioId();m.frequencyMHz=raw.frequencyMHz();m.rssiDbm=raw.rssiDbm();m.decision=decision;m.valid=valid;m.complete=complete;
 m.qualityFlags=(valid?0U:1U)|(complete?0U:2U);uint32_t duration=0;
 for(unsigned i=0;i<m.count;++i){p.raw[i]=raw[i];duration+=magnitude(raw[i]);if(!raw[i])m.qualityFlags|=4;}
 if(duration!=m.durationUs)m.qualityFlags|=8;
 m.textTruncated=text(m.rejection,sizeof m.rejection,rejection);
 m.textTruncated=text(m.finalize,sizeof m.finalize,finalize)||m.textTruncated;
 ++press.packets;const uint32_t elapsed=platform::nowUs()-began;if(elapsed>status.maxCopyUs)status.maxCopyUs=elapsed;
}
void loop(bool rfBusy){
 if(!platform::owner())return;
 Core0Timer timer;
 Guard g;if(!g.held){++core0Busy;return;}
 expire();if(status.state!=State::ANALYZING)return;
 if(uint32_t(platform::nowMs()-analysisStarted)>=SessionLimitMs||status.work>=24000000){
  status.failure=uint32_t(platform::nowMs()-analysisStarted)>=SessionLimitMs?Failure::TIME_LIMIT:Failure::WORK_LIMIT;
  status.verdict=Verdict::INCONCLUSIVE;status.deepRecommended=true;transition(State::FAILED);return;
 }
 if(rfBusy)return;
 const uint32_t began=platform::nowUs();unsigned operations=0;
 do{step();++operations;++status.work;}
 while(status.state==State::ANALYZING&&operations<SliceOperations&&uint32_t(platform::nowUs()-began)<SliceTargetUs);
 const uint32_t elapsed=platform::nowUs()-began;
 if(elapsed>status.maxSliceUs)status.maxSliceUs=elapsed;
 if(operations>status.maxStepOperations)status.maxStepOperations=operations;
}
Result summary(Summary& out){
 if(!platform::owner())return Result::WRONG_OWNER;
 Core0Timer timer;
 Guard g;if(!g.held){++core0Busy;return Result::BUSY;}
 out=status;out.contentionDrops=losses.load(std::memory_order_relaxed);
 if(out.state==State::COMPLETE && out.verdict==Verdict::RAW_CANDIDATE &&
    out.contentionDrops!=sessionLossBaseline){out.verdict=Verdict::CAPTURE_RETRY;out.deepRecommended=false;}
 out.maxCore0CallUs=maxCore0CallUs;out.maxObserveCallUs=maxObserveCallUs.load(std::memory_order_relaxed);out.core0Busy=core0Busy;
 return Result::OK;
}
Result readPacket(uint32_t s,uint32_t r,unsigned press,unsigned packet,Metadata& meta,unsigned offset,int16_t* output,unsigned capacity,unsigned& copied){
 copied=0;if(!platform::owner())return Result::WRONG_OWNER;
 Core0Timer timer;
 if(!output||!capacity||capacity>64||press>1)return Result::BAD_ARGUMENT;
 Guard g;if(!g.held){++core0Busy;return Result::BUSY;}
 if(!tokens(s,r))return Result::BAD_TOKEN;
 if(!store||armed()||status.state==State::ANALYZING||packet>=status.press[press].packets)return Result::BAD_STATE;
 const auto& p=store->packet[press][packet];if(offset>p.meta.count)return Result::BAD_ARGUMENT;
 meta=p.meta;copied=p.meta.count-offset;if(copied>capacity)copied=capacity;
 memcpy(output,p.raw+offset,copied*sizeof(int16_t));return Result::OK;
}
Result readPair(uint32_t s,uint32_t r,unsigned index,Pair& out){
 if(!platform::owner())return Result::WRONG_OWNER;
 Core0Timer timer;
 Guard g;if(!g.held){++core0Busy;return Result::BUSY;}
 if(!tokens(s,r))return Result::BAD_TOKEN;
 if(!store||status.state!=State::COMPLETE||index>=status.pairs)return Result::BAD_STATE;
 out=store->pair[index];return Result::OK;
}
#else
bool begin(){return false;}size_t workspaceBytes(){return 0;}
Result start(uint32_t,uint32_t,uint32_t){return Result::DISABLED;}
Result command(Command,uint32_t,uint32_t,bool){return Result::DISABLED;}
void loop(bool){}
void observe(const RawCapture&,ProtocolEngineDecisionState,bool,bool,const char*,const char*){}
Result summary(Summary& out){out=Summary();return Result::DISABLED;}
Result readPacket(uint32_t,uint32_t,unsigned,unsigned,Metadata&,unsigned,int16_t*,unsigned,unsigned& n){n=0;return Result::DISABLED;}
Result readPair(uint32_t,uint32_t,unsigned,Pair&){return Result::DISABLED;}
#endif
}
