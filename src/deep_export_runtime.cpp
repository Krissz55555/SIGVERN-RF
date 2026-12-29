#include "deep_export_runtime.h"
#include <algorithm>
#include <cstring>
static_assert(ATOMIC_INT_LOCK_FREE==2,"Mailbox requires lock-free unsigned atomics");
namespace deep_export_runtime {
namespace ex=deep_evidence_export;
namespace { Runtime* boundOwner=nullptr; }
Mailbox& diagnostics(){ static Mailbox box; return box; }
void bindOwner(Runtime* r){ boundOwner=r; }
#if SIGVERN_EXPORT_RUNTIME_ENABLE
Scope::Scope(Cost c):kind(c),started(boundOwner?boundOwner->now():0){}
Scope::~Scope(){if(boundOwner) boundOwner->cost(kind,started);}
#endif
void Runtime::cost(Cost c,uint64_t t){
  switch(c){
    case Cost::PACKET:record(metrics_.readPacket,t);break;
    case Cost::PRESS:record(metrics_.readPress,t);break;
    case Cost::INFO:record(metrics_.getInfo,t);break;
    case Cost::STATUS:record(metrics_.managerStatus,t);break;
    case Cost::ENCODER:record(metrics_.encoderStep,t);break;
    case Cost::HASH:record(metrics_.storageHash,t);break;
  }
}
void snapshotInvalidated(){ if(boundOwner) boundOwner->revoke(); }
bool Mailbox::submit(const Command& c,unsigned& ticket){
  const uint32_t epoch=epoch_.load();
  if(c.bytes>128 || epoch==UINT32_MAX) return false;
  for(unsigned i=0;i<MailboxCapacity;++i){
    unsigned expected=FREE;
    if(!slots_[i].state.compare_exchange_strong(expected,WRITING)) continue;
    auto& s=slots_[i]; s.command=c; s.epoch=epoch;
    s.state.store(QUEUED); ticket=i; return true;
  }
  return false;
}
bool Mailbox::take(unsigned ticket,Response& out){
  if(ticket>=MailboxCapacity) return false;
  auto& s=slots_[ticket]; unsigned expected=DONE;
  if(!s.state.compare_exchange_strong(expected,TAKING)) return false;
  out=s.response;
  const uint32_t epoch=epoch_.load();
  if(epoch==UINT32_MAX || s.epoch!=epoch){
    out.error=ex::Error::REVOKED; out.bytes=0; std::memset(out.data,0,sizeof(out.data));
    out.status=ex::Status{}; out.status.state=ex::State::CANCELLED;
    out.status.error=ex::Error::REVOKED;
    out.snapshot=deep_evidence::Status{};
  }
  s.state.store(FREE); return true;
}
Runtime::Runtime(Mailbox& b,uintptr_t (*task)(),uint64_t (*clock)())
 :box_(b),task_(task),clock_(clock),owner_(task()){}
void Runtime::record(Timing& t,uint64_t start){
  const uint64_t us=clock_()-start; ++t.calls;t.totalUs+=us;t.maxUs=std::max(t.maxUs,us);
}
bool Runtime::begin(ex::BootStorage& p){
  if(task_()!=owner_ || enabled_) return false;
#if SIGVERN_EXPORT_DIAG_ENABLE
  boot_=p.diagnostics();
#if !SIGVERN_EXPORT_RUNTIME_ENABLE
  return false; // diagnostic baseline: no ownership/attach/ticks
#endif
#endif
  enabled_=p.takeOwnership() && manager_.attachBoot(p)==ex::Error::OK;
  return enabled_;
}
void Runtime::revoke(){
  if(task_()!=owner_) return;
  const auto epoch=box_.epoch_.load();
  if(epoch!=UINT32_MAX) box_.epoch_.store(epoch+1);
  const auto t=clock_(); manager_.cancel(); record(metrics_.cancel,t);
}
void Runtime::process(Mailbox::Slot& s){
  const Command c=s.command; Response r; r.id=c.id;
  auto st=manager_.status();
  const bool current=c.generation && c.generation==st.storageGeneration;
  const auto snapshot=deep_evidence::status();
  const bool key=c.key==snapshot.key;
  if(!enabled_) r.error=ex::Error::NO_MEMORY;
  else if(box_.epoch_.load()==UINT32_MAX || s.epoch!=box_.epoch_.load() ||
          (c.operation!=Operation::STATUS && (!current || !key))) r.error=ex::Error::REVOKED;
  else {
    const auto t=clock_();
    switch(c.operation){
      case Operation::START: {
        deep_evidence_codec::Quota q; q.pulses=PulseQuota;q.bytes=ByteQuota;
        r.error=manager_.start(q); record(metrics_.start,t); break;
      }
      case Operation::STATUS: r.error=ex::Error::OK; break;
      case Operation::CANCEL: revoke(); r.error=ex::Error::OK; break;
      case Operation::RELEASE: revoke(); r.error=manager_.detachBoot(); enabled_=false; break;
      case Operation::READ:
        if(manager_.readBoot(c.generation,c.key,c.offset,r.data,c.bytes)){
          r.error=ex::Error::OK;r.bytes=c.bytes;
        }
        record(metrics_.read,t); break;
    }
  }
  r.status=manager_.status();r.snapshot=deep_evidence::status();s.response=r;
#if SIGVERN_EXPORT_DIAG_ENABLE
  s.response.diagnostic.metrics=metrics_;
  s.response.diagnostic.boot=boot_;
  s.response.diagnostic.runtimeEnabled=enabled_;
  for(auto& slot:box_.slots_) if(slot.state.load()!=Mailbox::FREE) ++s.response.diagnostic.mailboxUsed;
  samplePlatform(s.response.diagnostic);
#endif
  // The revoking command's own acknowledgement is current; older copies are not.
  s.epoch=box_.epoch_.load();s.state.store(Mailbox::DONE);
}
void Runtime::cycle(bool rfBusy){
  if(task_()!=owner_) return;
  const auto t=clock_(); const auto st=manager_.status();record(metrics_.status,t);
  if(st.state==ex::State::CANCELLED && st.error==ex::Error::REVOKED) revoke();
  // Fixed scan: revocations precede every pending READ, regardless of slot order.
  unsigned processed=0;
  for(unsigned pass=0;pass<2;++pass) for(unsigned i=0;i<MailboxCapacity;++i){
    auto& s=box_.slots_[i];
    if(processed&(1U<<i)) continue; // caller may immediately recycle a DONE slot
    if(s.state.load()!=Mailbox::QUEUED) continue;
    const bool revoking=s.command.operation==Operation::CANCEL || s.command.operation==Operation::RELEASE;
    if(revoking!=(pass==0)) continue;
    if(rfBusy && s.command.operation==Operation::READ) continue; // RF precedes download copies
    processed|=1U<<i;s.state.store(Mailbox::WORKING); process(s);
  }
  if(rfBusy){++metrics_.skipped;return;}
  if(enabled_ && manager_.status().state==ex::State::PREPARING){
    const bool storage=manager_.status().checkingStorage;
    const auto start=clock_();
#if SIGVERN_EXPORT_DIAG_ENABLE
    const auto phase=manager_.status().encoder.phase;
#endif
    manager_.tick();
#if SIGVERN_EXPORT_DIAG_ENABLE
    if(!storage){
      const auto index=static_cast<unsigned>(phase);
      const auto first=static_cast<unsigned>(deep_evidence_codec::Phase::MEASURE);
      if(index>=first && index<first+4) record(metrics_.phases[index-first],start);
    }
#endif
    record(storage?metrics_.storage:metrics_.encoder,start);++metrics_.ticks;
  }
}
}
