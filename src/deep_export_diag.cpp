#include "deep_export_diag.h"
#if SIGVERN_EXPORT_DIAG_ENABLE
#include <cstdio>
#include <cstring>
#include <cerrno>
#include <cstdlib>
#include <cstdarg>
namespace deep_export_diag {
namespace rt=deep_export_runtime;
void Bridge::consumed(size_t n){ if(n<=available()) sent_+=n; }
void Bridge::error(const char* e){
  size_=std::snprintf(tx_,sizeof(tx_),"ED {\"id\":%u,\"error\":\"%s\"}\n",activeId_,e);sent_=0;
}
void Bridge::service(uint32_t now){
  if(used_ && uint32_t(now-lastByte_)>=1000){ used_=0;discard_=true; }
  if(available()) return;
  if(ready_){previousTxMs_=now-ready_;ready_=0;}
  if(!pending_) return;
  rt::Response response;
  if(box_.take(ticket_,response)){pending_=false;waitMs_=now-submitted_;ready_=now;format(response);}
}
void Bridge::input(char c,uint32_t now){
  if(c=='\r') return;
  if(c=='\n'){
    if(discard_){discard_=false;used_=0; if(!available()&&!pending_) error("line_discarded");return;}
    if(!used_) return;
    rx_[used_]=0;used_=0;
    if(pending_ || available()) return; // bounded backpressure; never replace a reply
    command(now);return;
  }
  lastByte_=now;
  if(discard_) return;
  if(c<32 || c>126 || used_==sizeof(rx_)-1){used_=0;discard_=true;return;}
  rx_[used_++]=c;
}
void Bridge::command(uint32_t now){
  rt::Command c;
  activeId_=0;
  // FIX1 optional client-selected ID: EXPORT <uint32> STATUS/START/...
  // Legacy unnumbered manual commands remain supported.
  if(!std::strncmp(rx_,"EXPORT ",7) && rx_[7]>='0' && rx_[7]<='9'){
    errno=0;char* end=nullptr;unsigned long long id=std::strtoull(rx_+7,&end,10);
    if(errno==ERANGE || !id || id>UINT32_MAX || *end!=' '){error("bad_id");return;}
    activeId_=static_cast<uint32_t>(id);
    std::memmove(rx_+7,end+1,std::strlen(end+1)+1);
  }
  if(haveCommand_ && uint32_t(now-lastCommand_)<250){error("rate_limited");return;}
  haveCommand_=true;lastCommand_=now;
  if(nextId_==UINT32_MAX){error("id_exhausted");return;}
  c.id=activeId_?activeId_:nextId_++;
  activeId_=c.id;
  if(!std::strcmp(rx_,"EXPORT STATUS") || !std::strcmp(rx_,"EXPORT METRICS")){
    c.operation=rt::Operation::STATUS;
  }else{
    const char* cursor=nullptr;
    if(!std::strncmp(rx_,"EXPORT START ",13)){ c.operation=rt::Operation::START;cursor=rx_+13; }
    else if(!std::strncmp(rx_,"EXPORT CANCEL ",14)){c.operation=rt::Operation::CANCEL;cursor=rx_+14;}
    else{error("bad_command");return;}
    uint64_t v[4];
    for(unsigned i=0;i<4;++i){
      if(*cursor<'0'||*cursor>'9'){error("bad_token");return;}
      errno=0;char* end=nullptr;v[i]=std::strtoull(cursor,&end,10);
      if(errno==ERANGE || (i<3 ? *end!=' ' : *end!=0)){error("bad_token");return;}
      cursor=end+(i<3?1:0);
    }
    if(!v[0] || v[2]>UINT32_MAX){error("bad_token");return;}
    c.generation=v[0];c.key.bootId=v[1];c.key.session=static_cast<uint32_t>(v[2]);c.key.revision=v[3];
  }
  if(!box_.submit(c,ticket_)){error("mailbox_full");return;}
  submitted_=now;pending_=true;
}
void Bridge::format(const rt::Response& r){
  size_=sent_=0;
  auto append=[&](const char* f, ...){
    va_list args;va_start(args,f);
    int n=std::vsnprintf(tx_+size_,sizeof(tx_)-size_,f,args);va_end(args);
    if(n<0 || static_cast<size_t>(n)>=sizeof(tx_)-size_) {size_=sizeof(tx_);return;}
    size_+=static_cast<size_t>(n);
  };
  const auto& d=r.diagnostic;const auto& s=r.status;const auto& b=d.boot;
  append("ED {\"id\":%u,\"error\":%u,\"state\":%u,\"generation\":%llu,\"snapshot\":%u,\"key\":[%llu,%u,%llu],\"file_bytes\":%u,\"phase\":%u,\"checking_storage\":%u,\"runtime_enabled\":%u,\"mailbox_used\":%u,",
    r.id,unsigned(r.error),unsigned(s.state),(unsigned long long)s.storageGeneration,unsigned(r.snapshot.state),
    (unsigned long long)r.snapshot.key.bootId,r.snapshot.key.session,(unsigned long long)r.snapshot.key.revision,
    unsigned(s.fileBytes),unsigned(s.encoder.phase),unsigned(s.checkingStorage),unsigned(d.runtimeEnabled),d.mailboxUsed);
  append("\"boot\":{\"result\":%u,\"context_allocated\":%u,\"buffer_allocated\":%u,\"context_external\":%u,\"buffer_external\":%u,\"regions_valid\":%u},\"rf\":[%u,%u,%u],\"memory\":[%u,%u,%u,%u],\"ticks\":%llu,\"skipped\":%llu,\"timing\":{",
    unsigned(b.result),unsigned(b.contextAllocated),unsigned(b.bufferAllocated),unsigned(b.contextExternal),unsigned(b.bufferExternal),unsigned(b.regionsValid),
    d.rfDepth,d.rfProcessed,d.rfDropped,d.freeHeap,d.freePsram,d.largestPsram,d.stackFree,
    (unsigned long long)d.metrics.ticks,(unsigned long long)d.metrics.skipped);
  const rt::Timing times[]={d.metrics.start,d.metrics.status,d.metrics.cancel,d.metrics.read,d.metrics.readPacket,d.metrics.readPress,d.metrics.getInfo,d.metrics.encoderStep,d.metrics.storageHash,
    d.metrics.phases[0],d.metrics.phases[1],d.metrics.phases[2],d.metrics.phases[3]};
  const char* names[]={"start","status","cancel","read","readPacket","readPress","getInfo","encoder","storage_hash","measure","hash","emit","verify"};
  for(unsigned i=0;i<13 && size_<sizeof(tx_);++i)
    append("%s\"%s\":[%llu,%llu,%llu]",i?",":"",names[i],(unsigned long long)times[i].calls,(unsigned long long)times[i].totalUs,(unsigned long long)times[i].maxUs);
  if(size_<sizeof(tx_)) append("},\"transport\":{\"wait_ms\":%u,\"previous_tx_ms\":%u,\"polls\":%u,\"stalls\":%u,\"short_writes\":%u,\"suppressed_logs\":%u}}\n",
    waitMs_,previousTxMs_,txPolls_,txStalls_,txShort_,suppressedWrites_);
  if(size_>=sizeof(tx_)) error("format_overflow");
}
}
#endif
