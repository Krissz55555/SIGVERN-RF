#include "boot_runtime_fixture.h"
#define private public // deterministic saturation injection only
#include "deep_export_runtime.h"
#undef private
namespace rt=deep_export_runtime;
int main(){
  assert(deepAnalyzerBegin());reset();ex::BootStorage p(ops());assert(p.begin());
  rt::Mailbox box;rt::Runtime runtime(box,task,micros);
  assert(runtime.begin(p));rt::bindOwner(&runtime);
  auto request=[&](rt::Operation op,uint64_t gen,ev::EvidenceKey key)->rt::Response{
    rt::Command c;c.id=17;c.operation=op;c.generation=gen;c.key=key;c.bytes=128;
    unsigned ticket;assert(box.submit(c,ticket));runtime.cycle(op!=rt::Operation::READ);
    rt::Response r;assert(box.take(ticket,r));assert(r.id==17);return r;
  };
  auto status=[&](){return request(rt::Operation::STATUS,0,{}).status;};
  assert(status().state==ex::State::IDLE);assert(runtime.metrics().ticks==0);
  for(bool maximum:{false,true}){
    captures(maximum);ready(maximum?80:15);
    auto s=status();const auto key=ev::status().key;
    guarded(true);
    auto r=request(rt::Operation::START,s.storageGeneration,key);
    assert(r.error==ex::Error::OK && r.status.state==ex::State::PREPARING);
    const uint64_t generation=r.status.storageGeneration;
    assert(request(rt::Operation::START,generation,key).error==ex::Error::BUSY);
    auto before=runtime.metrics().ticks;
    runtime.cycle(true);assert(runtime.metrics().ticks==before);
    unsigned steps=0;
    while((s=status()).state==ex::State::PREPARING){
      assert(++steps<200000);before=runtime.metrics().ticks;runtime.cycle(false);
      assert(runtime.metrics().ticks==before+1);
      assert(s.encoder.stepPacketReads<=1 && s.encoder.stepBytes<=128);
    }
    assert(s.state==ex::State::READY);guarded(false);
    codec::Workspace w;Output reference;assert(codec::encodeSnapshot(w,sink,&reference).error==codec::Error::OK);
    std::vector<uint8_t> result;result.reserve(s.fileBytes);
    for(size_t off=0;off<s.fileBytes;off+=128){
      rt::Command c;c.operation=rt::Operation::READ;c.key=key;c.generation=generation;
      c.offset=off;c.bytes=std::min(size_t(128),s.fileBytes-off);
      unsigned ticket;assert(box.submit(c,ticket));guarded(true);runtime.cycle(false);
      rt::Response out;assert(box.take(ticket,out));guarded(false);
      assert(out.error==ex::Error::OK);result.insert(result.end(),out.data,out.data+out.bytes);
    }
    assert(result==reference.data);
    rt::Command read;read.operation=rt::Operation::READ;read.key=key;read.generation=generation;read.bytes=128;
    unsigned pending,queued,cancel;
    assert(box.submit(read,pending));runtime.cycle(false); // copied but not delivered
    assert(box.submit(read,queued));
    rt::Command c=read;c.operation=rt::Operation::CANCEL;assert(box.submit(c,cancel));
    runtime.cycle(false);rt::Response out;
    assert(box.take(pending,out)&&out.error==ex::Error::REVOKED&&!out.bytes);
    assert(box.take(queued,out)&&out.error==ex::Error::REVOKED&&!out.bytes);
    assert(box.take(cancel,out)&&out.error==ex::Error::OK);
    auto restart=request(rt::Operation::START,generation,key);assert(restart.error==ex::Error::OK);
    assert(request(rt::Operation::READ,generation,key).error==ex::Error::REVOKED);
    request(rt::Operation::CANCEL,restart.status.storageGeneration,key);
    cleanup();
  }
  for(auto phase:{codec::Phase::MEASURE,codec::Phase::HASH,codec::Phase::EMIT,codec::Phase::VERIFY}){
    for(unsigned invalidation=0;invalidation<5;++invalidation){
      captures();ready(15);auto s=status();auto key=ev::status().key;
      auto r=request(rt::Operation::START,s.storageGeneration,key);
      unsigned steps=0;
      while((s=status()).encoder.phase!=phase || !s.encoder.pulse){assert(++steps<200000);runtime.cycle(false);}
      if(invalidation==0)request(rt::Operation::CANCEL,r.status.storageGeneration,key);
      if(invalidation==1)ev::invalidate();
      if(invalidation==2)deepAnalyzerClear();
      if(invalidation==3)assert(deepAnalyzerStart());
      if(invalidation==4)assert(cmd(pc::Command::CANCEL)==pc::Result::OK);
      runtime.cycle(false);assert(status().state==ex::State::CANCELLED);cleanup();
    }
  }
  // Fixed capacity includes uncollected responses; wrong-task owner calls inert.
  unsigned tickets[4];rt::Command c;
  for(auto& ticket:tickets)assert(box.submit(c,ticket));
  unsigned extra;assert(!box.submit(c,extra));taskId=2;auto ticks=runtime.metrics().ticks;
  runtime.cycle(false);rt::Response out;assert(!box.take(tickets[0],out));
  assert(runtime.metrics().ticks==ticks);taskId=1;runtime.cycle(false);
  assert(!box.submit(c,extra));for(auto ticket:tickets)assert(box.take(ticket,out));
  // Revocation BEFORE the next cycle must invalidate an already-copied reply.
  for(unsigned change=0;change<4;++change){
    captures();ready(15);auto key=ev::status().key;auto s=status();
    auto r=request(rt::Operation::START,s.storageGeneration,key);
    unsigned steps=0;while(status().state==ex::State::PREPARING){assert(++steps<200000);runtime.cycle(false);}
    c.operation=rt::Operation::READ;c.generation=r.status.storageGeneration;c.key=key;c.bytes=128;
    for(unsigned field=0;field<3;++field){
      auto wrong=c;if(field==0)++wrong.key.bootId;if(field==1)++wrong.key.session;if(field==2)++wrong.key.revision;
      assert(box.submit(wrong,extra));runtime.cycle(false);assert(box.take(extra,out)&&out.error==ex::Error::REVOKED);
    }
    assert(box.submit(c,tickets[0]));runtime.cycle(false);assert(box.submit(c,tickets[1]));
    if(change==0)ev::invalidate();
    if(change==1)deepAnalyzerClear();
    if(change==2)assert(deepAnalyzerStart());
    if(change==3)assert(cmd(pc::Command::CANCEL)==pc::Result::OK);
    assert(box.take(tickets[0],out)&&out.error==ex::Error::REVOKED&&!out.bytes);
    runtime.cycle(false);
    assert(box.take(tickets[1],out)&&out.error==ex::Error::REVOKED&&!out.bytes);
    cleanup();
  }
  // Integrity failure is terminal/non-publishing; explicit retry reuses PSRAM.
  captures();ready(15);auto retryKey=ev::status().key;auto initial=status();
  auto started=request(rt::Operation::START,initial.storageGeneration,retryKey);
  unsigned steps=0;
  while(!status().checkingStorage){assert(++steps<200000);runtime.cycle(false);}
  arena[8192+64]^=1;
  while(status().state==ex::State::PREPARING){assert(++steps<200000);runtime.cycle(false);}
  assert(status().state==ex::State::ERROR && !status().fileBytes);
  auto retried=request(rt::Operation::START,started.status.storageGeneration,retryKey);
  assert(retried.error==ex::Error::OK);
  while(status().state==ex::State::PREPARING){assert(++steps<200000);runtime.cycle(false);}
  assert(status().state==ex::State::READY);
  assert(request(rt::Operation::READ,started.status.storageGeneration,retryKey).error==ex::Error::REVOKED);
  request(rt::Operation::CANCEL,retried.status.storageGeneration,retryKey);cleanup();
  rt::bindOwner(nullptr);
  auto s=status();request(rt::Operation::RELEASE,s.storageGeneration,ev::status().key);
  assert(allocs==2 && rollbacks==0);
  // Missing boot storage never creates an export or prevents owner iterations.
  present=false;ex::BootStorage failed(ops());assert(!failed.begin());
  rt::Mailbox failedBox;rt::Runtime disabled(failedBox,task,micros);
  assert(!disabled.begin(failed));
  assert(failedBox.submit(rt::Command{},extra));disabled.cycle(false);
  assert(failedBox.take(extra,out)&&out.error==ex::Error::NO_MEMORY);
  assert(disabled.metrics().ticks==0);
  // Saturation permanently closes admission and invalidates retained responses.
  box.epoch_.store(UINT32_MAX-1);
  assert(box.submit(rt::Command{},extra));runtime.cycle(false);
  runtime.revoke();assert(box.epoch_.load()==UINT32_MAX);
  assert(box.take(extra,out)&&out.error==ex::Error::REVOKED);
  assert(!box.submit(rt::Command{},extra));
  const auto m=runtime.metrics();
  const rt::Timing measured[]={m.start,m.status,m.readPacket,m.readPress,m.getInfo,m.encoderStep,m.storageHash,m.cancel,m.read};
  const char* names[]={"START","status","readPacket","readPress","getInfo","encoder_step","storage_hash","CANCEL","READ"};
  for(unsigned i=0;i<9;++i)std::printf("TIMING %s calls=%llu total_us=%llu max_us=%llu\n",names[i],(unsigned long long)measured[i].calls,(unsigned long long)measured[i].totalUs,(unsigned long long)measured[i].maxUs);
  std::printf("PASS runtime ownership/quota/RF admission/mailbox/revocation/all phases/max golden/heap guards; runtime=%zu mailbox=%zu ticks=%llu\n",sizeof(runtime),sizeof(box),(unsigned long long)runtime.metrics().ticks);
}
