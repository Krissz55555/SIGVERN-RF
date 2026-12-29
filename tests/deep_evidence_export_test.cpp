#include "incremental_snapshot_fixture.h"
#include "deep_evidence_export.h"
#include "deep_evidence_decoder.h"
namespace ex=deep_evidence_export;
void complete(ex::Manager& m) {
  unsigned steps=0;
  while(m.status().state==ex::State::PREPARING) {
    assert(++steps<200000); auto s=m.tick();
    assert(s.encoder.stepBytes<=128 && s.encoder.stepPacketReads<=1);
    if(s.state!=ex::State::READY) assert(s.fileBytes==0);
  }
  assert(m.status().state==ex::State::READY);
}
int main() {
  (void)&encodeReady;
  assert(deepAnalyzerBegin());
  ex::Manager m; assert(m.status().state==ex::State::IDLE);
  assert(m.start()==ex::Error::NO_MEMORY);
  failAllocation=true; assert(m.reserve()==ex::Error::NO_MEMORY && bytes==0);
  deep_analyzer_platform::exportFailAt=deep_analyzer_platform::exportAllocations+2;
  assert(m.reserve()==ex::Error::NO_MEMORY && bytes==0);
  assert(m.reserve(0)==ex::Error::BAD_ARGUMENT);
  assert(m.reserve(codec::MaxFileBytes+1)==ex::Error::BAD_ARGUMENT);
  for(bool maximum:{false,true}) {
    captures(maximum); ready(maximum?80:15);
    const size_t baseline=bytes;
    assert(m.reserve()==ex::Error::OK);
    { ex::Manager other; assert(other.reserve()==ex::Error::BUSY); assert(other.start()==ex::Error::BUSY); }
    assert(bytes==baseline+codec::MaxFileBytes+ex::Manager::contextBytes());
    assert(m.start()==ex::Error::OK); assert(m.start()==ex::Error::BUSY);
    const unsigned allocations=deep_analyzer_platform::exportAllocations;
    assert(m.reserve()==ex::Error::BUSY); complete(m);
    assert(deep_analyzer_platform::exportAllocations==allocations);
    codec::Workspace w; Output ref;
    assert(codec::encodeSnapshot(w,sink,&ref).error==codec::Error::OK);
    auto s=m.status(); std::vector<uint8_t> out(s.fileBytes);
    for(size_t off=0;off<out.size();off+=128)
      assert(m.read(s.identity.key,off,out.data()+off,std::min(size_t(128),out.size()-off)));
    assert(out==ref.data);
    deep_evidence_decoder::Evidence decoded;
    assert(deep_evidence_decoder::decode(out.data(),out.size(),decoded)==deep_evidence_decoder::Error::OK);
    uint8_t tmp[129];assert(!m.read(s.identity.key,SIZE_MAX,tmp,1));
    assert(!m.read(s.identity.key,0,tmp,129));
    auto wrong=s.identity.key;++wrong.revision;assert(!m.read(wrong,0,tmp,1));
    m.cancel();assert(m.reserve(out.size())==ex::Error::OK);
    assert(m.start()==ex::Error::OK);complete(m);assert(m.status().fileBytes==out.size());
    m.cancel();assert(m.reserve(out.size()-1)==ex::Error::OK);assert(m.start()==ex::Error::OK);
    unsigned boundarySteps=0;
    while(m.status().state==ex::State::PREPARING){assert(++boundarySteps<200000);m.tick();}
    assert(m.status().state==ex::State::ERROR && m.status().encoder.result.error==codec::Error::SINK_FAILED);
    assert(m.reserve()==ex::Error::OK);assert(m.start()==ex::Error::OK);complete(m);
    ev::invalidate();assert(!m.read(s.identity.key,0,tmp,1));assert(m.status().fileBytes==0);
    m.release();cleanup();assert(bytes==0);
  }
  for(auto phase:{codec::Phase::MEASURE,codec::Phase::HASH,codec::Phase::EMIT,codec::Phase::VERIFY}) {
    for(unsigned revoke=0;revoke<5;++revoke) {
      captures();ready(15); assert(m.reserve()==ex::Error::OK);assert(m.start()==ex::Error::OK);
      unsigned steps=0;
      while(m.status().encoder.phase!=phase || !m.status().encoder.pulse) {
        assert(++steps<200000);assert(m.tick().state==ex::State::PREPARING);
      }
      if(revoke==0)m.cancel();
      if(revoke==1)assert(cmd(pc::Command::CANCEL)==pc::Result::OK);
      if(revoke==2)deepAnalyzerClear();
      if(revoke==3)assert(deepAnalyzerStart());
      if(revoke==4)ev::invalidate();
      assert(m.tick().state==ex::State::CANCELLED && m.status().fileBytes==0);
      m.release();cleanup();assert(bytes==0);
    }
  }
  captures();ready(15);
  // Private staging corruption is simulated through the host allocator only.
  assert(m.reserve()==ex::Error::OK);auto buffer=static_cast<uint8_t*>(lastAllocation);
  assert(m.start()==ex::Error::OK);
  unsigned storageSteps=0;
  while(!m.status().checkingStorage){assert(++storageSteps<200000);m.tick();}
  buffer[64]^=1;
  while(m.status().state==ex::State::PREPARING){assert(++storageSteps<200000);m.tick();}
  assert(m.status().error==ex::Error::INTEGRITY && m.status().fileBytes==0);
  assert(m.start()==ex::Error::OK);complete(m);m.cancel();m.release();
  // Repeated failed sink attempts, then reuse the same owner and snapshot.
  for(unsigned i=0;i<8;++i) {
    assert(m.reserve(65)==ex::Error::OK);assert(m.start()==ex::Error::OK);
    unsigned steps=0;while(m.status().state==ex::State::PREPARING){assert(++steps<200000);m.tick();}
    assert(m.status().state==ex::State::ERROR && m.status().encoder.result.error==codec::Error::SINK_FAILED);
    assert(m.start()==ex::Error::OK);m.cancel();m.release();
  }
  assert(m.reserve()==ex::Error::OK);assert(m.start()==ex::Error::OK);complete(m);
  m.cancel();assert(m.start()==ex::Error::OK);complete(m);m.release();cleanup();assert(bytes==0);
  for(unsigned revoke=0;revoke<5;++revoke) {
    captures();ready(15);
    { ex::Manager scoped; assert(scoped.reserve()==ex::Error::OK);assert(scoped.start()==ex::Error::OK);complete(scoped);
      if(revoke==0)scoped.cancel();
      if(revoke==1)assert(cmd(pc::Command::CANCEL)==pc::Result::OK);
      if(revoke==2)deepAnalyzerClear();
      if(revoke==3)assert(deepAnalyzerStart());
      if(revoke==4)ev::invalidate();
      auto s=scoped.status();uint8_t out;
      assert(s.state==ex::State::CANCELLED && !s.fileBytes && !scoped.read(s.identity.key,0,&out,1));
    } cleanup();assert(bytes==0);
  }
  // Storage verification is PREPARING too and must remain revocable.
  captures();ready(15);assert(m.reserve()==ex::Error::OK);assert(m.start()==ex::Error::OK);
  unsigned steps=0;while(!m.status().checkingStorage){assert(++steps<200000);m.tick();}
  ev::invalidate();assert(m.tick().state==ex::State::CANCELLED);m.release();cleanup();assert(bytes==0);
  assert(m.reserve()==ex::Error::OK);assert(m.start()==ex::Error::NOT_READY);m.release();assert(bytes==0);
  std::printf("PASS export manager lifecycle, all phases, retry, bounds, synchronous reference, decoder; manager=%zu context=%zu peak=%zu\n",sizeof(m),ex::Manager::contextBytes(),peak);
}
