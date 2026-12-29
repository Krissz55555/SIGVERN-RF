#include "incremental_snapshot_fixture.h"
#include "deep_evidence_export.h"
#define private public // test-only generation saturation injection
#include "deep_export_boot_storage.h"
#undef private
#include "deep_evidence_decoder.h"
#include <cstddef>
namespace ex=deep_evidence_export;
namespace {
alignas(std::max_align_t) uint8_t arena[220000];
unsigned allocs=0,rollbacks=0,failAt=0,mode=0;
bool present=true,guardHeap=false;
uintptr_t taskId=1;
bool available(){return present;}
void* alloc(size_t n){
  assert(!guardHeap); ++allocs; if(allocs==failAt)return nullptr;
  if(allocs==1)return arena+(mode==1?1:0);
  assert(n==codec::MaxFileBytes);
  return arena+(mode==2?0:8192);
}
void rollback(void*){assert(!guardHeap);++rollbacks;}
bool external(const void* p,size_t n){
  const uintptr_t x=reinterpret_cast<uintptr_t>(p),lo=reinterpret_cast<uintptr_t>(arena);
  return mode!=3 && x>=lo && x<=lo+sizeof(arena) && n<=lo+sizeof(arena)-x;
}
uintptr_t task(){return taskId;}
uint64_t micros(){return deepDiscoveryMicros();}
ex::BootStorageOps ops(){return {available,alloc,rollback,external,task,micros};}
void reset(){allocs=rollbacks=failAt=mode=0;present=true;taskId=1;}
void complete(ex::Manager& m){
  unsigned steps=0;
  while(m.status().state==ex::State::PREPARING){
    assert(++steps<200000);auto s=m.tick();
    assert(s.encoder.stepBytes<=128 && s.encoder.stepPacketReads<=1);
    assert(s.storageGeneration==m.storageGeneration());
  }
  assert(m.status().state==ex::State::READY);
}
void guarded(bool on){guardHeap=on;}
}
extern "C" void* __real_malloc(size_t);
extern "C" void* __real_calloc(size_t,size_t);
extern "C" void* __real_realloc(void*,size_t);
extern "C" void __real_free(void*);
extern "C" void* __wrap_malloc(size_t n){assert(!guardHeap);return __real_malloc(n);}
extern "C" void* __wrap_calloc(size_t a,size_t b){assert(!guardHeap);return __real_calloc(a,b);}
extern "C" void* __wrap_realloc(void* p,size_t n){assert(!guardHeap);return __real_realloc(p,n);}
extern "C" void __wrap_free(void* p){assert(!guardHeap);__real_free(p);}
void* operator new(size_t n) { assert(!guardHeap); if(void* p=std::malloc(n)) return p; throw std::bad_alloc(); }
void* operator new[](size_t n) { return ::operator new(n); }
void operator delete(void* p) noexcept { assert(!guardHeap); std::free(p); }
void operator delete[](void* p) noexcept { ::operator delete(p); }
int main(){
  (void)&encodeReady;
  for(unsigned failure=0;failure<6;++failure){
    reset(); if(failure==0)present=false;
    if(failure==1)failAt=1;
    if(failure==2)failAt=2;
    if(failure>=3)mode=failure-2;
    ex::BootStorage p(ops()); assert(!p.begin() && !p.ready());
    const auto diagnostic=p.diagnostics();
    assert(diagnostic.result==(failure==0?ex::BootResult::NO_PSRAM:
      failure==1?ex::BootResult::CONTEXT_ALLOCATION_FAILED:
      failure==2?ex::BootResult::BUFFER_ALLOCATION_FAILED:ex::BootResult::INVALID_REGIONS));
    assert(diagnostic.contextAllocated==(failure>=2));
    assert(diagnostic.bufferAllocated==(failure>=3));
    assert(!diagnostic.regionsValid);
    unsigned before=allocs;assert(!p.begin() && allocs==before);
    assert(!p.takeOwnership());ex::Manager m;assert(m.attachBoot(p)==ex::Error::BAD_ARGUMENT);
    assert(rollbacks==(failure<2?0:(failure==2 || failure==4)?1:2));
  }
  reset();auto o=ops();const size_t c=ex::Manager::contextBytes(),b=codec::MaxFileBytes;
  assert(ex::BootStorage::validateRegions(o,arena,c,arena+8192,b));
  assert(!ex::BootStorage::validateRegions(o,nullptr,c,arena+8192,b));
  assert(!ex::BootStorage::validateRegions(o,arena+1,c,arena+8192,b));
  assert(!ex::BootStorage::validateRegions(o,arena,c,arena+8193,b));
  assert(!ex::BootStorage::validateRegions(o,arena,c-1,arena+8192,b));
  assert(!ex::BootStorage::validateRegions(o,arena,c+1,arena+8192,b));
  assert(!ex::BootStorage::validateRegions(o,arena,c,arena+8192,b-1));
  assert(!ex::BootStorage::validateRegions(o,arena,c,arena+8192,b+1));
  assert(!ex::BootStorage::validateRegions(o,arena,c,arena,b));
  assert(!ex::BootStorage::validateRegions(o,reinterpret_cast<void*>(UINTPTR_MAX-7),c,arena+8192,b));
  ex::BootStorage p(o);assert(p.begin() && p.ready() && allocs==2);
  const auto diagnostic=p.diagnostics();
  assert(diagnostic.result==ex::BootResult::READY && diagnostic.contextAllocated && diagnostic.bufferAllocated);
  assert(diagnostic.contextExternal && diagnostic.bufferExternal && diagnostic.regionsValid);
  ex::Manager m;
  assert(m.attachBoot(p)==ex::Error::BAD_ARGUMENT); // no implicit handover
  taskId=0;assert(!p.takeOwnership());taskId=1;
  assert(p.takeOwnership() && !p.takeOwnership());
  assert(deepAnalyzerBegin());
  for(bool maximum:{false,true}){
    captures(maximum);ready(maximum?80:15);
    codec::Workspace work;Output ref;
    assert(codec::encodeSnapshot(work,sink,&ref).error==codec::Error::OK);
    guarded(true);
    assert(m.attachBoot(p)==ex::Error::OK && p.claimed());
    uint64_t old=m.storageGeneration();assert(old!=0);
    assert(m.attachBoot(p)==ex::Error::BUSY);
    {ex::Manager other;assert(other.attachBoot(p)==ex::Error::BUSY);assert(other.reserve()==ex::Error::BUSY);}
    assert(m.reserve()==ex::Error::BUSY);
    assert(m.start()==ex::Error::OK);old=m.storageGeneration();complete(m);auto s=m.status();
    assert(s.storageGeneration==old);
    uint8_t tmp[129];assert(!m.read(s.identity.key,0,tmp,1));
    assert(!m.readBoot(old+1,s.identity.key,0,tmp,1));
    assert(!m.readBoot(old,s.identity.key,SIZE_MAX,tmp,1));
    assert(!m.readBoot(old,s.identity.key,0,tmp,129));
    auto wrong=s.identity.key;++wrong.revision;assert(!m.readBoot(old,wrong,0,tmp,1));
    taskId=2;assert(m.status().state==ex::State::CANCELLED);
    assert(m.start()==ex::Error::REVOKED && m.detachBoot()==ex::Error::REVOKED);
    assert(!m.readBoot(old,s.identity.key,0,tmp,1));taskId=1;
    guarded(false);
    std::vector<uint8_t> out(s.fileBytes);
    guarded(true);
    for(size_t off=0;off<out.size();off+=128)
      assert(m.readBoot(old,s.identity.key,off,out.data()+off,std::min(size_t(128),out.size()-off)));
    guarded(false);assert(out==ref.data);
    deep_evidence_decoder::Evidence decoded;
    assert(deep_evidence_decoder::decode(out.data(),out.size(),decoded)==deep_evidence_decoder::Error::OK);
    guarded(true);
    auto before=arena[8192+64];m.cancel();assert(arena[8192+64]==before);
    assert(!m.readBoot(old,s.identity.key,0,tmp,1));
    assert(m.start()==ex::Error::OK);complete(m);
    assert(!m.readBoot(old,s.identity.key,0,tmp,1)); // prior READY cannot read a new export
    before=arena[8192+64];assert(m.detachBoot()==ex::Error::OK);
    assert(arena[8192+64]==before && !p.claimed());
    assert(m.storageGeneration()==0 && m.storageKind()==ex::StorageKind::NONE);
    assert(m.detachBoot()==ex::Error::BAD_ARGUMENT);
    assert(!m.readBoot(old,s.identity.key,0,tmp,1));
    assert(m.attachBoot(p)==ex::Error::OK && m.storageGeneration()>old);
    assert(m.status().state==ex::State::IDLE && !m.status().fileBytes);
    assert(!m.readBoot(old,s.identity.key,0,tmp,1));
    assert(m.start()==ex::Error::OK);complete(m);
    assert(!m.readBoot(old,s.identity.key,0,tmp,1)); // same EvidenceKey, different claim
    m.release();m.release();assert(!p.claimed());
    {ex::Manager scoped;assert(scoped.attachBoot(p)==ex::Error::OK);}
    assert(!p.claimed());guarded(false);
    cleanup();assert(bytes==0);
  }
  for(auto phase:{codec::Phase::MEASURE,codec::Phase::HASH,codec::Phase::EMIT,codec::Phase::VERIFY}){
    for(unsigned revoke=0;revoke<5;++revoke){
      captures();ready(15);guarded(true);
      assert(m.attachBoot(p)==ex::Error::OK);assert(m.start()==ex::Error::OK);
      unsigned steps=0;while(m.status().encoder.phase!=phase || !m.status().encoder.pulse){assert(++steps<200000);m.tick();}
      if(revoke==0)m.cancel();
      // Snapshot operations may free their OWN storage; export remains heap-free.
      guarded(false);
      if(revoke==1)assert(cmd(pc::Command::CANCEL)==pc::Result::OK);
      if(revoke==2)deepAnalyzerClear();
      if(revoke==3)assert(deepAnalyzerStart());
      if(revoke==4)ev::invalidate();
      ev::status(); // settle pre-existing snapshot cleanup outside export allocator guard
      guarded(true);
      assert(m.tick().state==ex::State::CANCELLED && !m.status().fileBytes);
      m.release();guarded(false);cleanup();
    }
  }
  captures();ready(15);guarded(true);
  assert(m.attachBoot(p)==ex::Error::OK);assert(m.start()==ex::Error::OK);
  unsigned steps=0;while(!m.status().checkingStorage){assert(++steps<200000);m.tick();}
  arena[8192+64]^=1;
  while(m.status().state==ex::State::PREPARING){assert(++steps<200000);m.tick();}
  assert(m.status().error==ex::Error::INTEGRITY);
  assert(m.start()==ex::Error::OK);complete(m);m.release();
  auto t=m.lifecycleTiming();assert(t.constructions==t.destructions && t.constructions>0);
  assert(allocs==2 && rollbacks==0 && !p.claimed());
  p.generation_=UINT64_MAX-1;
  assert(m.attachBoot(p)==ex::Error::OK);
  assert(m.start()==ex::Error::REVOKED);m.release();
  assert(m.attachBoot(p)==ex::Error::BAD_ARGUMENT && !p.claimed());
  guarded(false);cleanup();
  std::printf("PASS boot storage fault/handover/claims/reuse/generation/task/heap guards/decoder/all phases; context=%zu align=%zu constructions=%llu destructions=%llu construct_us=%llu destruct_us=%llu\n",c,ex::Manager::contextAlignment(),(unsigned long long)t.constructions,(unsigned long long)t.destructions,(unsigned long long)t.constructUs,(unsigned long long)t.destructUs);
}

