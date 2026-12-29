#define main reference_encoder_main
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wreturn-type"
#include "deep_evidence_codec_test.cpp"
#pragma GCC diagnostic pop
#undef main
#include "deep_evidence_decoder.h"
#include <algorithm>
#include <chrono>
#include <fstream>
#include <iterator>
#include <cstdlib>
#include <new>

// The production path must never allocate. Fixtures/timing vectors allocate
// outside the guarded begin/step/cancel calls.
static bool forbidAllocation=false;
void* operator new(std::size_t n) {
  assert(!forbidAllocation);
  if (void* p=std::malloc(n)) return p;
  throw std::bad_alloc();
}
void operator delete(void* p) noexcept { std::free(p); }
void* operator new[](std::size_t n) { return ::operator new(n); }
void operator delete[](void* p) noexcept { ::operator delete(p); }

using Clock=std::chrono::steady_clock;
static std::vector<double> times[4], callbackTimes[3];
static unsigned phaseReads[4]={}, phaseSteps[4]={}, maxPulses[4]={}, maxBytes[4]={};
struct TimedSource {
  codec::Source original;
  static bool info(void* c,codec::Info& i) {
    auto& s=static_cast<TimedSource*>(c)->original; auto t=Clock::now();
    bool ok=s.getInfo(s.context,i);
    callbackTimes[0].push_back(std::chrono::duration<double,std::micro>(Clock::now()-t).count());
    return ok;
  }
  static bool press(void* c,uint8_t i,pc::Press& p) {
    auto& s=static_cast<TimedSource*>(c)->original; auto t=Clock::now();
    bool ok=s.readPress(s.context,i,p);
    callbackTimes[1].push_back(std::chrono::duration<double,std::micro>(Clock::now()-t).count());
    return ok;
  }
  static bool packet(void* c,uint8_t i,uint16_t j,pc::Packet& p,int16_t* raw,size_t n) {
    auto& s=static_cast<TimedSource*>(c)->original; auto t=Clock::now();
    bool ok=s.readPacket(s.context,i,j,p,raw,n);
    callbackTimes[2].push_back(std::chrono::duration<double,std::micro>(Clock::now()-t).count());
    return ok;
  }
  codec::Source source() {
    codec::Source s; s.context=this; s.getInfo=info; s.readPress=press; s.readPacket=packet; return s;
  }
};
struct FixedOutput {
  uint8_t data[codec::MaxFileBytes]; size_t used=0;
  unsigned calls=0,failAt=0;
  Fixture* mutate=nullptr;
  static bool sink(void* c,const uint8_t* p,size_t n) {
    auto& o=*static_cast<FixedOutput*>(c);
    if (++o.calls==o.failAt) return false;
    assert(n<=128 && o.used+n<=sizeof(o.data));
    std::memcpy(o.data+o.used,p,n); o.used+=n;
    if(o.calls==1 && o.mutate) ++o.mutate->info.key.revision;
    return true;
  }
};
static codec::Progress tick(codec::IncrementalEncoder& e,codec::Quota q) {
  auto before=e.status(); auto t=Clock::now();
  forbidAllocation=true; auto s=e.step(); forbidAllocation=false;
  double us=std::chrono::duration<double,std::micro>(Clock::now()-t).count();
  assert(s.stepBytes<=q.bytes && s.stepPulses<=q.pulses);
  assert(s.stepPacketReads<=1 && s.stepPressReads<=1);
  if (before.active) {
    assert(s.steps==before.steps+1);
    unsigned phase=unsigned(before.phase)-1;
    assert(phase<4); times[phase].push_back(us);
    phaseReads[phase]+=s.stepPacketReads; ++phaseSteps[phase];
    maxPulses[phase]=std::max(maxPulses[phase],unsigned(s.stepPulses));
    maxBytes[phase]=std::max(maxBytes[phase],unsigned(s.stepBytes));
  }
  assert(s.active || s.result.error!=codec::Error::OK || s.result.fileBytes);
  if (s.active) assert(s.result.fileBytes==0);
  if (s.active) assert(s.stepBytes || s.stepPacketReads || s.stepPressReads ||
    s.phase!=before.phase || s.press!=before.press || s.packet!=before.packet || s.pulse!=before.pulse);
  return s;
}
static codec::Progress drain(codec::IncrementalEncoder& e,codec::Quota q) {
  unsigned limit=0;
  while(e.status().active) { assert(++limit<1000000); tick(e,q); }
  return e.status();
}
static void seek(codec::IncrementalEncoder& e,codec::Phase phase,codec::Quota q) {
  unsigned limit=0;
  while(e.status().phase!=phase) { assert(e.status().active && ++limit<1000000); tick(e,q); }
  // Exercise cancellation/mutation inside a pass, after its initial prefix.
  for(unsigned i=0;i<5;++i) { assert(e.status().active); tick(e,q); }
}
static void goodIncremental(unsigned mode,codec::Quota q) {
  auto f=fixture(mode); Output ref; auto r=encode(f,ref); assert(r.error==codec::Error::OK);
  codec::Workspace w; codec::IncrementalEncoder e; FixedOutput out;
  // These deliberately synthetic B0.2a fixtures have arbitrary contentHash;
  // real B0.1 content hashes are separately accepted by the B0.2b decoder below.
  forbidAllocation=true;
  assert(e.begin(source(f),w,FixedOutput::sink,&out,q)==codec::Error::OK);
  forbidAllocation=false;
  unsigned limit=0;
  while(e.status().active) {
    assert(++limit<1000000);
    auto reads=f.packetReads, presses=f.pressReads;
    auto s=tick(e,q);
    assert(f.packetReads-reads==s.stepPacketReads && f.pressReads-presses==s.stepPressReads);
  }
  auto s=e.status();
  assert(s.result.error==codec::Error::OK && s.result.fileBytes==ref.bytes.size());
  assert(out.used==ref.bytes.size() && !std::memcmp(out.data,ref.bytes.data(),out.used));
  assert(codec::checkIntegrity(out.data,out.used)==codec::Error::OK);
  assert(s.emittedBytes==out.used);
  assert(tick(e,q).steps==s.steps); e.cancel(); assert(e.status().result.error==codec::Error::OK);
  std::printf("PASS incremental mode=%u quota=%u/%u steps=%u file=%zu\n",mode,q.pulses,q.bytes,s.steps,out.used);
}
static void lifecycle() {
  codec::Quota q; q.bytes=7; q.pulses=1;
  codec::Workspace w; codec::IncrementalEncoder e; FixedOutput out;
  assert(!e.step().active); e.cancel();
  for(auto phase:{codec::Phase::MEASURE,codec::Phase::HASH,codec::Phase::EMIT,codec::Phase::VERIFY}) {
    for(unsigned mutation=0;mutation<8;++mutation) {
      auto f=fixture(1); out=FixedOutput{};
      assert(e.begin(source(f),w,FixedOutput::sink,&out,q)==codec::Error::OK);
      assert(e.begin(source(f),w,FixedOutput::sink,&out,q)==codec::Error::BUSY);
      seek(e,phase,q);
      if(mutation==0) { e.cancel(); e.cancel(); assert(e.status().cancelled); }
      if(mutation==1) ++f.info.key.bootId;
      if(mutation==2) ++f.info.key.session;
      if(mutation==3) ++f.info.key.revision;
      if(mutation==4) ++f.info.contentHash[0];
      if(mutation==5) ++f.info.packets;
      if(mutation==6) ++f.info.pulses;
      if(mutation==7) f.unavailable=true;
      auto s=drain(e,q);
      assert(s.result.error==(mutation?codec::Error::SOURCE_CHANGED:codec::Error::CANCELLED));
      assert(s.result.fileBytes==0);
    }
  }
  for(unsigned failure=0;failure<8;++failure) {
    auto f=fixture(1); out=FixedOutput{}; auto src=source(f); auto quota=q;
    if(failure==0) src.getInfo=nullptr;
    if(failure==1) quota.bytes=0;
    if(failure==2) quota.pulses=0;
    if(failure==3) f.failPress=true;
    if(failure==4) f.failPacket=true;
    if(failure==5) f.mismatch=true;
    if(failure==6) out.failAt=1;
    if(failure==7) out.failAt=12;
    e.begin(src,w,FixedOutput::sink,&out,quota);
    assert(drain(e,q).result.error!=codec::Error::OK);
    assert(e.status().result.fileBytes==0);
  }
  for(auto phase:{codec::Phase::HASH,codec::Phase::EMIT,codec::Phase::VERIFY}) {
    for(bool metadata:{false,true}) {
      auto f=fixture(1); out=FixedOutput{};
      assert(e.begin(source(f),w,FixedOutput::sink,&out,q)==codec::Error::OK);
      seek(e,phase,q);
      // Last press has not yet been copied in this pass. Do NOT change Info:
      // fingerprint checks must detect dishonest source callbacks too.
      if(metadata) ++f.press[4].packet[0].raw.qualityFlags;
      else ++f.raw[4][0];
      assert(drain(e,q).result.error==codec::Error::SOURCE_CHANGED);
    }
  }
  for(unsigned bad=0;bad<13;++bad) {
    auto f=fixture(1); out=FixedOutput{};
    if(bad==0) f.press[0].approved=false;
    if(bad==1) f.press[0].packets=0;
    if(bad==2) f.press[0].packets=17;
    if(bad==3) f.press[0].sourcePackets=0;
    if(bad==4) f.press[0].pulses=8193;
    if(bad==5) f.press[0].packet[0].raw.pulseCount=2049;
    if(bad==6) f.press[0].packet[0].offset=1;
    if(bad==7) f.press[0].issues|=pc::READ_FAILED;
    if(bad==8) --f.info.pulses;
    if(bad==9) f.info.packets=81;
    if(bad==10) f.info.pulses=40961;
    if(bad==11) f.press[0].pulses=0;
    if(bad==12) f.press[0].packet[0].raw.pulseCount=0;
    e.begin(source(f),w,FixedOutput::sink,&out,q);
    assert(drain(e,q).result.error==codec::Error::INVALID_SOURCE);
  }
  {
    auto f=fixture(1); out=FixedOutput{}; out.mutate=&f;
    assert(e.begin(source(f),w,FixedOutput::sink,&out,q)==codec::Error::OK);
    assert(drain(e,q).result.error==codec::Error::SOURCE_CHANGED);
    assert(out.calls==1 && e.status().result.fileBytes==0);
    f.unavailable=true;
    assert(e.begin(source(f),w,FixedOutput::sink,&out,q)==codec::Error::SOURCE_UNAVAILABLE);
    assert(e.begin(source(f),w,nullptr,&out,q)==codec::Error::BAD_ARGUMENT);
  }
  std::puts("PASS lifecycle, cancel in all passes, identity/totals, read/sink faults, invalid use, silent metadata/RAW mutation");
}
static void decoderRoundtrip() {
  for(const char* name:{"snapshot.sgr","snapshot-max.sgr"}) {
    std::ifstream in(std::string("tests/fixtures/evidence_v1/")+name,std::ios::binary);
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)),{}); assert(!bytes.empty());
    deep_evidence_decoder::Evidence evidence;
    assert(deep_evidence_decoder::decode(bytes.data(),bytes.size(),evidence)==deep_evidence_decoder::Error::OK);
    TimedSource timed; timed.original=evidence.source();
    codec::Workspace w; codec::IncrementalEncoder e; FixedOutput out; codec::Quota q;
    assert(e.begin(timed.source(),w,FixedOutput::sink,&out,q)==codec::Error::OK);
    // Timing wrappers use reserved vectors so the guarded path stays allocation-free.
    assert(drain(e,q).result.error==codec::Error::OK);
    assert(out.used==bytes.size() && !std::memcmp(out.data,bytes.data(),out.used));
    assert(deep_evidence_decoder::decode(out.data,out.used,evidence)==deep_evidence_decoder::Error::OK);
  }
  std::puts("PASS B0.2b decoder real snapshot/multi/max roundtrip, original bytes preserved");
}
static void distribution(const char* name,std::vector<double>& v) {
  assert(!v.empty()); std::sort(v.begin(),v.end());
  std::printf("TIME %s count=%zu min=%.3f p50=%.3f p95=%.3f p99=%.3f max=%.3f us\n",
    name,v.size(),v.front(),v[v.size()/2],v[v.size()*95/100],v[v.size()*99/100],v.back());
}
int main() {
  for(auto& v:times) v.reserve(1000000);
  for(auto& v:callbackTimes) v.reserve(1000000);
  for(unsigned mode=0;mode<4;++mode) {
    codec::Quota q;
    for(unsigned bytes:{1U,7U,128U,65535U}) {
      q.bytes=uint16_t(bytes); q.pulses=bytes==1?1:64; goodIncremental(mode,q);
    }
  }
  lifecycle(); decoderRoundtrip();
  const char* names[]={"MEASURE","HASH","EMIT","VERIFY"};
  for(unsigned i=0;i<4;++i) {
    assert(phaseReads[i]>0 && phaseSteps[i]>phaseReads[i]); distribution(names[i],times[i]);
    std::printf("WORK %s steps=%u packetReads=%u maxPulses=%u maxBytes=%u maxPacketReads=1\n",names[i],phaseSteps[i],phaseReads[i],maxPulses[i],maxBytes[i]);
  }
  distribution("getInfo",callbackTimes[0]); distribution("readPress",callbackTimes[1]); distribution("readPacket",callbackTimes[2]);
  std::printf("MEMORY continuation=%zu workspace=%zu combined=%zu sha=%zu\n",
    sizeof(codec::IncrementalEncoder),sizeof(codec::Workspace),sizeof(codec::IncrementalEncoder)+sizeof(codec::Workspace),sizeof(deep_evidence::Sha256));
  std::puts("PASS incremental encoder; host times are observations, NOT ESP32 WCET or 1ms guarantee");
}
