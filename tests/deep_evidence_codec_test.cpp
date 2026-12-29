#include "deep_evidence_codec.h"
#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>

namespace codec=deep_evidence_codec;
namespace pc=press_capture;
namespace {
const int16_t RichRaw[16]={INT16_MIN,INT16_MAX,-257,-256,-25,-24,-1,0,1,23,24,255,256,32766,-32767,42};
struct Fixture {
  codec::Info info;
  pc::Press press[5];
  std::vector<int16_t> raw[5];
  bool unavailable=false, failPress=false, failPacket=false, mismatch=false;
  unsigned pressReads=0,packetReads=0;
};
void bits(float& out,uint32_t v) { std::memcpy(&out,&v,4); }
Fixture fixture(unsigned mode) {
  Fixture f;
  if (mode) {
    f.info.key.bootId=UINT64_MAX;
    f.info.key.session=UINT32_MAX;
    f.info.key.revision=UINT64_C(0x0102030405060708);
    for(unsigned i=0;i<32;++i) f.info.contentHash[i]=uint8_t(i*7);
  }
  const uint16_t packets=mode==2?16:mode==3?4:1;
  const uint16_t pulses=mode==0?1:mode==1?16:mode==2?512:2048;
  for(unsigned i=0;i<5;++i) {
    auto& p=f.press[i];
    p.approved=true; p.packets=packets; p.sourcePackets=packets; p.pulses=packets*pulses;
    if(mode) {
      p.collectorSession=24+i; p.attempt=256+i; p.armedAtMs=65536+i; p.closedAtMs=UINT32_MAX-i;
      p.issues=0x80000000U|i; p.skippedInvalid=23+i; p.skippedIncomplete=255+i;
      p.skippedKnown=65535+i; p.busyDrops=i; p.retainedInvalid=0x01020304+i;
      p.retainedIncomplete=0xffffff00U+i; p.unsafeDetails=1024+i; p.storageLostPackets=123456+i;
    }
    f.raw[i].resize(p.pulses);
    for(unsigned j=0;j<packets;++j) {
      auto& q=p.packet[j]; auto& m=q.raw;
      q.offset=j*pulses; m.pulseCount=pulses;
      // Minimal fixture does not depend on production default reason labels.
      std::memset(m.rejectionReason,0,40); std::memset(m.finalizeReason,0,24);
      if(mode) {
        q.finalizedDeltaMs=UINT32_MAX-j; m.capturedAtMs=1234567+i*16+j; m.durationUs=UINT32_MAX;
        const uint32_t frequency[5]={0x80000000U,0x7fc12345U,0x7f800000U,0xff800000U,0x3f800000U};
        const uint32_t rssi[5]={0x7fc54321U,0x80000000U,0xffc12345U,0xbf800000U,0x00000001U};
        bits(m.frequencyMHz,frequency[i]); bits(m.rssiDbm,rssi[i]);
        m.radioId=i+1; m.decision=static_cast<ProtocolEngineDecisionState>(i%3);
        m.baseValid=(i%2)==0; m.complete=(i%2)!=0; m.qualityFlags=0x80000000U+i*16+j;
        for(unsigned k=0;k<40;++k) m.rejectionReason[k]=char((k+i+j)&255);
        for(unsigned k=0;k<24;++k) m.finalizeReason[k]=char(255-k-i-j);
      } else {
        m.frequencyMHz=0; m.rssiDbm=0; m.baseValid=false; m.complete=false;
      }
      for(unsigned k=0;k<pulses;++k)
        f.raw[i][q.offset+k]=mode==0?0:mode==1?RichRaw[k]:k%2?INT16_MAX:INT16_MIN;
    }
    f.info.packets+=packets; f.info.pulses+=p.pulses;
  }
  return f;
}
bool info(void* c,codec::Info& out) {
  auto& f=*static_cast<Fixture*>(c); out=f.info; return !f.unavailable;
}
bool press(void* c,uint8_t i,pc::Press& out) {
  auto& f=*static_cast<Fixture*>(c); ++f.pressReads;
  assert(i<5); if(f.failPress) return false; out=f.press[i]; return true;
}
bool packet(void* c,uint8_t i,uint16_t j,pc::Packet& out,int16_t* raw,size_t n) {
  auto& f=*static_cast<Fixture*>(c); ++f.packetReads;
  assert(i<5&&j<f.press[i].packets); if(f.failPacket) return false;
  out=f.press[i].packet[j]; assert(n>=out.raw.pulseCount);
  std::memcpy(raw,f.raw[i].data()+out.offset,out.raw.pulseCount*sizeof(int16_t));
  if(f.mismatch) ++out.finalizedDeltaMs;
  return true;
}
codec::Source source(Fixture& f) {
  codec::Source s; s.context=&f; s.getInfo=info; s.readPress=press; s.readPacket=packet; return s;
}
struct Output {
  std::vector<uint8_t> bytes;
  unsigned calls=0,failAt=0;
  Fixture* mutateKey=nullptr;
  Fixture* mutateRaw=nullptr;
};
bool sink(void* c,const uint8_t* data,size_t size) {
  auto& o=*static_cast<Output*>(c); ++o.calls;
  assert(size<=128);
  if(o.calls==o.failAt) return false;
  assert(o.bytes.size()+size<=codec::MaxFileBytes);
  o.bytes.insert(o.bytes.end(),data,data+size);
  if(o.calls==1&&o.mutateKey) ++o.mutateKey->info.key.revision;
  if(o.calls==1&&o.mutateRaw) ++o.mutateRaw->raw[0][0];
  return true;
}
codec::Result encode(Fixture& f,Output& o) {
  codec::Workspace w;
  return codec::encode(source(f),w,sink,&o);
}
void write(const char* name,const std::vector<uint8_t>& data) {
  auto* file=std::fopen(name,"wb"); assert(file);
  assert(std::fwrite(data.data(),1,data.size(),file)==data.size()); assert(std::fclose(file)==0);
}
void good(unsigned mode,const char* name) {
  auto f=fixture(mode); Output a,b;
  auto r=encode(f,a); assert(r.error==codec::Error::OK&&r.fileBytes==a.bytes.size());
  assert(std::memcmp(r.digest,a.bytes.data()+32,32)==0);
  assert(f.pressReads==15&&f.packetReads==f.info.packets*3);
  assert(codec::checkIntegrity(a.bytes.data(),a.bytes.size())==codec::Error::OK);
  assert(encode(f,b).error==codec::Error::OK&&a.bytes==b.bytes);
  write(name,a.bytes);
  std::printf("PASS codec fixture %u: packets=%u pulses=%u file=%zu workspace=%zu\n",
      mode,f.info.packets,f.info.pulses,a.bytes.size(),sizeof(codec::Workspace));
}
void failures() {
  codec::Workspace w; Output o; auto f=fixture(1); auto s=source(f);
  s.getInfo=nullptr; assert(codec::encode(s,w,sink,&o).error==codec::Error::BAD_ARGUMENT);
  assert(codec::encode(source(f),w,nullptr,&o).error==codec::Error::BAD_ARGUMENT);
  f.unavailable=true; assert(encode(f,o).error==codec::Error::SOURCE_UNAVAILABLE&&o.bytes.empty());
  f=fixture(1); f.failPress=true; assert(encode(f,o).error==codec::Error::SOURCE_UNAVAILABLE&&o.bytes.empty());
  f=fixture(1); f.failPacket=true; assert(encode(f,o).error==codec::Error::SOURCE_UNAVAILABLE&&o.bytes.empty());
  f=fixture(1); f.mismatch=true; assert(encode(f,o).error==codec::Error::INVALID_SOURCE&&o.bytes.empty());
  f=fixture(1); f.info.packets=81; assert(encode(f,o).error==codec::Error::INVALID_SOURCE);
  f=fixture(1); f.info.pulses=40961; assert(encode(f,o).error==codec::Error::INVALID_SOURCE);
  f=fixture(1); f.press[0].packets=17; assert(encode(f,o).error==codec::Error::INVALID_SOURCE);
  f=fixture(1); f.press[0].pulses=8193; assert(encode(f,o).error==codec::Error::INVALID_SOURCE);
  f=fixture(1); f.press[0].packet[0].raw.pulseCount=2049; assert(encode(f,o).error==codec::Error::INVALID_SOURCE);
  f=fixture(1); f.press[0].packet[0].offset=1; assert(encode(f,o).error==codec::Error::INVALID_SOURCE);
  f=fixture(1); f.press[0].approved=false; assert(encode(f,o).error==codec::Error::INVALID_SOURCE);
  f=fixture(1); --f.info.pulses; assert(encode(f,o).error==codec::Error::INVALID_SOURCE);
  assert(o.bytes.empty());
  for(unsigned call: {1U,2U,3U}) {
    f=fixture(1); o=Output{}; o.failAt=call;
    auto r=encode(f,o); assert(r.error==codec::Error::SINK_FAILED&&r.fileBytes==0);
  }
  f=fixture(1); o=Output{}; o.mutateKey=&f;
  assert(encode(f,o).error==codec::Error::SOURCE_CHANGED);
  f=fixture(1); o=Output{}; o.mutateRaw=&f;
  assert(encode(f,o).error==codec::Error::SOURCE_CHANGED);
  f=fixture(1); o=Output{}; assert(encode(f,o).error==codec::Error::OK);
  auto bytes=o.bytes;
  assert(codec::checkIntegrity(nullptr,0)==codec::Error::BAD_ARGUMENT);
  assert(codec::checkIntegrity(bytes.data(),63)==codec::Error::BAD_HEADER);
  assert(codec::checkIntegrity(bytes.data(),bytes.size()-1)==codec::Error::BAD_HEADER);
  bytes.push_back(0); assert(codec::checkIntegrity(bytes.data(),bytes.size())==codec::Error::BAD_HEADER);
  for(unsigned index: {0U,8U,10U,12U,16U,20U,24U,31U}) {
    bytes=o.bytes; bytes[index]^=1;
    assert(codec::checkIntegrity(bytes.data(),bytes.size())==codec::Error::BAD_HEADER);
  }
  for(size_t index: {size_t(32),size_t(63),size_t(64),o.bytes.size()-1}) {
    bytes=o.bytes; bytes[index]^=1;
    assert(codec::checkIntegrity(bytes.data(),bytes.size())==codec::Error::HASH_MISMATCH);
  }
  std::puts("PASS targeted source/sink failures, mutation, bounds, header and integrity checks");
}
}
int main() {
  good(0,"minimal.sgr"); good(1,"rich.sgr");
  good(2,"max-packets.sgr"); good(3,"max-packet-pulses.sgr");
  failures();
}
