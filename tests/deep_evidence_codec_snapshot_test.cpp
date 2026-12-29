// Production snapshot/collector with the existing allocation-counting fixture.
#define main press_regression_main
#include "press_capture_test.cpp"
#undef main
#include "deep_evidence_codec.h"

namespace codec=deep_evidence_codec;
namespace ev=deep_evidence;
namespace {
enum class Revoke { NONE, CANCEL, CLEAR, INVALIDATE, START };
struct Output {
  std::vector<uint8_t> data;
  unsigned calls=0;
  Revoke revoke=Revoke::NONE;
};
bool sink(void* context,const uint8_t* data,size_t size) {
  auto& out=*static_cast<Output*>(context); ++out.calls;
  assert(size<=128&&out.data.size()+size<=codec::MaxFileBytes);
  out.data.insert(out.data.end(),data,data+size);
  // Revoke after the first payload chunk, while encoding is still in progress.
  if(out.calls==2) {
    if(out.revoke==Revoke::CANCEL) assert(cmd(pc::Command::CANCEL)==pc::Result::OK);
    if(out.revoke==Revoke::CLEAR) deepAnalyzerClear();
    if(out.revoke==Revoke::INVALIDATE) ev::invalidate();
    if(out.revoke==Revoke::START) assert(deepAnalyzerStart());
  }
  return true;
}
void captures(bool maximum=false) {
  start();
  for(unsigned i=0;i<5;++i) {
    if(i) assert(cmd(pc::Command::ARM)==pc::Result::OK);
    const unsigned packets=maximum?16:i+1;
    for(unsigned j=0;j<packets;++j) {
      auto raw=pattern(maximum?512:16+i*3+j,j);
      if(!maximum&&j==0) raw[0]=0;
      if(!maximum&&i==4&&j==4) { raw[0]=INT16_MIN; raw[1]=INT16_MAX; }
      now+=100;
      uint32_t duration=0; for(auto p:raw) duration+=std::abs(int(p));
      const bool complete=!maximum&&j!=0;
      deepAnalyzerObserve(RawCapture(raw.data(),raw.size(),duration,-45.0F-i,433.92F+i,i%2+1,now),
          j%2?ProtocolEngineDecisionState::AMBIGUOUS:ProtocolEngineDecisionState::UNKNOWN,
          complete,complete,complete?"accepted":"codec_partial",complete?"edge_gap":"stale_partial");
    }
    finish(); assert(cmd(pc::Command::ACCEPT)==pc::Result::OK);
  }
}
void ready(unsigned expectedPackets) {
  unsigned calls=0;
  while(ev::status().state!=ev::State::READY&&calls++<100) ev::loop();
  assert(ev::status().state==ev::State::READY);
  assert(ev::status().copiedPackets==expectedPackets&&calls==7+expectedPackets);
}
void write(const char* name,const std::vector<uint8_t>& data) {
  auto* f=std::fopen(name,"wb"); assert(f);
  assert(std::fwrite(data.data(),1,data.size(),f)==data.size()); assert(std::fclose(f)==0);
}
void encodeReady(codec::Workspace& work,const char* name,unsigned packetCount,unsigned pulseCount=0) {
  const auto before=ev::status(); const size_t allocated=bytes;
  Output a,b;
  auto first=codec::encodeSnapshot(work,sink,&a);
  auto second=codec::encodeSnapshot(work,sink,&b);
  assert(first.error==codec::Error::OK&&second.error==codec::Error::OK);
  assert(first.fileBytes==a.data.size()&&a.data==b.data&&bytes==allocated);
  assert(codec::checkIntegrity(a.data.data(),a.data.size())==codec::Error::OK);
  const auto after=ev::status();
  assert(after.state==ev::State::READY&&after.key==before.key);
  assert(std::memcmp(after.contentHash,before.contentHash,32)==0);
  assert(after.copiedPackets==packetCount);
  if(pulseCount) assert(after.pulses==pulseCount);
  write(name,a.data);
  std::printf("PASS production snapshot %s: packets=%u pulses=%u file=%zu unchanged PSRAM=%zu\n",
      name,after.copiedPackets,after.pulses,a.data.size(),after.allocatedBytes);
}
}
int main() {
  codec::Workspace work; Output out;
  assert(codec::encodeSnapshot(work,sink,&out).error==codec::Error::SOURCE_UNAVAILABLE&&out.data.empty());
  assert(deepAnalyzerBegin());
  captures();
  ev::loop(); // COPYING is not an exportable snapshot.
  assert(codec::encodeSnapshot(work,sink,&out).error==codec::Error::SOURCE_UNAVAILABLE&&out.data.empty());
  unsigned calls=1;
  while(ev::status().state!=ev::State::READY&&calls++<100) ev::loop();
  assert(calls==22&&ev::status().copiedPackets==15);
  encodeReady(work,"snapshot.sgr",15);
  cleanup();
  assert(codec::encodeSnapshot(work,sink,&out).error==codec::Error::SOURCE_UNAVAILABLE&&out.data.empty());
  ev::EvidenceKey previous{};
  for(auto revoke: {Revoke::CANCEL,Revoke::CLEAR,Revoke::INVALIDATE,Revoke::START}) {
    if(revoke==Revoke::START) {
      captures(true); ready(80); encodeReady(work,"snapshot-max.sgr",80,40960); cleanup();
    }
    captures(); ready(15); out=Output{}; out.revoke=revoke;
    const auto key=ev::status().key;
    assert(key!=previous); previous=key;
    pc::Press descriptor;
    auto wrong=key; wrong.bootId^=1;
    assert(!ev::readPress(wrong,0,descriptor));
    wrong=key; ++wrong.session;
    assert(!ev::readPress(wrong,0,descriptor));
    wrong=key; ++wrong.revision;
    assert(!ev::readPress(wrong,0,descriptor));
    const auto result=codec::encodeSnapshot(work,sink,&out);
    assert(result.error==codec::Error::SOURCE_CHANGED&&result.fileBytes==0&&out.calls==2);
    assert(ev::status().state!=ev::State::READY);
    assert(!ev::readPress(key,0,descriptor));
    out=Output{};
    assert(codec::encodeSnapshot(work,sink,&out).error==codec::Error::SOURCE_UNAVAILABLE&&out.data.empty());
    cleanup();
  }
  assert(bytes==0);
  std::puts("PASS production adapter availability, EvidenceKey components, byte determinism, retained invalid RAW, cancel/clear/invalidate/start revocation and no allocation leak");
}
