#include "deep_evidence_decoder.h"
#include "deep_evidence_sha256.h"
#include <cstring>
#include <limits>
#include <type_traits>

namespace deep_evidence_decoder {
namespace {
namespace pc = press_capture;
static_assert(sizeof(float)==4 && std::numeric_limits<float>::is_iec559, "binary32 required");
static_assert(pc::RequiredPresses==5 && pc::MaxPackets==16 && pc::MaxPressPulses==8192 &&
              kDeepAnalyzerMaxPulses==2048, "v1 bounds");
static_assert(std::is_same<std::underlying_type<ProtocolEngineDecisionState>::type,uint8_t>::value,
              "Preserve all decision byte values");
struct Reader {
  const uint8_t* p;
  size_t left;
  bool ok = true;
  Reader(const uint8_t* data, size_t bytes): p(data), left(bytes) {}
  uint8_t byte() {
    if (!ok || !left) { ok=false; return 0; }
    --left; return *p++;
  }
  uint64_t head(unsigned major) {
    const uint8_t first=byte();
    if (!ok || (first>>5)!=major) { ok=false; return 0; }
    const unsigned a=first&31;
    if (a<24) return a;
    if (a>27) { ok=false; return 0; }
    const unsigned n=1U<<(a-24);
    uint64_t value=0;
    for (unsigned i=0;i<n;++i) value=(value<<8)|byte();
    const uint64_t minimum=n==1?24:n==2?256:n==4?65536:UINT64_C(4294967296);
    if (value<minimum) ok=false;
    return value;
  }
  void array(uint64_t n) { if (head(4)!=n) ok=false; }
  template<class T> void number(T& dst) {
    const uint64_t n=head(0);
    if (n>std::numeric_limits<T>::max()) ok=false;
    if (ok) dst=static_cast<T>(n);
  }
  void constant(uint64_t n) { if (head(0)!=n) ok=false; }
  void boolean(bool& dst) {
    const uint8_t b=byte();
    if (b!=0xf4 && b!=0xf5) ok=false;
    if (ok) dst=b==0xf5;
  }
  void blob(void* dst, size_t n) {
    const uint64_t count=head(2);
    if (!ok || count!=n || left<n) { ok=false; return; }
    std::memcpy(dst,p,n); p+=n; left-=n;
  }
  void floating(float& dst) {
    uint8_t b[4]={}; blob(b,4);
    const uint32_t bits=uint32_t(b[0])|(uint32_t(b[1])<<8)|(uint32_t(b[2])<<16)|(uint32_t(b[3])<<24);
    if (ok) std::memcpy(&dst,&bits,4);
  }
  void pulse(int16_t& dst) {
    if (!ok || !left) { ok=false; return; }
    const unsigned major=*p>>5;
    if (major>1) { ok=false; return; }
    const uint64_t n=head(major);
    if (n>32767) { ok=false; return; }
    if (ok) dst=static_cast<int16_t>(major?-1-int32_t(n):int32_t(n));
  }
};
void press(Reader& r, pc::Press& p) {
  r.array(18);
  r.number(p.collectorSession); r.number(p.attempt); r.number(p.armedAtMs); r.number(p.closedAtMs);
  r.number(p.issues); r.number(p.skippedInvalid); r.number(p.skippedIncomplete);
  r.number(p.skippedKnown); r.number(p.busyDrops); r.number(p.packets); r.number(p.pulses);
  r.number(p.sourcePackets); r.number(p.retainedInvalid); r.number(p.retainedIncomplete);
  r.number(p.unsafeDetails); r.number(p.storageLostPackets); r.boolean(p.approved);
}
void packet(Reader& r, pc::Packet& p) {
  auto& m=p.raw;
  r.array(16); r.number(p.offset); r.number(p.finalizedDeltaMs);
  r.number(m.capturedAtMs); r.number(m.durationUs); r.floating(m.frequencyMHz); r.floating(m.rssiDbm);
  r.number(m.pulseCount); r.number(m.radioId);
  uint8_t decision=0; r.number(decision); m.decision=static_cast<ProtocolEngineDecisionState>(decision);
  r.boolean(m.baseValid); r.boolean(m.complete);
  r.blob(m.rejectionReason,sizeof(m.rejectionReason)); r.blob(m.finalizeReason,sizeof(m.finalizeReason));
  r.number(m.qualityFlags); r.constant(0);
}
struct ContentHash {
  deep_evidence::Sha256 sha;
  ContentHash() { const char domain[]="SIGVERN-B0.1-evidence-v1"; sha.update(domain,sizeof(domain)); }
  void number(uint32_t n, unsigned count=4) {
    uint8_t b[4]; for (unsigned i=0;i<count;++i) b[i]=uint8_t(n>>(8*i));
    sha.update(b,count);
  }
  void floating(const float& value) { uint32_t bits; std::memcpy(&bits,&value,4); number(bits); }
  void press(const pc::Press& p) {
    number(p.collectorSession); number(p.attempt); number(p.armedAtMs); number(p.closedAtMs);
    number(p.issues); number(p.skippedInvalid); number(p.skippedIncomplete); number(p.skippedKnown);
    number(p.busyDrops); number(p.packets,2); number(p.pulses,2); number(p.sourcePackets,2);
    number(p.retainedInvalid); number(p.retainedIncomplete); number(p.unsafeDetails);
    number(p.storageLostPackets); number(p.approved,1);
  }
  void packet(const pc::Packet& p, const int16_t* raw) {
    const auto& m=p.raw;
    number(p.offset,2); number(p.finalizedDeltaMs); number(m.capturedAtMs); number(m.durationUs);
    floating(m.frequencyMHz); floating(m.rssiDbm); number(m.pulseCount,2); number(m.radioId,1);
    number(static_cast<uint8_t>(m.decision),1); number(m.baseValid,1); number(m.complete,1);
    sha.update(m.rejectionReason,sizeof(m.rejectionReason)); sha.update(m.finalizeReason,sizeof(m.finalizeReason));
    number(m.qualityFlags);
    for (uint16_t i=0;i<m.pulseCount;++i) number(static_cast<uint16_t>(raw[i]),2);
  }
};
}
Error decode(const uint8_t* file, size_t bytes, Evidence& out) {
  out.valid_=false;
  const auto integrity=deep_evidence_codec::checkIntegrity(file,bytes);
  if (integrity==deep_evidence_codec::Error::BAD_ARGUMENT) return Error::BAD_ARGUMENT;
  if (integrity==deep_evidence_codec::Error::BAD_HEADER) return Error::BAD_HEADER;
  if (integrity!=deep_evidence_codec::Error::OK) return Error::HASH_MISMATCH;
  Reader r(file+64,bytes-64);
  auto& info=out.info_;
  r.array(6); r.constant(1); r.array(3);
  r.number(info.key.bootId); r.number(info.key.session); r.number(info.key.revision);
  r.blob(info.contentHash,32); r.number(info.packets); r.number(info.pulses); r.array(5);
  if (!r.ok) return Error::BAD_CBOR;
  if (!info.packets || info.packets>80 || !info.pulses || info.pulses>40960) return Error::INVALID_EVIDENCE;
  uint32_t packets=0, pulses=0;
  for (unsigned i=0;i<5;++i) {
    auto& p=out.press_[i];
    press(r,p);
    if (!r.ok) return Error::BAD_CBOR;
    if (!p.approved || !p.packets || p.packets>16 || p.sourcePackets<p.packets || p.sourcePackets>16 ||
        !p.pulses || p.pulses>8192 || (p.issues&pc::READ_FAILED)) return Error::INVALID_EVIDENCE;
    out.base_[i]=pulses;
    r.array(p.packets);
    uint32_t end=0;
    for (uint16_t j=0;j<p.packets;++j) {
      auto& q=p.packet[j]; packet(r,q);
      if (!r.ok) return Error::BAD_CBOR;
      const uint16_t count=q.raw.pulseCount;
      if (!count || count>2048 || q.offset!=end || count>p.pulses-end) return Error::INVALID_EVIDENCE;
      r.array(count);
      for (uint16_t k=0;k<count && r.ok;++k) r.pulse(out.raw_[pulses+end+k]);
      if (!r.ok) return Error::BAD_CBOR;
      end+=count;
    }
    if (end!=p.pulses) return Error::INVALID_EVIDENCE;
    packets+=p.packets; pulses+=p.pulses;
  }
  if (r.left || !r.ok) return Error::BAD_CBOR;
  if (packets!=info.packets || pulses!=info.pulses) return Error::INVALID_EVIDENCE;
  ContentHash hash;
  for (unsigned i=0;i<5;++i) hash.press(out.press_[i]);
  for (unsigned i=0;i<5;++i) {
    const auto& p=out.press_[i];
    for (uint16_t j=0;j<p.packets;++j) hash.packet(p.packet[j],out.raw_+out.base_[i]+p.packet[j].offset);
  }
  uint8_t digest[32]; hash.sha.finish(digest);
  if (std::memcmp(digest,info.contentHash,32)) return Error::CONTENT_HASH_MISMATCH;
  out.valid_=true;
  return Error::OK;
}
bool Evidence::info(void* ctx, deep_evidence_codec::Info& dst) {
  auto& e=*static_cast<Evidence*>(ctx);
  if (!e.valid_) return false;
  dst=e.info_; return true;
}
bool Evidence::press(void* ctx, uint8_t i, pc::Press& dst) {
  auto& e=*static_cast<Evidence*>(ctx);
  if (!e.valid_ || i>=5) return false;
  dst=e.press_[i]; return true;
}
bool Evidence::packet(void* ctx, uint8_t i, uint16_t j, pc::Packet& dst, int16_t* raw, size_t capacity) {
  auto& e=*static_cast<Evidence*>(ctx);
  if (!e.valid_ || i>=5 || j>=e.press_[i].packets || !raw) return false;
  const auto& p=e.press_[i].packet[j];
  if (capacity<p.raw.pulseCount) return false;
  dst=p; std::memcpy(raw,e.raw_+e.base_[i]+p.offset,size_t(p.raw.pulseCount)*sizeof(int16_t));
  return true;
}
deep_evidence_codec::Source Evidence::source() {
  deep_evidence_codec::Source s; s.context=this; s.getInfo=info; s.readPress=press; s.readPacket=packet;
  return s;
}
}
