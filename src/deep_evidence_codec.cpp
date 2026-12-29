#include "deep_evidence_codec.h"
#include "deep_evidence_sha256.h"
#include <cstring>
#include <limits>

namespace deep_evidence_codec {
namespace {
namespace pc = press_capture;
using deep_evidence::Sha256;
static_assert(sizeof(float) == 4 && std::numeric_limits<float>::is_iec559,
              "SGR-EVIDENCE requires IEEE-754 binary32");
static_assert(pc::RequiredPresses == 5 && pc::MaxPackets == 16 &&
              pc::MaxPressPulses == 8192 && kDeepAnalyzerMaxPulses == 2048,
              "v1 bounds must not silently change");
const uint8_t Magic[8] = {'S','G','R','E','V','I','D',0};
void little(uint8_t* p, uint32_t v, unsigned n) {
  for (unsigned i=0; i<n; ++i) p[i] = uint8_t(v >> (8*i));
}
uint32_t load32(const uint8_t* p) {
  return uint32_t(p[0]) | (uint32_t(p[1])<<8) | (uint32_t(p[2])<<16) | (uint32_t(p[3])<<24);
}
bool sameInfo(const Info& a, const Info& b) {
  return a.key.bootId == b.key.bootId && a.key.session == b.key.session &&
    a.key.revision == b.key.revision && a.packets == b.packets && a.pulses == b.pulses &&
    std::memcmp(a.contentHash,b.contentHash,32) == 0;
}
bool samePacket(const pc::Packet& a, const pc::Packet& b) {
  const auto& x=a.raw; const auto& y=b.raw;
  return a.offset==b.offset && a.finalizedDeltaMs==b.finalizedDeltaMs &&
    x.capturedAtMs==y.capturedAtMs && x.durationUs==y.durationUs &&
    std::memcmp(&x.frequencyMHz,&y.frequencyMHz,4)==0 &&
    std::memcmp(&x.rssiDbm,&y.rssiDbm,4)==0 && x.pulseCount==y.pulseCount &&
    x.radioId==y.radioId && x.decision==y.decision && x.baseValid==y.baseValid &&
    x.complete==y.complete && x.qualityFlags==y.qualityFlags &&
    std::memcmp(x.rejectionReason,y.rejectionReason,40)==0 &&
    std::memcmp(x.finalizeReason,y.finalizeReason,24)==0;
}
struct Writer {
  const Source& source;
  const Info& expected;
  Workspace& work;
  Sink sink;
  void* context;
  Sha256* hash;
  size_t count=0, used=0;
  Error error=Error::OK;
  uint8_t* staging=nullptr;
  size_t capacity=0;
  Writer(const Source& s, const Info& i, Workspace& w, Sink k, void* c, Sha256* h)
    : source(s), expected(i), work(w), sink(k), context(c), hash(h) {}
  bool stable() {
    if (error!=Error::OK) return false;
    Info now;
    if (!source.getInfo(source.context,now) || !sameInfo(expected,now))
      error=Error::SOURCE_CHANGED;
    return error==Error::OK;
  }
  bool flush() {
    if (error!=Error::OK) return false;
    if (used && sink) {
      if (!stable()) return false;
      if (!sink(context,work.chunk,used)) { error=Error::SINK_FAILED; return false; }
      if (!stable()) return false;
    }
    used=0;
    return true;
  }
  void bytes(const void* data, size_t n) {
    if (error!=Error::OK) return;
    if (n>MaxFileBytes-HeaderBytes-count) { error=Error::TOO_LARGE; return; }
    count+=n;
    if (staging) {
      if (count>capacity) { error=Error::TOO_LARGE; return; }
      std::memcpy(staging+count-n,data,n); return;
    }
    if (hash) hash->update(data,n);
    if (!sink) return;
    const auto* p=static_cast<const uint8_t*>(data);
    while (n && error==Error::OK) {
      const size_t room=sizeof(work.chunk)-used;
      const size_t take=n<room?n:room;
      std::memcpy(work.chunk+used,p,take); used+=take; p+=take; n-=take;
      if (used==sizeof(work.chunk)) flush();
    }
  }
  void head(uint8_t major, uint64_t v) {
    uint8_t b[9]; unsigned n=0;
    if (v<24) { b[0]=uint8_t((major<<5)|v); bytes(b,1); return; }
    if (v<=UINT8_MAX) n=1;
    else if (v<=UINT16_MAX) n=2;
    else if (v<=UINT32_MAX) n=4;
    else n=8;
    b[0]=uint8_t((major<<5)|(n==1?24:n==2?25:n==4?26:27));
    for (unsigned i=0;i<n;++i) b[1+i]=uint8_t(v>>(8*(n-1-i)));
    bytes(b,n+1);
  }
  void number(uint64_t v) { head(0,v); }
  void array(size_t n) { head(4,n); }
  void blob(const void* p, size_t n) { head(2,n); bytes(p,n); }
  void boolean(bool v) { const uint8_t b=v?0xf5:0xf4; bytes(&b,1); }
  void floatBits(const float& v) {
    uint32_t bits; std::memcpy(&bits,&v,4);
    uint8_t b[4]; little(b,bits,4); blob(b,4);
  }
};
void pressScalars(Writer& w, const pc::Press& p) {
  w.number(p.collectorSession); w.number(p.attempt); w.number(p.armedAtMs); w.number(p.closedAtMs);
  w.number(p.issues); w.number(p.skippedInvalid); w.number(p.skippedIncomplete);
  w.number(p.skippedKnown); w.number(p.busyDrops); w.number(p.packets);
  w.number(p.pulses); w.number(p.sourcePackets); w.number(p.retainedInvalid);
  w.number(p.retainedIncomplete); w.number(p.unsafeDetails); w.number(p.storageLostPackets);
  w.boolean(p.approved);
}
void packetHeader(Writer& w, const pc::Packet& p) {
  const auto& m=p.raw;
  w.array(16);
  w.number(p.offset); w.number(p.finalizedDeltaMs); w.number(m.capturedAtMs); w.number(m.durationUs);
  w.floatBits(m.frequencyMHz); w.floatBits(m.rssiDbm); w.number(m.pulseCount);
  w.number(m.radioId); w.number(static_cast<uint8_t>(m.decision));
  w.boolean(m.baseValid); w.boolean(m.complete);
  w.blob(m.rejectionReason,sizeof(m.rejectionReason));
  w.blob(m.finalizeReason,sizeof(m.finalizeReason)); w.number(m.qualityFlags);
  // Slot 14 identifies RAW units/representation: 0 = signed microsecond ints.
  w.number(0); w.array(m.pulseCount);
}
void packet(Writer& w, const pc::Packet& p, const int16_t* raw) {
  packetHeader(w,p);
  const auto& m=p.raw;
  for (uint16_t i=0;i<m.pulseCount;++i) {
    const int32_t v=raw[i];
    w.head(v<0?1:0, v<0?uint32_t(-1-v):uint32_t(v));
  }
}
void root(Writer& w) {
  // [schema, key, B0.1 contentHash, packetCount, pulseCount, presses]
  w.array(6); w.number(1); w.array(3);
  w.number(w.expected.key.bootId); w.number(w.expected.key.session); w.number(w.expected.key.revision);
  w.blob(w.expected.contentHash,32); w.number(w.expected.packets); w.number(w.expected.pulses);
  w.array(pc::RequiredPresses);
}
Error payload(Writer& w) {
  if (!w.stable()) return w.error;
  root(w);
  uint32_t packets=0, pulses=0;
  for (uint8_t i=0;i<pc::RequiredPresses;++i) {
    auto& p=w.work.press;
    if (!w.source.readPress(w.source.context,i,p)) return Error::SOURCE_UNAVAILABLE;
    if (!w.stable()) return w.error;
    if (!p.approved || !p.packets || p.packets>pc::MaxPackets ||
        p.sourcePackets>pc::MaxPackets || p.packets>p.sourcePackets ||
        !p.pulses || p.pulses>pc::MaxPressPulses || (p.issues&pc::READ_FAILED))
      return Error::INVALID_SOURCE;
    w.array(18); pressScalars(w,p); w.array(p.packets);
    uint32_t end=0;
    for (uint16_t j=0;j<p.packets;++j) {
      const auto& expected=p.packet[j];
      const uint16_t n=expected.raw.pulseCount;
      if (!n || n>kDeepAnalyzerMaxPulses || expected.offset!=end || n>p.pulses-end)
        return Error::INVALID_SOURCE;
      if (!w.source.readPacket(w.source.context,i,j,w.work.packet,w.work.pulses,kDeepAnalyzerMaxPulses))
        return Error::SOURCE_UNAVAILABLE;
      if (!w.stable()) return w.error;
      if (!samePacket(expected,w.work.packet)) return Error::INVALID_SOURCE;
      packet(w,w.work.packet,w.work.pulses); end+=n;
      if (w.error!=Error::OK) return w.error;
    }
    if (end!=p.pulses) return Error::INVALID_SOURCE;
    packets+=p.packets; pulses+=p.pulses;
    if (packets>MaxPackets || pulses>MaxPulses) return Error::INVALID_SOURCE;
  }
  if (packets!=w.expected.packets || pulses!=w.expected.pulses) return Error::INVALID_SOURCE;
  if (!w.flush() || !w.stable()) return w.error;
  return Error::OK;
}
}
Result encode(const Source& source, Workspace& work, Sink sink, void* context) {
  Result result;
  if (!source.getInfo || !source.readPress || !source.readPacket || !sink) return result;
  Info info;
  if (!source.getInfo(source.context,info)) { result.error=Error::SOURCE_UNAVAILABLE; return result; }
  if (!info.packets || info.packets>MaxPackets || !info.pulses || info.pulses>MaxPulses) {
    result.error=Error::INVALID_SOURCE; return result;
  }
  Writer measure(source,info,work,nullptr,nullptr,nullptr);
  result.error=payload(measure);
  if (result.error!=Error::OK) return result;
  uint8_t header[HeaderBytes]={};
  std::memcpy(header,Magic,8); little(header+8,1,2); little(header+10,0,2);
  little(header+12,HeaderBytes,4); little(header+16,uint32_t(measure.count),4);
  Sha256 sha; sha.update(header,32);
  Writer hash(source,info,work,nullptr,nullptr,&sha);
  result.error=payload(hash);
  if (result.error!=Error::OK) return result;
  if (measure.count!=hash.count) { result.error=Error::SOURCE_CHANGED; return result; }
  sha.finish(header+32);
  Writer emit(source,info,work,sink,context,&sha);
  sha.reset(); sha.update(header,32);
  if (!emit.stable()) { result.error=emit.error; return result; }
  if (!sink(context,header,sizeof(header))) { result.error=Error::SINK_FAILED; return result; }
  result.error=payload(emit);
  if (result.error!=Error::OK) return result;
  uint8_t emittedDigest[32]; sha.finish(emittedDigest);
  if (emit.count!=hash.count || std::memcmp(header+32,emittedDigest,32)!=0) {
    result.error=Error::SOURCE_CHANGED; return result;
  }
  result.fileBytes=HeaderBytes+emit.count;
  std::memcpy(result.digest,emittedDigest,32);
  return result;
}
bool IncrementalEncoder::stable() {
  Info now;
  if (!source_.getInfo(source_.context,now) || !sameInfo(expected_,now)) {
    fail(Error::SOURCE_CHANGED); return false;
  }
  return true;
}
void IncrementalEncoder::fail(Error e) {
  progress_.active=false; progress_.phase=Phase::DONE;
  progress_.result=Result{}; progress_.result.error=e;
}
void IncrementalEncoder::cancel() {
  if (progress_.active) {
    fail(Error::CANCELLED); progress_.cancelled=true;
  }
}
Error IncrementalEncoder::begin(const Source& s, Workspace& w, Sink k, void* c, Quota q) {
  if (progress_.active) return Error::BUSY;
  progress_=Progress{};
  if (!s.getInfo || !s.readPress || !s.readPacket || !k || !q.bytes || !q.pulses) {
    fail(Error::BAD_ARGUMENT); return Error::BAD_ARGUMENT;
  }
  source_=s; work_=&w; sink_=k; context_=c; quota_=q;
  if (!s.getInfo(s.context,expected_)) { fail(Error::SOURCE_UNAVAILABLE); return progress_.result.error; }
  if (!expected_.packets || expected_.packets>MaxPackets ||
      !expected_.pulses || expected_.pulses>MaxPulses) {
    fail(Error::INVALID_SOURCE); return progress_.result.error;
  }
  std::memset(header_,0,sizeof(header_));
  std::memcpy(header_,Magic,8); little(header_+8,1,2); little(header_+12,HeaderBytes,4);
  progress_.active=true;
  progress_.result.error=Error::OK;
  resetPass(Phase::MEASURE);
  return Error::OK;
}
void IncrementalEncoder::resetPass(Phase phase) {
  progress_.phase=phase; progress_.press=0; progress_.packet=0; progress_.pulse=0;
  count_=0; packets_=0; pulses_=0; end_=0;
  pendingOffset_=pendingSize_=0; cursor_=0;
  sha_.reset(); fingerprint_.reset();
  if (phase!=Phase::MEASURE) {
    cursor_=6;
    pendingSize_=phase==Phase::EMIT?64:32;
    std::memcpy(pending_,header_,pendingSize_);
  }
}
bool IncrementalEncoder::prepare() {
  Writer w(source_,expected_,*work_,nullptr,nullptr,nullptr);
  w.staging=pending_; w.capacity=sizeof(pending_);
  auto& p=work_->press;
  switch (cursor_) {
    case 0: root(w); cursor_=1; break;
    case 1:
      ++progress_.stepPressReads;
      if (!source_.readPress(source_.context,progress_.press,p)) {
        fail(Error::SOURCE_UNAVAILABLE); return false;
      }
      if (!stable()) return false;
      if (!p.approved || !p.packets || p.packets>pc::MaxPackets ||
          p.sourcePackets>pc::MaxPackets || p.packets>p.sourcePackets ||
          !p.pulses || p.pulses>pc::MaxPressPulses || (p.issues&pc::READ_FAILED)) {
        fail(Error::INVALID_SOURCE); return false;
      }
      w.array(18); pressScalars(w,p); w.array(p.packets);
      progress_.packet=0; end_=0; cursor_=2; break;
    case 2: {
      const auto& expected=p.packet[progress_.packet];
      const auto n=expected.raw.pulseCount;
      if (!n || n>kDeepAnalyzerMaxPulses || expected.offset!=end_ ||
          end_>p.pulses || n>p.pulses-end_) {
        fail(Error::INVALID_SOURCE); return false;
      }
      ++progress_.stepPacketReads;
      if (!source_.readPacket(source_.context,progress_.press,progress_.packet,
                             work_->packet,work_->pulses,kDeepAnalyzerMaxPulses)) {
        fail(Error::SOURCE_UNAVAILABLE); return false;
      }
      if (!stable()) return false;
      if (!samePacket(expected,work_->packet)) { fail(Error::INVALID_SOURCE); return false; }
      packetHeader(w,work_->packet); progress_.pulse=0; cursor_=3; break;
    }
    case 3: {
      // RAW is consumed only here, one token at a time, under the pulse quota.
      const int32_t v=work_->pulses[progress_.pulse++];
      ++progress_.stepPulses;
      w.head(v<0?1:0,v<0?uint32_t(-1-v):uint32_t(v));
      if (progress_.pulse==work_->packet.raw.pulseCount) {
        end_+=progress_.pulse;
        if (++progress_.packet==p.packets) cursor_=4;
        else cursor_=2;
      }
      break;
    }
    case 4:
      if (end_!=p.pulses) { fail(Error::INVALID_SOURCE); return false; }
      packets_+=p.packets; pulses_+=p.pulses;
      if (packets_>MaxPackets || pulses_>MaxPulses) { fail(Error::INVALID_SOURCE); return false; }
      cursor_=++progress_.press==pc::RequiredPresses?5:1;
      break;
    case 5: return finishPass();
    default: fail(Error::BAD_ARGUMENT); return false;
  }
  if (w.error!=Error::OK) { fail(w.error); return false; }
  pendingOffset_=0; pendingSize_=w.count;
  return true;
}
bool IncrementalEncoder::finishPass() {
  if (packets_!=expected_.packets || pulses_!=expected_.pulses) {
    fail(Error::INVALID_SOURCE); return false;
  }
  uint8_t digest[32]; fingerprint_.finish(digest);
  if (progress_.phase==Phase::MEASURE) {
    measuredBytes_=count_; std::memcpy(measured_,digest,32);
    little(header_+16,uint32_t(count_),4); resetPass(Phase::HASH);
  } else {
    if (count_!=measuredBytes_ || std::memcmp(measured_,digest,32)) {
      fail(Error::SOURCE_CHANGED); return false;
    }
    sha_.finish(digest);
    if (progress_.phase==Phase::HASH) {
      std::memcpy(header_+32,digest,32); resetPass(Phase::EMIT);
    } else {
      if (std::memcmp(header_+32,digest,32)) { fail(Error::SOURCE_CHANGED); return false; }
      if (progress_.phase==Phase::EMIT) resetPass(Phase::VERIFY);
      else {
        if (!stable()) return false;
        progress_.active=false; progress_.phase=Phase::DONE;
        progress_.result.error=Error::OK;
        progress_.result.fileBytes=HeaderBytes+count_;
        std::memcpy(progress_.result.digest,digest,32);
      }
    }
  }
  return true;
}
Progress IncrementalEncoder::step() {
  progress_.stepPulses=progress_.stepBytes=0;
  progress_.stepPacketReads=progress_.stepPressReads=0;
  if (!progress_.active) return progress_;
  ++progress_.steps;
  if (!stable()) return progress_;
  // At most one bounded CBOR record/token or state transition is prepared.
  // Packet/press callbacks copy into the exclusive caller-owned workspace.
  if (pendingOffset_==pendingSize_) {
    pendingSize_=pendingOffset_=0;
    if (!prepare() || !progress_.active) return progress_;
  }
  const size_t byteLimit=quota_.bytes<128?quota_.bytes:128;
  while (pendingOffset_<pendingSize_) {
    size_t n=pendingSize_-pendingOffset_;
    if (n>byteLimit-progress_.stepBytes) n=byteLimit-progress_.stepBytes;
    const auto* data=pending_+pendingOffset_;
    if (cursor_==6) {
      if (pendingOffset_<32) {
        const size_t h=n<32-pendingOffset_?n:32-pendingOffset_;
        sha_.update(data,h);
      }
    } else {
      if (count_>MaxFileBytes-HeaderBytes-n) { fail(Error::TOO_LARGE); return progress_; }
      count_+=n; fingerprint_.update(data,n);
      if (progress_.phase!=Phase::MEASURE) sha_.update(data,n);
    }
    progress_.stepBytes+=uint16_t(n); progress_.processedBytes+=n;
    if (progress_.phase==Phase::EMIT) {
      if (!sink_(context_,data,n)) { fail(Error::SINK_FAILED); return progress_; }
      progress_.emittedBytes+=n;
    }
    pendingOffset_+=n;
    if (cursor_==6 && pendingOffset_==pendingSize_) cursor_=0;
    // Batch only further pulse tokens from this already owned packet. Never
    // read another source record or cross a pass boundary in this loop.
    if (pendingOffset_==pendingSize_ && cursor_==3 &&
        progress_.stepPulses<quota_.pulses && progress_.stepBytes<byteLimit) {
      if (!prepare()) return progress_;
    } else break;
  }
  if (progress_.active) stable();
  return progress_;
}
Error checkIntegrity(const uint8_t* file, size_t bytes) {
  if (!file) return Error::BAD_ARGUMENT;
  if (bytes<HeaderBytes || bytes>MaxFileBytes) return Error::BAD_HEADER;
  if (std::memcmp(file,Magic,8) || file[8]!=1 || file[9] || file[10] || file[11] ||
      load32(file+12)!=HeaderBytes || load32(file+16)!=bytes-HeaderBytes ||
      load32(file+20) || load32(file+24) || load32(file+28)) return Error::BAD_HEADER;
  Sha256 sha; sha.update(file,32); sha.update(file+HeaderBytes,bytes-HeaderBytes);
  uint8_t digest[32]; sha.finish(digest);
  return std::memcmp(file+32,digest,32)==0?Error::OK:Error::HASH_MISMATCH;
}
}
