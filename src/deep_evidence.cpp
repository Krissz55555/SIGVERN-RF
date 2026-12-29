#include "deep_evidence.h"
#include "deep_export_runtime.h"
#include "deep_analyzer_platform.h"
#include "deep_evidence_sha256.h"
#include <cstring>
#include <new>

namespace deep_evidence {
namespace {
namespace pc = press_capture;
namespace platform = deep_analyzer_platform;
struct Container {
  pc::Press press[pc::RequiredPresses];
  uint32_t base[pc::RequiredPresses];
};
static_assert(sizeof(Container) + pc::RequiredPresses*pc::MaxPressPulses*sizeof(int16_t)
              <= 100*1024, "Evidence PSRAM ceiling");
Container* data = nullptr;
int16_t* raw = nullptr;
Status current;
EvidenceKey attempted;
bool haveAttempt = false;
uint8_t pressIndex = 0;
uint16_t packetIndex = 0;
uint32_t total = 0;
Sha256 hash;
// Canonical internal digest v1: little-endian scalars, no C++ padding/tokens.
void number(uint32_t value, unsigned bytes=4) {
  uint8_t b[4]; for(unsigned i=0;i<bytes;++i) b[i]=uint8_t(value>>(8*i));
  hash.update(b,bytes);
}
void floating(float value) {
  static_assert(sizeof(float)==4,"IEEE binary32 required");
  uint32_t bits; std::memcpy(&bits,&value,4); number(bits);
}
void hashPress(const pc::Press& p) {
  number(p.collectorSession);number(p.attempt);number(p.armedAtMs);number(p.closedAtMs);
  number(p.issues);number(p.skippedInvalid);number(p.skippedIncomplete);number(p.skippedKnown);
  number(p.busyDrops);number(p.packets,2);number(p.pulses,2);number(p.sourcePackets,2);
  number(p.retainedInvalid);number(p.retainedIncomplete);number(p.unsafeDetails);number(p.storageLostPackets);
  number(p.approved,1);
}
void hashPacket(const pc::Packet& p, const int16_t* pulses) {
  const auto& m=p.raw;
  number(p.offset,2);number(p.finalizedDeltaMs);number(m.capturedAtMs);number(m.durationUs);
  floating(m.frequencyMHz);floating(m.rssiDbm);number(m.pulseCount,2);number(m.radioId,1);
  number(static_cast<uint32_t>(m.decision),1);number(m.baseValid,1);number(m.complete,1);
  hash.update(m.rejectionReason,sizeof(m.rejectionReason));
  hash.update(m.finalizeReason,sizeof(m.finalizeReason));number(m.qualityFlags);
  for(uint16_t i=0;i<m.pulseCount;++i) number(static_cast<uint16_t>(pulses[i]),2);
}
void release() {
  if (data) { data->~Container(); platform::release(data); data = nullptr; }
  platform::release(raw); raw = nullptr;
  current.allocatedBytes = 0;
}
void fail(State state) {
  release(); current.state = state; std::memset(current.contentHash,0,sizeof(current.contentHash));
}
bool valid() {
  EvidenceKey key;
  if (!pc::evidenceKey(key) || key != current.key) {
    fail(State::STALE); return false;
  }
  return true;
}
}
bool operator==(const EvidenceKey& a, const EvidenceKey& b) {
  return a.bootId == b.bootId && a.session == b.session && a.revision == b.revision;
}
void invalidate() {
#if SIGVERN_EXPORT_RUNTIME_ENABLE
  // No live snapshot exists in IDLE/already STALE. Repeated idle polling must
  // not revoke discovery replies before a slower diagnostics caller takes them.
  if (current.state != State::IDLE && current.state != State::STALE)
    deep_export_runtime::snapshotInvalidated();
#endif
  // A source refresh can call this inside readPacket(). Revoke immediately,
  // but defer freeing the destination until the short owner step returns.
  if (current.state != State::IDLE) current.state = State::STALE;
  std::memset(current.contentHash,0,sizeof(current.contentHash));
}
Status status() {
  if (current.state == State::READY || current.state == State::COPYING) valid();
  if (current.state == State::STALE) release();
  return current;
}
void loop() {
  EvidenceKey key;
  if (!pc::evidenceKey(key)) { invalidate(); release(); return; }
  if (current.state != State::COPYING) {
    if (haveAttempt && attempted == key) return;
    invalidate(); release(); attempted = key; haveAttempt = true;
    current = Status{}; current.key = key;
    void* memory = platform::allocate(sizeof(Container));
    if (!memory) { fail(State::NO_MEMORY); return; }
    data = new(memory) Container{};
    current.allocatedBytes = sizeof(Container); current.state = State::COPYING;
    pressIndex = 0; packetIndex = 0; total = 0;
    hash.reset(); const char domain[]="SIGVERN-B0.1-evidence-v1"; hash.update(domain,sizeof(domain));
    valid();
    return;
  }
  if (!valid()) return;
  // Planning is sliced too: one press descriptor per call. No RAW scratch slab.
  if (!raw) {
    if (pressIndex < pc::RequiredPresses) {
      pc::Press& p = data->press[pressIndex];
      if (!pc::readPress(pressIndex, p) || !p.approved || !pc::approvable(p) ||
          p.pulses > pc::RequiredPresses*pc::MaxPressPulses-total) {
        fail(State::INVALID); return;
      }
      data->base[pressIndex++] = total; total += p.pulses;
      hashPress(p);
      valid(); return;
    }
    if (!total || total > pc::RequiredPresses*pc::MaxPressPulses ||
        total > SIZE_MAX/sizeof(int16_t)) { fail(State::INVALID); return; }
    raw = static_cast<int16_t*>(platform::allocate(size_t(total)*sizeof(int16_t)));
    if (!raw) { fail(State::NO_MEMORY); return; }
    current.allocatedBytes += size_t(total)*sizeof(int16_t);
    pressIndex = 0; valid(); return;
  }
  const auto& p = data->press[pressIndex];
  const auto& expected = p.packet[packetIndex];
  const uint32_t offset = data->base[pressIndex] + expected.offset;
  if (offset > total || expected.raw.pulseCount > total-offset) { fail(State::INVALID); return; }
  pc::Packet copied;
  if (!pc::readPacket(key.session, pressIndex, packetIndex, copied,
                      raw+offset, expected.raw.pulseCount)) { fail(State::INVALID); return; }
  if (!valid()) return;
  // Source metadata is owned by the same Core 0 task for the whole step.
  data->press[pressIndex].packet[packetIndex] = copied;
  hashPacket(copied,raw+offset);
  current.pulses += copied.raw.pulseCount; ++current.copiedPackets;
  if (++packetIndex == p.packets) { packetIndex = 0; ++pressIndex; }
  if (pressIndex == pc::RequiredPresses) {
    if (current.pulses != total) { fail(State::INVALID); return; }
    hash.finish(current.contentHash);
    if (valid()) current.state = State::READY;
  }
}
bool readPress(const EvidenceKey& key, uint8_t index, pc::Press& out) {
  if (status().state != State::READY || key != current.key || index >= pc::RequiredPresses) return false;
  out = data->press[index]; return true;
}
bool readPacket(const EvidenceKey& key, uint8_t press, uint16_t packet,
                pc::Packet& metadata, int16_t* pulses, size_t capacity) {
  if (status().state != State::READY || key != current.key || !pulses ||
      press >= pc::RequiredPresses || packet >= data->press[press].packets) return false;
  const auto& p = data->press[press].packet[packet];
  if (capacity < p.raw.pulseCount) return false;
  metadata = p;
  std::memcpy(pulses, raw+data->base[press]+p.offset, size_t(p.raw.pulseCount)*sizeof(int16_t));
  return true;
}
}
