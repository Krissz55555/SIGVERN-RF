#pragma once
#include "press_capture.h"

// Core 0 owner only. No borrowed pointers or RF actions. One packet per loop.
namespace deep_evidence {
struct EvidenceKey {
  uint64_t bootId = 0;
  uint32_t session = 0;
  uint64_t revision = 0;
};
bool operator==(const EvidenceKey& a, const EvidenceKey& b);
inline bool operator!=(const EvidenceKey& a, const EvidenceKey& b) { return !(a == b); }
enum class State : uint8_t { IDLE, COPYING, READY, STALE, INVALID, NO_MEMORY };
struct Status {
  State state = State::IDLE;
  EvidenceKey key{};
  size_t allocatedBytes = 0;
  uint32_t pulses = 0, copiedPackets = 0;
  uint8_t contentHash[32] = {}; // SHA-256; valid only in READY
};
// Auto-start exactly once per eligible evidence revision; no export API.
void loop();
Status status();
bool readPress(const EvidenceKey& key, uint8_t index, press_capture::Press& out);
bool readPacket(const EvidenceKey& key, uint8_t press, uint16_t packet,
                press_capture::Packet& metadata, int16_t* pulses, size_t capacity);
// Internal lifecycle hook, called before source mutation/free.
void invalidate();
}
