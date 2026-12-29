#pragma once
#include "deep_evidence_codec.h"

namespace deep_evidence_decoder {
enum class Error : uint8_t {
  OK, BAD_ARGUMENT, BAD_HEADER, HASH_MISMATCH, BAD_CBOR,
  INVALID_EVIDENCE, CONTENT_HASH_MISMATCH
};
// Caller-owned bounded storage. Keep off small task stacks. No allocation, IO or
// runtime publication. Input must be immutable, disjoint from output, throughout
// decode. A failed decode revokes any previously decoded value. No concurrent
// access to the same object; independent instances have no shared state.
class Evidence {
 public:
  bool valid() const { return valid_; }
  deep_evidence_codec::Source source(); // callbacks fail unless fully accepted
 private:
  bool valid_ = false;
  deep_evidence_codec::Info info_{};
  press_capture::Press press_[press_capture::RequiredPresses]{};
  int16_t raw_[deep_evidence_codec::MaxPulses]{};
  uint32_t base_[press_capture::RequiredPresses]{};
  static bool info(void*, deep_evidence_codec::Info&);
  static bool press(void*, uint8_t, press_capture::Press&);
  static bool packet(void*, uint8_t, uint16_t, press_capture::Packet&, int16_t*, size_t);
  friend Error decode(const uint8_t*, size_t, Evidence&);
};
static_assert(sizeof(Evidence) <= 100 * 1024, "Decoder owned memory ceiling");
Error decode(const uint8_t* file, size_t bytes, Evidence& out);
}
