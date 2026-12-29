#pragma once
#include "deep_evidence.h"
#include "deep_evidence_sha256.h"

// SGR-EVIDENCE v1. No heap, RF, filesystem, HTTP or platform dependencies.
namespace deep_evidence_codec {
constexpr size_t HeaderBytes = 64;
constexpr size_t MaxFileBytes = 192 * 1024;
constexpr uint32_t MaxPulses = 40960;
constexpr uint32_t MaxPackets = 80;

struct Info {
  deep_evidence::EvidenceKey key{};
  uint8_t contentHash[32] = {};
  uint32_t packets = 0, pulses = 0;
};
// Callbacks copy into caller-owned storage. Source must stay immutable for the
// entire synchronous call. getInfo fails when revoked/unavailable. No reentry.
struct Source {
  void* context = nullptr;
  bool (*getInfo)(void*, Info&) = nullptr;
  bool (*readPress)(void*, uint8_t, press_capture::Press&) = nullptr;
  bool (*readPacket)(void*, uint8_t, uint16_t, press_capture::Packet&, int16_t*, size_t) = nullptr;
};
using Sink = bool (*)(void*, const uint8_t*, size_t);
struct Workspace {
  press_capture::Press press{};
  press_capture::Packet packet{};
  int16_t pulses[kDeepAnalyzerMaxPulses];
  uint8_t chunk[128];
};
static_assert(sizeof(Workspace) <= 6 * 1024, "Codec caller workspace ceiling");

enum class Error : uint8_t {
  OK, BAD_ARGUMENT, SOURCE_UNAVAILABLE, INVALID_SOURCE, TOO_LARGE,
  SINK_FAILED, SOURCE_CHANGED, BAD_HEADER, HASH_MISMATCH, CANCELLED, BUSY
};
struct Result {
  Error error = Error::BAD_ARGUMENT;
  size_t fileBytes = 0; // valid only on OK; sink can contain partial data otherwise
  uint8_t digest[32] = {};
};
// Three bounded source passes: measure, hash, emit+rehash. Publish/rename the
// sink artifact ONLY on OK; discard all bytes on any failure. No runtime hook.
Result encode(const Source&, Workspace&, Sink, void* sinkContext);
// Framing + SHA only; deliberately does NOT validate/decode CBOR (B0.2b).
Error checkIntegrity(const uint8_t* file, size_t bytes);
// Same Core 0 owner contract as B0.1; not called automatically or by HTTP.
Result encodeSnapshot(Workspace&, Sink, void* sinkContext);
// Caller-owned adapter context: initialize once, keep alive through DONE/cancel.
// source() pins the current key; invoking it again during an operation is forbidden.
struct SnapshotSource {
  deep_evidence::EvidenceKey key{};
  Source source();
};

enum class Phase : uint8_t { IDLE, MEASURE, HASH, EMIT, VERIFY, DONE };
struct Quota {
  uint16_t pulses = 32;
  uint16_t bytes = 128;
};
struct Progress {
  Phase phase = Phase::IDLE;
  uint8_t press = 0;
  uint16_t packet = 0, pulse = 0;
  size_t processedBytes = 0, emittedBytes = 0;
  uint32_t steps = 0;
  uint16_t stepPulses = 0, stepBytes = 0;
  uint8_t stepPacketReads = 0, stepPressReads = 0;
  bool active = false, cancelled = false;
  Result result{};
};
// Single owner, no allocation, no reentry. Source/context, sink/context and
// exclusive Workspace must outlive the operation. No borrowed RAW pointers.
// Source must revoke/change Info.key.revision BEFORE any content mutation.
// Failed/cancelled output (including a complete-looking header) MUST be discarded.
class IncrementalEncoder {
 public:
  Error begin(const Source&, Workspace&, Sink, void*, Quota = Quota{});
  Progress step();
  Progress status() const { return progress_; }
  void cancel();
 private:
  Source source_{};
  Workspace* work_ = nullptr;
  Sink sink_ = nullptr;
  void* context_ = nullptr;
  Quota quota_{};
  Info expected_{};
  Progress progress_{};
  deep_evidence::Sha256 sha_, fingerprint_;
  uint8_t header_[64]{}, measured_[32]{}, pending_[512]{};
  size_t pendingSize_ = 0, pendingOffset_ = 0, count_ = 0, measuredBytes_ = 0;
  uint32_t packets_ = 0, pulses_ = 0, end_ = 0;
  uint8_t cursor_ = 0;
  bool stable();
  void fail(Error);
  void resetPass(Phase);
  bool prepare();
  bool finishPass();
};
static_assert(sizeof(IncrementalEncoder) <= 1280, "Incremental continuation ceiling");
}
