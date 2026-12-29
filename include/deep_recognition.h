#pragma once
#include "deep_evidence_codec.h"

// Offline, single-owner C++11 core. Source must revoke its Info before mutation.
// Source, Workspace and Engine must outlive the run. No hardware/runtime hooks.
namespace deep_recognition {
enum class Status : uint8_t { IDLE, RUNNING, COMPLETE, INVALID_INPUT, SOURCE_CHANGED, BUDGET_EXHAUSTED, CANCELLED };
enum class Verdict : uint8_t { INSUFFICIENT, CONFLICTING, CONSISTENT_STRUCTURE };
enum Reason : uint32_t {
  V2_OWNED=1, AMBIGUOUS_BRANCH=2, INVALID_FRAME=4, PARTIAL_FRAME=8,
  QUALITY_FLAGS=16, BAD_TIMING=32, BAD_METADATA=64, PRESS_UNFIT=128,
  TOO_SHORT=256, POOR_MODES=512, NO_FIVE_PRESS_FAMILY=1024,
  COMPETING_FAMILIES=2048, SOURCE_FAULT=4096, WORK_LIMIT=8192,
  CANDIDATE_CAP=16384, DUPLICATE_ORIGIN=32768, NO_COMPATIBLE_PAIR=65536
};
struct Config {
  uint32_t workLimit = 64000000;
  uint16_t periodLimit = 1024;
  bool synthetic = false; // otherwise caller must supply a successfully decoded v1 Source
};
struct PacketReport {
  uint32_t reasons=0, frequencyKHz=0, durationUs=0, qualityFlags=0;
  int16_t rssiTenths=0;
  uint16_t pulses=0, period=0, repeatCount=1, tail=0, coveragePermille=0;
  uint16_t modes[2][4]{}; // signed polarity index: 0 negative, 1 positive; microseconds
  uint16_t modeCounts[2][4]{};
  uint16_t compatiblePairs=0, bestPairScore=0;
  uint8_t press=0, packet=0, radio=0, decision=0;
  bool baseValid=false, complete=false, eligible=false, ambiguousPeriod=false;
};
struct Candidate {
  uint64_t memberMask[2]{};
  uint8_t members[80]{}, count=0, supportMask=0;
  uint16_t minimumScore=1000;
  bool variable=false;
};
struct Report {
  Status status=Status::IDLE;
  Verdict verdict=Verdict::INSUFFICIENT;
  deep_evidence_codec::Info evidence{};
  uint32_t workUnits=0, workLimit=0, reasons=0, totalPulses=0;
  // SOURCE, HISTOGRAM, PULSE, PERIOD, ALIGNMENT, FAMILY, FINALIZE.
  uint32_t workByCategory[7]{};
  uint16_t packetCount=0, eligiblePackets=0, pairCount=0;
  uint16_t periodLimit=1024;
  uint8_t fitPressMask=0, candidateCount=0;
  bool synthetic=false, searchTruncated=false;
  uint32_t pressReasons[5]{};
  PacketReport packets[80]{};
  Candidate candidates[8]{};
};
struct Workspace {
  press_capture::Press presses[5]{};
  press_capture::Packet packet{};
  int16_t raw[2048]{}; // one callback copy; never retained from Source
  int16_t classes[40960]{}; // full signed 16 us quantization, no sample truncation
  uint32_t offsets[80]{};
  uint16_t histogram[2][2049]{};
  uint16_t scores[80][80]{};
  uint16_t mismatch[80][80]{};
};
class Engine {
 public:
  Status begin(const deep_evidence_codec::Source&, Workspace&, Config = Config{});
  Status step(uint32_t workQuota=256);
  void cancel();
  const Report& report() const { return report_; }
 private:
  deep_evidence_codec::Source source_{};
  Workspace* w_=nullptr;
  Config config_{};
  Report report_{};
  uint8_t phase_=0, press_=0, packet_=0, a_=0, b_=0, seed_=0, member_=0;
  uint16_t cursor_=0, period_=0, bestPeriod_=0, modeCursor_=0;
  uint32_t pulseBase_=0, sum_=0, zeros_=0, alternating_=0, covered_=0;
  int shift_=-2;
  uint16_t compared_=0, matched_=0, polarity_=0, bestScore_=0, secondScore_=0, bestMismatch_=0;
  Candidate building_{};
  uint8_t check_=0;
  bool compatible_=true;
  uint16_t pendingScore_=1000;
  bool pendingVariable_=false;
  bool stable();
  void fail(Status, uint32_t);
  void unit();
};
static_assert(sizeof(Workspace)+sizeof(Engine) <= 160*1024, "3B caller memory ceiling");
static_assert(sizeof(Report)<=64*1024, "3B report ceiling");
const char* statusName(Status);
const char* verdictName(Verdict);
// Bounded streaming serializer; each sink call <= 512 bytes. No allocation.
// Only COMPLETE reports may be interpreted as finished analysis.
using Sink = bool (*)(void*, const char*, size_t);
// A serializer work unit emits one bounded header, packet, candidate or footer
// record. At most 84 sink calls per record, each <=511 bytes; no full JSON slab.
// Report must remain immutable until done/cancel. Sink failure is terminal.
class JsonSerializer {
 public:
  bool begin(const Report&, Sink, void*);
  bool step(uint16_t recordQuota=1); // false on failure, true otherwise
  void cancel() { active_=false; ok_=false; }
  bool done() const { return !active_; }
  bool ok() const { return ok_; }
 private:
  const Report* report_=nullptr;
  Sink sink_=nullptr;
  void* context_=nullptr;
  uint16_t index_=0;
  uint8_t section_=0;
  bool active_=false, ok_=false;
};
bool json(const Report&, Sink, void*);
}
