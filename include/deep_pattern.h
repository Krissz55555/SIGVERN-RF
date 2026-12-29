#pragma once
#include "deep_analyzer.h"

namespace deep_pattern {
constexpr uint16_t MaxPairs = 120;
constexpr uint8_t MaxSections = 32;
constexpr uint32_t MaxWork = 12000000;
constexpr uint16_t SliceWork = 256;

enum class PairStatus : uint8_t { INCOMPATIBLE, INSUFFICIENT, POOR_ALIGNMENT, UNCERTAIN, ALIGNED };
enum class SectionStatus : uint8_t { INSUFFICIENT, UNRELIABLE, TOO_FRAGMENTED, AVAILABLE };
struct Feature {
  uint16_t baseUs = 0;
  uint16_t modesUs[4] = {};
  uint16_t modeCounts[4] = {};
  uint8_t modeCount = 0;
  uint32_t shortLongRatio1000 = 0;
  uint16_t repeatPeriod = 0;
  uint16_t repeatCount = 0;
  uint8_t repeatAgreement = 0;
  bool timingPeriodOnly = false;
  uint16_t effectiveCount = 0;
};
struct Pair {
  uint8_t a = 0, b = 0;
  PairStatus status = PairStatus::INSUFFICIENT;
  uint8_t score = 0, coverage = 0, polarity = 0, timingAgreement = 0, margin = 0;
  int8_t shift = 0; // positive skips pulses at start of B, negative at start of A
  uint16_t compared = 0;
  bool groupCompatible = false;
};
struct Section { uint16_t begin = 0, end = 0; bool stable = false; }; // [begin,end)
struct Group {
  uint16_t members = 0;
  uint8_t count = 0, representative = 0, minScore = 100;
  SectionStatus sectionStatus = SectionStatus::INSUFFICIENT;
  uint8_t sectionCount = 0;
  Section sections[MaxSections];
};
struct Report {
  uint32_t sessionId = 0, workUnits = 0;
  uint16_t inputCount = 0, processedCount = 0, pairCount = 0;
  uint8_t groupCount = 0;
  bool complete = false, budgetExhausted = false, invalidInput = false;
  DeepAnalyzerMetadata metadata[kDeepAnalyzerMaxSamples] = {};
  Feature features[kDeepAnalyzerMaxSamples];
  Pair pairs[MaxPairs];
  Group groups[kDeepAnalyzerMaxSamples];
};
// Pure bounded state machine. No IO, allocation, RF routing or platform calls.
// Caller owns it in PSRAM. Sample buffers are private analysis copies, never
// pointers into the collector. Every sample is consumed in full.
class Engine {
 public:
  bool begin(uint32_t sessionId, uint16_t count, uint32_t workLimit = MaxWork);
  int16_t* input(uint16_t index) { return index < report_.inputCount ? raw_[index] : nullptr; }
  DeepAnalyzerMetadata& metadata(uint16_t index) { return report_.metadata[index]; }
  bool seal(); // validate copied input before starting CPU work
  void step(uint16_t budget = SliceWork);
  const Report& report() const { return report_; }
  static bool frequenciesCompatible(const DeepAnalyzerMetadata& a, const DeepAnalyzerMetadata& b);
 private:
  enum class Phase : uint8_t { AWAIT_INPUT, HISTOGRAM, MODES, REPEAT, PAIRS, GROUPS, SECTIONS, DONE };
  Report report_;
  int16_t raw_[kDeepAnalyzerMaxSamples][kDeepAnalyzerMaxPulses];
  uint16_t histogram_[2049]; // 16 us bins; handles abs(INT16_MIN)
  Phase phase_ = Phase::AWAIT_INPUT;
  uint32_t workLimit_ = MaxWork;
  uint16_t sample_ = 0, cursor_ = 0, period_ = 1, repeatPosition_ = 0, repeatMatches_ = 0;
  uint16_t bin_ = 0, clusterEnd_ = 0;
  uint32_t clusterCount_ = 0, clusterSum_ = 0;
  uint8_t pairA_ = 0, pairB_ = 1;
  int8_t shift_ = -2, bestShift_ = 0;
  uint16_t comparePosition_ = 0;
  uint32_t scoreSum_ = 0, signs_ = 0, matches_ = 0;
  int bestScore_ = -1, secondScore_ = -1;
  uint8_t bestCoverage_ = 0, bestPolarity_ = 0, bestMatches_ = 0;
  uint16_t bestCompared_ = 0;
  uint8_t groupSample_ = 0, sectionGroup_ = 0;
  uint16_t sectionPosition_ = 0, sectionEnd_ = 0;
  bool sectionInitialized_ = false;
  void nextSample();
  void resetPair();
  void nextPair();
  const Pair& pairFor(uint8_t a, uint8_t b) const;
  uint32_t normalized(uint8_t sample, uint16_t index) const;
  uint8_t closeness(uint8_t a, uint16_t ai, uint8_t b, uint16_t bi) const;
  bool stable(uint8_t a, uint16_t ai, uint8_t b, uint16_t bi) const;
};
const char* pairStatusName(PairStatus status);
const char* sectionStatusName(SectionStatus status);
}
