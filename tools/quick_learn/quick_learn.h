#pragma once
#include "raw_match.h"
#include <cstdint>
#include <vector>
#include <string>
namespace quick_learn {
enum class Owner { UNKNOWN, KNOWN, AMBIGUOUS };
enum class Verdict { RAW_CANDIDATE, DEEP_RECOMMENDED, CAPTURE_RETRY, INCONCLUSIVE, KNOWN_PROTOCOL };
enum class State { IDLE, READY1, ARM1, REVIEW1, READY2, ARM2, REVIEW2, COMPLETE, CANCELLED };
struct Capture {
  std::vector<int16_t> raw;
  uint32_t frequencyHz=0, qualityFlags=0;
  uint8_t radio=0;
  bool valid=false, complete=false;
  Owner owner=Owner::UNKNOWN;
  uint64_t finalizedMs=0;
  std::string rejection, finalizeReason;
};
struct Assessment {
  Verdict verdict=Verdict::INCONCLUSIVE;
  SigvernRawMatch::PreparedPattern prepared[2];
  SigvernRawMatch::MatchResult matcher;
  uint16_t changedPulses=0;
  bool contentComparable=false;
  bool deepRecommended=false;
  std::string reason="TWO_PRESSES_REQUIRED";
};
// Pure diagnostic operation. No fixed/rolling/identity/replay conclusion.
Assessment assess(const Capture&, const Capture&);
const char* name(Verdict);
const char* name(State);
struct Press {
  uint64_t armedMs=0, closedMs=0;
  bool timedOut=false, approved=false, overflow=false;
  uint32_t droppedPackets=0;
  std::vector<Capture> packets;
};
// Host shadow API only. Caller supplies monotonic time and explicitly attests
// release/separate press at each ARM. Never calls RadioManager or any TX API.
class Session {
 public:
  bool start(uint64_t now, uint32_t timeoutMs=10000);
  bool arm(uint64_t now, bool separatePressAttested);
  bool observe(const Capture&, uint64_t now);
  bool finish(uint64_t now);
  bool approve(uint64_t now);
  bool tick(uint64_t now);
  bool cancel(uint64_t now);
  State state() const { return state_; }
  const Press& press(unsigned i) const { return presses_.at(i); }
  const Assessment& result() const { return result_; }
  std::string json() const;
 private:
  bool clock(uint64_t now);
  bool armed() const;
  unsigned index() const;
  State state_=State::IDLE;
  uint64_t lastMs_=0;
  uint32_t timeoutMs_=10000;
  std::vector<Press> presses_=std::vector<Press>(2);
  Assessment result_;
};
}

