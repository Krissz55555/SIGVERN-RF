#pragma once
#include <stddef.h>
#include <stdint.h>

// Pure query engine. Profiles are trained off-device; no RF, storage or action APIs.
namespace learned_shadow {
constexpr unsigned MaxRaw=2048,MaxClasses=16,MaxFrames=128,MaxCandidates=64;
constexpr unsigned MaxProfiles=8,MaxModes=64,MaxTemplates=64,MaxSymbols=16384;
constexpr uint32_t MaxComparisons=2000000,MaxWork=4000000;
enum class Decision:uint8_t { MATCH, AMBIGUOUS, UNKNOWN, INSUFFICIENT_EVIDENCE };
enum class Failure:uint8_t { NONE, MODEL, LIMIT, INPUT_INVALID };
struct Mode { double minimumMean,maximumMean; int8_t polarity; };
struct Profile { uint8_t independentPresses; };
struct Symbol { uint8_t first,second; };
struct Template {
  uint16_t length,begin,end,offset;
  uint8_t profile,phase;int8_t polarity;bool rightAnchor;
  uint8_t contrastCount,provenMask;
};
struct Library {
  const Mode* modes;const Profile* profiles;const Template* templates;const Symbol* symbols;
  uint8_t modeCount,profileCount,templateCount;uint16_t symbolCount;
};
struct Result {
  Decision decision=Decision::INSUFFICIENT_EVIDENCE;uint8_t matched=255,profiles=0,candidates=0;Failure failure=Failure::NONE;
  Decision profile[MaxProfiles];uint32_t work=0,comparisons=0;
};
class Engine {
 public:
  void begin(const Library&); // scalar setup; model validation is cooperative
  void step(unsigned operations);
  bool ready() const;bool complete() const;
  bool packet(uint16_t count);
  bool append(const int16_t*,unsigned count); // <=32 original pulses; no repair
  bool finishPacket();bool finishPress();
  void fail(Failure);
  const Result& result() const { return output; }
 private:
  enum Phase:uint8_t { INIT,MODES,TEMPLATES,SYMBOLS,READY,RECEIVE,ORDER,MERGE,
    CLASSES,MAP,BOUNDARIES,FRAMES,ALPHABET,SELECT,COMPARE,AGGREGATE,DECIDE,DONE };
  struct Class {uint32_t sum;uint16_t count,minimum;int8_t polarity;uint8_t mapped;};
  Library library;Result output;Phase state;
  int16_t raw[MaxRaw];uint16_t order[2][MaxRaw];uint8_t token[MaxRaw],boundary[MaxRaw+1];
  Class classes[MaxClasses];uint16_t alphabet[8];
  uint8_t flags[MaxTemplates],profileStates[MaxProfiles],shared[MaxProfiles];
  uint16_t count,received,index,width,left,middle,end,li,ri,dest,median;
  uint16_t cursor,previous,frameBegin,frameEnd,pairIndex,pairs,symbolIndex;
  uint16_t known,missing,differences,frames;
  uint8_t source,classCount,current,polarityPass,mapIndex,mapMatches,mapChoice;
  uint8_t pairPhase,alphabetCount,templateIndex,aggregateIndex,matches,weak;
  bool invalidPacket;
  uint32_t magnitude(uint16_t i) const;
  void unit();void nextPhase();bool distinctive(const Template&) const;
};
const char* decisionName(Decision);
}
