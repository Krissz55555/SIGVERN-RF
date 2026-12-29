#pragma once
#include "deep_recognition.h"

// 3B-2 is an independent offline policy. 3B-1 API, thresholds and JSON stay frozen.
namespace deep_recognition_fields {
using deep_recognition::Status;
using deep_recognition::Verdict;
enum class SectionKind : uint8_t { STABLE, VARIABLE, UNALIGNED };
struct Section {
  uint16_t begin=0,end=0;
  uint8_t supportMask=0,observedClasses=0;
  SectionKind kind=SectionKind::UNALIGNED;
};
struct Family {
  deep_recognition::Candidate members{};
  Section sections[32]{};
  uint16_t stablePositions=0,variablePositions=0,unalignedPositions=0;
  uint32_t rssiRankSum=0;
  uint16_t meanRssiRankPermille=0;
  uint8_t sectionCount=0,rssiRank=0;
};
struct Run {
  int8_t family=-1;
  uint8_t firstPacket=0,count=0;
};
struct Sequence {
  Run runs[16]{};
  uint8_t count=0,foreignPackets=0;
};
struct SequencePair {
  uint16_t cost=0;
  uint8_t left=0,right=0,matched=0,missingLeft=0,missingRight=0;
  bool knownConflict=false;
};
struct Report {
  Status status=Status::IDLE;
  Verdict structure=Verdict::INSUFFICIENT,sequence=Verdict::INSUFFICIENT;
  uint32_t workUnits=0,workLimit=64000000,reasons=0;
  uint32_t workCategories[5]{}; // pair, family, positions, RSSI, sequence
  Family families[8]{};
  Sequence sequences[5]{};
  SequencePair sequencePairs[10]{};
  int8_t packetFamily[80]{};
  uint8_t rssiRank[80]{}; // 1 strongest; press/radio/<=100kHz-local comparison
  uint8_t familyCount=0,sequencePairCount=0;
  bool completeEvidence=false,sectionsTruncated=false,competing=false;
};
struct Workspace {
  deep_recognition::Workspace legacy{};
  uint16_t dp[17][17]{};
  uint8_t trace[17][17]{};
};
class Engine {
 public:
  Status begin(const deep_evidence_codec::Source&, Workspace&, deep_recognition::Config = deep_recognition::Config{});
  Status step(uint32_t workQuota=256);
  void cancel();
  const Report& report() const {return report_;}
  const deep_recognition::Report& baseReport() const {return legacy_.report();}
 private:
  deep_recognition::Engine legacy_{};
  Report report_{};
  Workspace* w_=nullptr;
  deep_evidence_codec::Source source_{};
  uint8_t phase_=0,a_=0,b_=1,seed_=0,member_=0,check_=0,family_=0,press_=0,packet_=0;
  uint16_t cursor_=0;
  bool compatible_=true;
  deep_recognition::Candidate building_{};
  uint8_t positionMask_=0,positionSupport_=0;
  bool positionAligned_=true;
  uint8_t row_=0,col_=0,left_=0,right_=1;
  void unit();
  void fail(Status,uint32_t);
  bool stable();
};
static_assert(sizeof(Workspace)+sizeof(Engine)<=160*1024,"3B-2 combined caller storage ceiling");
static_assert(sizeof(Report)+sizeof(deep_recognition::Report)<=64*1024,"combined reports ceiling");
// Each record is bounded (<=80 references or <=32 sections); no allocation.
class JsonSerializer {
 public:
  bool begin(const Engine&,deep_recognition::Sink,void*);
  bool step(uint16_t recordQuota=1);
  bool done() const {return !active_;}
  bool ok() const {return ok_;}
  void cancel() {active_=ok_=false;}
 private:
  const Engine* engine_=nullptr;
  deep_recognition::Sink sink_=nullptr;
  void* context_=nullptr;
  uint8_t stage_=0,index_=0;
  bool active_=false,ok_=false;
};
bool json(const Engine&,deep_recognition::Sink,void*);
}
