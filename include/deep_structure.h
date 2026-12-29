#pragma once
#include <stdint.h>
#include <stddef.h>

// Pure, incremental 3B-2.1 timing/contiguous-motif engine. No device IO.
namespace deep_structure {
constexpr uint16_t MaxPackets=80, MaxPacketPulses=2048;
constexpr uint32_t MaxPulses=40960, MaxWork=24000000;
constexpr uint8_t MaxClusters=32, MaxMotifs=8;
constexpr uint16_t MaxOccurrences=80, MinMotif=32;
constexpr uint8_t Unassigned=255;
enum class State:uint8_t { LOADING, RUNNING, COMPLETE, INCOMPLETE };
struct Packet {
  uint32_t offset=0, duration=0;
  uint16_t count=0;
  uint8_t press=0, index=0, radio=0, decision=0;
  bool baseValid=false, complete=false;
  uint32_t flags=0;
  float frequency=0,rssi=0;
  char rejection[40]{},finalize[24]{};
};
struct Cluster {
  uint32_t sum=0; uint16_t seeds=0, first=0,last=0;
  uint32_t support=0, observedSum=0;
  uint16_t minimum=65535,maximum=0;
  uint8_t pressMask=0; int8_t sign=0; bool gap=false;
};
struct Occurrence { uint16_t packet=0,begin=0,end=0; };
struct LocalRepeat { uint16_t packet=0,left=0,right=0,length=0; };
struct Motif {
  uint16_t length=0, count=0, distinct=0, triples=0;
  uint32_t comparisons=0,deviations=0;
  bool qualified=false;
  uint8_t labels[MaxPacketPulses]{};
  uint8_t variable[MaxPacketPulses]{};
  Occurrence occurrences[MaxOccurrences];
};
// Caller allocates this bounded object in PSRAM; no internal allocation.
struct Engine {
  State state=State::LOADING; const char* error="";
  uint32_t total=0,work=0; uint16_t packets=0;
  uint8_t clusters=0,motifs=0; bool polarityEligible=true,assignmentEligible=true;
  bool pressApproved[5]{}, strictPress[5]{};
  uint16_t shortestPressPacket=65535;
  int16_t raw[MaxPulses]{};
  uint8_t labels[MaxPulses]{},covered[MaxPulses]{};
  Packet packet[MaxPackets]; Cluster cluster[MaxClusters]; Motif motif[MaxMotifs];
  LocalRepeat repeated[MaxOccurrences];uint16_t repeats=0;
  uint16_t sectionBegin[MaxPacketPulses+1]{},sectionEnd[MaxPacketPulses+1]{},sections=0;
  // Cooperative state. Histogram indexed by sign/gap and quantized width.
  uint16_t histogram[4][2049]{};
  uint16_t support[MaxPacketPulses]{},bestRow[MaxPacketPulses]{};
  uint16_t rows[2][MaxPacketPulses+1]{};
  uint8_t tripleSeen[4096]{}; uint32_t classSeen=0; uint16_t bad=0;
  uint32_t pos=0; uint16_t pi=0,local=0,i=0,j=0,k=0;
  uint16_t seed=0,target=0,groupStart=0,bin=1,best=0;
  uint16_t occurrence=0,left=0,right=1;
  uint8_t phase=0,group=0,pass=0,mi=0;
  bool groupOpen=false;
  void fail(const char* reason);
  bool add(const Packet& metadata,const int16_t* data);
  bool begin();
  void step(uint32_t operations); // at most operations elementary iterations
  const char* verdict() const;
  bool strictSupported() const;
};
const char* stateName(State state);
}
