#include "press_capture.h"
#include "deep_evidence.h"
#include "deep_analyzer_platform.h"
#include "deep_discovery.h"
#include <cmath>
#include <cstring>
#include <new>

namespace press_capture {
namespace {
namespace platform = deep_analyzer_platform;
struct Store {
  Press press[RequiredPresses];
  Press archived[MaxArchivedAttempts];
  uint8_t pool[RequiredPresses] = {0,1,2,3,4};
  uint8_t archivedPool[MaxArchivedAttempts]{};
  int16_t pulses[RequiredPresses + MaxArchivedAttempts][MaxPressPulses];
  int16_t copy[kDeepAnalyzerMaxPulses];
};
static_assert(sizeof(Store) <= 200*1024, "PressCapture including retry history PSRAM hard limit");
Store* store = nullptr;
Summary status;
uint32_t nextSession = 0, expectedGeneration = 0, busyBaseline = 0;
uint64_t evidenceRevision = 0;
bool ownsCollector = false;
uint16_t copyIndex = 0;
void transition(State s) {
  deep_evidence::invalidate();
  status.state = s; ++status.revision;
  if (evidenceRevision != UINT64_MAX) ++evidenceRevision;
}
void refresh() {
  if (ownsCollector && deepAnalyzerGeneration() != expectedGeneration && status.state != State::STALE)
    transition(State::STALE);
}
void freeStore() {
  deep_evidence::invalidate();
  if (store) { store->~Store(); platform::release(store); store = nullptr; }
  status.allocatedBytes = 0;
}
void close(const DeepAnalyzerDiagnostics& d, bool explicitFinish) {
  Press& p = store->press[status.approved];
  p.closedAtMs = platform::nowMs();
  p.sourcePackets = d.sampleCount;
  p.retainedInvalid = d.retainedInvalid; p.retainedIncomplete = d.retainedIncomplete;
  p.unsafeDetails = d.unsafeDetails; p.storageLostPackets = d.storageLostPackets;
  p.skippedInvalid = d.skippedInvalid; p.skippedIncomplete = d.skippedIncomplete;
  p.skippedKnown = d.skippedKnown; p.busyDrops = d.busyDrops - busyBaseline;
  if (!d.sampleCount) p.issues |= EMPTY;
  // FULL cannot prove that the final packet was the physical end of the press.
  if (d.state == DeepAnalyzerState::FULL) p.issues |= CAPACITY;
  if (d.state == DeepAnalyzerState::EXPIRED) p.issues |= TIMED_OUT;
  if (!explicitFinish && d.state == DeepAnalyzerState::STOPPED) p.issues |= EXTERNAL_STOP;
  if (d.skippedInvalid || d.retainedInvalid) p.issues |= INVALID;
  if (d.skippedIncomplete || d.retainedIncomplete) p.issues |= INCOMPLETE;
  if (d.skippedKnown) p.issues |= KNOWN_SEEN;
  if (p.busyDrops) p.issues |= BUSY_DROP;
  copyIndex = 0;
  transition(p.sourcePackets ? State::COPYING : State::REVIEW);
}
}
bool approvable(const Press& p) {
  if (!p.packets || p.packets > MaxPackets || p.pulses > MaxPressPulses ||
      p.packets > p.sourcePackets || (p.issues & READ_FAILED)) return false;
  uint32_t end = 0;
  for (uint16_t i = 0; i < p.packets; ++i) {
    const auto& packet = p.packet[i];
    if (!packet.raw.pulseCount || packet.raw.pulseCount > kDeepAnalyzerMaxPulses ||
        packet.offset != end) return false;
    end += packet.raw.pulseCount;
  }
  return end == p.pulses;
}
bool qualified(const Press& p) {
  if (!p.approved || !approvable(p) || p.issues || p.storageLostPackets || p.unsafeDetails)
    return false;
  for (uint16_t i=0;i<p.packets;++i) {
    const auto& m=p.packet[i].raw;
    if (!m.baseValid || !m.complete || m.qualityFlags ||
        m.decision != ProtocolEngineDecisionState::UNKNOWN) return false;
  }
  return true;
}
bool qualifiedSession() {
  refresh();
  if (!store || status.state != State::COMPLETE || status.approved != RequiredPresses) return false;
  for (uint8_t i=0;i<RequiredPresses;++i) if (!qualified(store->press[i])) return false;
  return true;
}
Summary summary() { refresh(); return status; }
Result command(Command c, uint32_t session, uint32_t revision) {
  refresh();
  if (session != status.session || revision != status.revision) return Result::BAD_TOKEN;
  if (c == Command::CANCEL) {
    if (ownsCollector) deepAnalyzerClearSession(expectedGeneration);
    ownsCollector = false;
    freeStore(); status.approved = 0; status.archived = 0; status.collectorSession = 0;
    transition(State::CANCELLED); return Result::OK;
  }
  if (c == Command::START) {
    if (status.state != State::INACTIVE && status.state != State::CANCELLED) return Result::BAD_STATE;
    const auto d = deepAnalyzerGetDiagnostics();
    if (!d.available) return Result::UNAVAILABLE;
    if (d.state == DeepAnalyzerState::COLLECTING) return Result::COLLECTOR_BUSY;
    void* memory = platform::allocate(sizeof(Store));
    if (!memory) return Result::NO_MEMORY;
    store = new(memory) Store;
    // RAW arrays deliberately uninitialized until packet copies; metadata is initialized.
    status = Summary{};
    if (++nextSession == 0) ++nextSession;
    status.session = nextSession; status.allocatedBytes = sizeof(Store);
    transition(State::AWAIT_PRESS); return Result::OK;
  }
  if (!store || status.state == State::STALE) return Result::BAD_STATE;
  if (c == Command::ARM) {
    if (status.state != State::AWAIT_PRESS || status.approved >= RequiredPresses) return Result::BAD_STATE;
    const auto d = deepAnalyzerGetDiagnostics();
    if (!d.available) return Result::UNAVAILABLE;
    if (d.state == DeepAnalyzerState::COLLECTING) return Result::COLLECTOR_BUSY;
    uint32_t generation = 0;
    busyBaseline = d.busyDrops;
    if (!deepAnalyzerStartSession(d.sessionId, CaptureWindowMs, generation, true))
      return deepAnalyzerGetDiagnostics().state == DeepAnalyzerState::NO_MEMORY ? Result::NO_MEMORY : Result::COLLECTOR_BUSY;
    expectedGeneration = generation; ownsCollector = true; status.collectorSession = generation;
    Press& p = store->press[status.approved]; p = Press{};
    p.attempt = ++status.attempt; p.collectorSession = generation;
    p.step = status.approved;
    const auto started = deepAnalyzerGetDiagnostics();
    if (started.sessionId != generation) { transition(State::STALE); return Result::BAD_STATE; }
    p.armedAtMs = started.startedAtMs;
    transition(State::CAPTURING); return Result::OK;
  }
  if (c == Command::FINISH) {
    if (status.state != State::CAPTURING) return Result::BAD_STATE;
    if (!deepAnalyzerStopSession(expectedGeneration)) { refresh(); return Result::BAD_STATE; }
    const auto d = deepAnalyzerGetDiagnostics();
    if (d.sessionId != expectedGeneration) { refresh(); return Result::BAD_STATE; }
    close(d, true); return Result::OK;
  }
  if (c == Command::RETRY) {
    if (status.state != State::REVIEW) return Result::BAD_STATE;
    if (status.archived == MaxArchivedAttempts) return Result::REJECTED;
    // Preserve the entire failed attempt. Move pool ownership, never recopy RAW.
    store->archived[status.archived] = store->press[status.approved];
    store->archivedPool[status.archived] = store->pool[status.approved];
    store->pool[status.approved] = RequiredPresses + status.archived;
    ++status.archived;
    store->press[status.approved] = Press{};
    transition(State::AWAIT_PRESS); return Result::OK;
  }
  if (c == Command::ACCEPT) {
    if (status.state != State::REVIEW) return Result::BAD_STATE;
    Press& p = store->press[status.approved];
    if (!approvable(p)) return Result::REJECTED;
    p.approved = true; ++status.approved;
    transition(status.approved == RequiredPresses ? State::COMPLETE : State::AWAIT_PRESS);
    return Result::OK;
  }
  return Result::BAD_STATE;
}
void loop() {
  const uint32_t begin = deepDiscoveryMicros();
  refresh();
  if (!store) return;
  if (status.state == State::CAPTURING) {
    const auto d = deepAnalyzerGetDiagnostics();
    if (d.sessionId != expectedGeneration) { refresh(); return; }
    if (d.state != DeepAnalyzerState::COLLECTING) {
      if (!deepAnalyzerStopSession(expectedGeneration)) { refresh(); return; }
      const auto closed = deepAnalyzerGetDiagnostics();
      if (closed.sessionId != expectedGeneration) { refresh(); return; }
      close(closed, false);
    }
  } else if (status.state == State::COPYING) {
    Press& p = store->press[status.approved];
    DeepAnalyzerMetadata m{};
    if (!deepAnalyzerReadSample(copyIndex, m, store->copy, kDeepAnalyzerMaxPulses, expectedGeneration, true)) {
      refresh();
      if (status.state != State::STALE) { p.issues |= READ_FAILED; transition(State::REVIEW); }
      return;
    }
    refresh(); if (status.state == State::STALE) return;
    if (p.packets >= MaxPackets || m.pulseCount > MaxPressPulses - p.pulses) {
      p.storageLostPackets += p.sourcePackets - p.packets;
      p.issues |= CAPACITY; transition(State::REVIEW); return;
    }
    Packet& packet = p.packet[p.packets]; packet.raw = m; packet.offset = p.pulses;
    if (p.packets) {
      const auto& previous = p.packet[p.packets-1].raw;
      packet.finalizedDeltaMs = m.capturedAtMs - previous.capturedAtMs;
      const auto& first = p.packet[0].raw;
      if (m.radioId != first.radioId || std::fabs(m.frequencyMHz-first.frequencyMHz) > 0.10001F)
        p.issues |= MIXED_SOURCE;
    }
    // The baseline timestamps are software finalization times, with ms precision.
    // A definitely pre-arm capture is not accepted as a complete new attempt.
    const uint32_t sinceArm = m.capturedAtMs - p.armedAtMs;
    if (sinceArm > CaptureWindowMs || uint64_t(sinceArm + 1U)*1000U < m.durationUs) p.issues |= BOUNDARY;
    std::memcpy(store->pulses[store->pool[status.approved]] + p.pulses, store->copy, m.pulseCount*sizeof(int16_t));
    p.pulses += m.pulseCount; ++p.packets;
    if (++copyIndex == p.sourcePackets) transition(State::REVIEW);
  }
  const uint32_t elapsed = deepDiscoveryMicros() - begin;
  if (elapsed > status.maxSliceUs) status.maxSliceUs = elapsed;
}
bool readPress(uint8_t index, Press& out) {
  refresh();
  if (!store || index >= RequiredPresses || index > status.approved) return false;
  out = store->press[index]; return true;
}
bool readPacket(uint32_t session, uint8_t press, uint16_t packet,
                Packet& metadata, int16_t* pulses, size_t capacity) {
  refresh();
  if (!store || session != status.session || (status.state == State::STALE && press >= status.approved) || press >= RequiredPresses ||
      press > status.approved || packet >= store->press[press].packets || !pulses) return false;
  if (!approvable(store->press[press])) return false;
  const Packet& p = store->press[press].packet[packet];
  if (capacity < p.raw.pulseCount ||
      p.offset > MaxPressPulses || p.raw.pulseCount > MaxPressPulses-p.offset) return false;
  metadata = p;
  std::memcpy(pulses, store->pulses[store->pool[press]]+p.offset, p.raw.pulseCount*sizeof(int16_t)); return true;
}
bool readStoredPress(uint8_t index, Press& out) {
  refresh();
  if (index < RequiredPresses) return readPress(index,out);
  if (!store || index-RequiredPresses >= status.archived) return false;
  out=store->archived[index-RequiredPresses]; return true;
}
bool readStoredPacket(uint32_t session,uint8_t index,uint16_t packet,
                      Packet& metadata,int16_t* pulses,size_t capacity) {
  refresh();
  if (!store || session != status.session || !pulses) return false;
  Press p;
  if (!readStoredPress(index,p) || packet >= p.packets) return false;
  if (index < RequiredPresses &&
      (status.state==State::CAPTURING || status.state==State::COPYING || status.state==State::STALE) &&
      index>=status.approved) return false;
  const auto& m=p.packet[packet];
  if (!m.raw.pulseCount || m.raw.pulseCount>kDeepAnalyzerMaxPulses || capacity<m.raw.pulseCount ||
      m.offset>p.pulses || m.raw.pulseCount>p.pulses-m.offset || p.pulses>MaxPressPulses) return false;
  const uint8_t pool=index<RequiredPresses?store->pool[index]:store->archivedPool[index-RequiredPresses];
  metadata=m;
  std::memcpy(pulses,store->pulses[pool]+m.offset,m.raw.pulseCount*sizeof(int16_t));return true;
}
bool evidenceKey(deep_evidence::EvidenceKey& out) {
  refresh();
  if (!store || evidenceRevision == UINT64_MAX || status.state != State::COMPLETE ||
      status.approved != RequiredPresses) return false;
  for (uint8_t i=0; i<RequiredPresses; ++i)
    if (!store->press[i].approved || !approvable(store->press[i])) return false;
  out.bootId = platform::bootId(); out.session = status.session; out.revision = evidenceRevision;
  return true;
}
}
