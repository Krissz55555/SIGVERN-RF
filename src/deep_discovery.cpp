#include "deep_discovery.h"
#include "deep_analyzer_platform.h"
#include <atomic>
#include <new>

namespace {
namespace platform = deep_analyzer_platform;
deep_pattern::Engine* engine = nullptr;
DeepDiscoverySummary summary;
std::atomic<bool> cancelled{false};
void dispose(DeepDiscoveryState state) {
  if (engine) { engine->~Engine(); platform::release(engine); engine=nullptr; }
  summary.allocatedBytes=0; summary.state=state;
}
void refresh() {
  if (summary.sessionId && summary.sessionId != deepAnalyzerGeneration()) {
    dispose(DeepDiscoveryState::STALE);
  } else if (cancelled.exchange(false, std::memory_order_acq_rel)) {
    dispose(DeepDiscoveryState::CANCELLED);
  }
}
bool closed(DeepAnalyzerState state) {
  return state == DeepAnalyzerState::STOPPED || state == DeepAnalyzerState::FULL || state == DeepAnalyzerState::EXPIRED;
}
void tick() {
  refresh();
  if (summary.state==DeepDiscoveryState::QUEUED) {
    // Deferred to the system loop; HTTP start only queues the request.
    void* memory=platform::allocate(sizeof(deep_pattern::Engine));
    if (!memory) { dispose(DeepDiscoveryState::NO_MEMORY); return; }
    engine=new(memory) deep_pattern::Engine;
    summary.allocatedBytes=sizeof(deep_pattern::Engine);
    if (!engine->begin(summary.sessionId, summary.inputCount)) { dispose(DeepDiscoveryState::INVALID_INPUT); return; }
    summary.state=DeepDiscoveryState::SNAPSHOT;
  } else if (summary.state==DeepDiscoveryState::SNAPSHOT) {
    const uint16_t i=summary.copiedCount;
    const bool copied=deepAnalyzerReadSample(i, engine->metadata(i),engine->input(i),kDeepAnalyzerMaxPulses,summary.sessionId);
    // A Start/Clear before, during or after the read makes this entire copy stale.
    if (deepAnalyzerGeneration()!=summary.sessionId) { dispose(DeepDiscoveryState::STALE); return; }
    if (!copied) { dispose(DeepDiscoveryState::INVALID_INPUT); return; }
    if (++summary.copiedCount==summary.inputCount) {
      if (!engine->seal()) { dispose(DeepDiscoveryState::INVALID_INPUT); return; }
      summary.state=DeepDiscoveryState::ANALYZING;
    }
  } else if (summary.state==DeepDiscoveryState::ANALYZING) {
    engine->step();
    if (deepAnalyzerGeneration()!=summary.sessionId) { dispose(DeepDiscoveryState::STALE); return; }
    const auto& r=engine->report();
    summary.processedCount=r.processedCount; summary.comparedPairs=r.pairCount; summary.workUnits=r.workUnits;
    if (r.invalidInput) dispose(DeepDiscoveryState::INVALID_INPUT);
    else if (r.budgetExhausted) dispose(DeepDiscoveryState::BUDGET_EXHAUSTED);
    else if (r.complete) summary.state=DeepDiscoveryState::READY;
  }
}
}
DeepDiscoveryRequest deepDiscoveryRequest() {
  refresh();
  if (summary.state==DeepDiscoveryState::QUEUED || summary.state==DeepDiscoveryState::SNAPSHOT || summary.state==DeepDiscoveryState::ANALYZING)
    return DeepDiscoveryRequest::BUSY;
  const auto capture=deepAnalyzerGetDiagnostics();
  if (capture.evidenceOnly) return DeepDiscoveryRequest::EMPTY;
  if (!capture.available) return DeepDiscoveryRequest::UNAVAILABLE;
  if (!closed(capture.state)) return DeepDiscoveryRequest::NOT_CLOSED;
  if (!capture.sampleCount) return DeepDiscoveryRequest::EMPTY;
  if (summary.state==DeepDiscoveryState::READY && summary.sessionId==capture.sessionId) return DeepDiscoveryRequest::ALREADY_READY;
  dispose(DeepDiscoveryState::IDLE);
  summary=DeepDiscoverySummary{};
  summary.sessionId=capture.sessionId;
  summary.inputCount=capture.sampleCount;
  summary.startedAtMs=platform::nowMs();
  summary.state=DeepDiscoveryState::QUEUED;
  return DeepDiscoveryRequest::ACCEPTED;
}
void deepDiscoveryLoop() {
  const uint32_t started=deepDiscoveryMicros();
  const bool running=summary.state==DeepDiscoveryState::QUEUED || summary.state==DeepDiscoveryState::SNAPSHOT || summary.state==DeepDiscoveryState::ANALYZING;
  tick();
  if (running) {
    const uint32_t elapsed=deepDiscoveryMicros()-started;
    if (elapsed>summary.maxSliceUs) summary.maxSliceUs=elapsed;
    ++summary.slices;
    summary.elapsedMs=platform::nowMs()-summary.startedAtMs;
  }
}
void deepDiscoveryCancel() { cancelled.store(true,std::memory_order_release); }
DeepDiscoverySummary deepDiscoverySummary() { refresh(); return summary; }
const deep_pattern::Report* deepDiscoveryReport() {
  refresh();
  return summary.state==DeepDiscoveryState::READY && engine ? &engine->report() : nullptr;
}
const char* deepDiscoveryStateName(DeepDiscoveryState s) {
  switch(s) {
    case DeepDiscoveryState::IDLE:return "idle";
    case DeepDiscoveryState::QUEUED:return "queued";
    case DeepDiscoveryState::SNAPSHOT:return "snapshot";
    case DeepDiscoveryState::ANALYZING:return "analyzing";
    case DeepDiscoveryState::READY:return "ready";
    case DeepDiscoveryState::STALE:return "stale";
    case DeepDiscoveryState::CANCELLED:return "cancelled";
    case DeepDiscoveryState::NO_MEMORY:return "no_memory";
    case DeepDiscoveryState::INVALID_INPUT:return "invalid_input";
    case DeepDiscoveryState::BUDGET_EXHAUSTED:return "budget_exhausted";
  } return "unknown";
}
