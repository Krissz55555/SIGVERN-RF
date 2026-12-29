#include "deep_analyzer.h"
#include "deep_export_runtime.h"
#include "deep_analyzer_platform.h"
#include <atomic>
#include <cmath>
#include <cstring>
#include <new>

namespace {
namespace platform = deep_analyzer_platform;
struct Sample { DeepAnalyzerMetadata metadata; int16_t pulses[kDeepAnalyzerMaxPulses]; };
Sample* samples = nullptr;
DeepAnalyzerDiagnostics stats;
std::atomic<bool> collecting{false};
std::atomic<uint32_t> generation{0};
std::atomic<uint32_t> busyDrops{0};
std::atomic<bool> evidenceFull{false};
static_assert(ATOMIC_BOOL_LOCK_FREE == 2 && ATOMIC_INT_LOCK_FREE == 2,
              "RF fast path requires lock-free atomics");
struct Guard {
  bool locked;
  explicit Guard(bool wait) : locked(platform::lock(wait)) {}
  ~Guard() { if (locked) platform::unlock(); }
};
void finish(DeepAnalyzerState state) {
  stats.state = state;
  collecting.store(false, std::memory_order_release);
}
void expire(uint32_t now) {
  if (stats.state == DeepAnalyzerState::COLLECTING &&
      static_cast<uint32_t>(now - stats.startedAtMs) >= stats.sessionMs)
    finish(DeepAnalyzerState::EXPIRED);
}
}

bool deepAnalyzerBegin() { return platform::begin(); }
static bool startSession(uint32_t sessionMs, bool guarded, uint32_t expectedGeneration,
                         uint32_t* startedGeneration, bool evidenceOnly = false) {
  if (!sessionMs || sessionMs > kDeepAnalyzerMaxSessionMs) return false;
  Guard guard(true);
  if (!guard.locked) return false;
  if (guarded && generation.load(std::memory_order_acquire) != expectedGeneration) return false;
  expire(platform::nowMs());
  if (stats.state == DeepAnalyzerState::COLLECTING) return false;
  if (!samples) {
    void* memory = platform::allocate(sizeof(Sample) * kDeepAnalyzerMaxSamples);
    if (!memory) {
      ++stats.allocationFailures;
      finish(DeepAnalyzerState::NO_MEMORY);
      return false;
    }
    samples = static_cast<Sample*>(memory);
    for (size_t i = 0; i < kDeepAnalyzerMaxSamples; ++i) new (&samples[i]) Sample;
  }
  evidenceFull.store(false, std::memory_order_release);
#if SIGVERN_EXPORT_RUNTIME_ENABLE
  deep_export_runtime::snapshotInvalidated(); // before publishing new session
#endif
  generation.fetch_add(1, std::memory_order_release);
  const uint32_t failures = stats.allocationFailures;
  stats = DeepAnalyzerDiagnostics{};
  stats.available = true;
  stats.evidenceOnly = evidenceOnly;
  stats.allocationFailures = failures;
  stats.allocatedBytes = sizeof(Sample) * kDeepAnalyzerMaxSamples;
  stats.startedAtMs = platform::nowMs();
  stats.sessionMs = sessionMs;
  stats.state = DeepAnalyzerState::COLLECTING;
  collecting.store(true, std::memory_order_release);
  if (startedGeneration) *startedGeneration = generation.load(std::memory_order_acquire);
  return true;
}
bool deepAnalyzerStart(uint32_t sessionMs) { return startSession(sessionMs, false, 0, nullptr); }
bool deepAnalyzerStartSession(uint32_t expectedGeneration, uint32_t sessionMs,
                              uint32_t& startedGeneration, bool evidenceOnly) {
  return startSession(sessionMs, true, expectedGeneration, &startedGeneration, evidenceOnly);
}
static bool stopSession(bool guarded, uint32_t expectedGeneration) {
  Guard guard(true);
  if (!guard.locked) return false;
  if (guarded && generation.load(std::memory_order_acquire) != expectedGeneration) return false;
  expire(platform::nowMs());
  evidenceFull.store(false, std::memory_order_release);
  if (stats.state == DeepAnalyzerState::COLLECTING) finish(DeepAnalyzerState::STOPPED);
  return true;
}
void deepAnalyzerStop() { stopSession(false, 0); }
bool deepAnalyzerStopSession(uint32_t expectedGeneration) { return stopSession(true, expectedGeneration); }
static bool clearSession(bool guarded, uint32_t expectedGeneration) {
  Guard guard(true);
  if (!guard.locked) return false;
  if (guarded && generation.load(std::memory_order_acquire) != expectedGeneration) return false;
#if SIGVERN_EXPORT_RUNTIME_ENABLE
  deep_export_runtime::snapshotInvalidated(); // revoke undelivered copies before clear
#endif
  generation.fetch_add(1, std::memory_order_release);
  evidenceFull.store(false, std::memory_order_release);
  finish(DeepAnalyzerState::INACTIVE);
  platform::release(samples);
  samples = nullptr;
  const uint32_t failures = stats.allocationFailures;
  stats = DeepAnalyzerDiagnostics{};
  stats.available = true;
  stats.allocationFailures = failures;
  return true;
}
void deepAnalyzerClear() { clearSession(false, 0); }
bool deepAnalyzerClearSession(uint32_t expectedGeneration) { return clearSession(true, expectedGeneration); }
void deepAnalyzerPoll() {
  if (!collecting.load(std::memory_order_acquire)) return;
  Guard guard(false);
  if (guard.locked) expire(platform::nowMs());
}
DeepAnalyzerDiagnostics deepAnalyzerGetDiagnostics() {
  Guard guard(true);
  if (!guard.locked) return DeepAnalyzerDiagnostics{};
  expire(platform::nowMs());
  auto result = stats;
  result.sessionId = generation.load(std::memory_order_acquire);
  result.available = true;
  result.busyDrops = busyDrops.load(std::memory_order_relaxed);
  return result;
}
bool deepAnalyzerReadSample(uint16_t index, DeepAnalyzerMetadata& metadata,
                            int16_t* pulses, size_t capacity, uint32_t expectedSessionId, bool evidenceReader) {
  Guard guard(true);
  if (!guard.locked) return false;
  if (expectedSessionId &&
      (generation.load(std::memory_order_acquire) != expectedSessionId ||
       (stats.state != DeepAnalyzerState::STOPPED && stats.state != DeepAnalyzerState::FULL &&
        stats.state != DeepAnalyzerState::EXPIRED))) return false;
  if (stats.evidenceOnly && (!evidenceReader || !expectedSessionId)) return false; // Step 2 cannot consume evidence
  if (index >= stats.sampleCount || !pulses ||
      capacity < samples[index].metadata.pulseCount) return false;
  metadata = samples[index].metadata;
  std::memcpy(pulses, samples[index].pulses, metadata.pulseCount * sizeof(int16_t));
  return true;
}
void deepAnalyzerObserve(const RawCapture& capture, ProtocolEngineDecisionState decision,
                         bool baseValid, bool complete, const char* rejectionReason, const char* finalizeReason) {
  if (!collecting.load(std::memory_order_acquire)) {
    if (evidenceFull.load(std::memory_order_acquire)) {
      Guard fullGuard(false);
      if (!fullGuard.locked) { busyDrops.fetch_add(1, std::memory_order_relaxed); return; }
      if (stats.evidenceOnly && stats.state == DeepAnalyzerState::FULL) ++stats.storageLostPackets;
    }
    return;
  }
  Guard guard(false);
  if (!guard.locked) { busyDrops.fetch_add(1, std::memory_order_relaxed); return; }
  expire(platform::nowMs());
  if (stats.state != DeepAnalyzerState::COLLECTING) return;
  if (decision == ProtocolEngineDecisionState::KNOWN) { ++stats.skippedKnown; return; }
  if (!complete && !stats.evidenceOnly) { ++stats.skippedIncomplete; return; }
  if ((!baseValid && !stats.evidenceOnly) ||
      (decision != ProtocolEngineDecisionState::UNKNOWN && decision != ProtocolEngineDecisionState::AMBIGUOUS) ||
      capture.empty() || capture.pulseCount() > kDeepAnalyzerMaxPulses ||
      !std::isfinite(capture.frequencyMHz()) || capture.frequencyMHz() <= 0 ||
      !std::isfinite(capture.rssiDbm()) || capture.radioId() < 1 || capture.radioId() > 2 ||
      // Exclude a capture finalized before this session started (wrap safe for a short session).
      static_cast<uint32_t>(capture.capturedAtMs() - stats.startedAtMs) >= stats.sessionMs) {
    ++stats.skippedInvalid;
    if (stats.evidenceOnly) ++stats.unsafeDetails;
    return;
  }
  uint32_t quality = (!baseValid ? 1U : 0U) | (!complete ? 2U : 0U);
  uint32_t duration = 0;
  for (uint16_t i = 0; i < capture.pulseCount(); ++i) {
    const int32_t pulse = capture[i];
    if (!pulse) {
      if (!stats.evidenceOnly) { ++stats.skippedInvalid; return; }
      quality |= 4U;
    }
    duration += static_cast<uint32_t>(pulse < 0 ? -pulse : pulse);
  }
  if (duration != capture.durationUs()) {
    if (!stats.evidenceOnly) { ++stats.skippedInvalid; return; }
    quality |= 8U;
  }
  Sample& sample = samples[stats.sampleCount];
  auto& m = sample.metadata;
  m = DeepAnalyzerMetadata{};
  m.capturedAtMs = capture.capturedAtMs(); m.durationUs = capture.durationUs();
  m.frequencyMHz = capture.frequencyMHz(); m.rssiDbm = capture.rssiDbm();
  m.pulseCount = capture.pulseCount(); m.radioId = capture.radioId(); m.decision = decision;
  m.baseValid = baseValid; m.complete = complete; m.qualityFlags = quality;
  const auto copyLabel = [](char* out, size_t size, const char* in) {
    size_t i = 0;
    if (in) for (; i + 1 < size && in[i]; ++i) {
      const char c = in[i];
      out[i] = ((c >= 'a' && c <= 'z') || c == '_') ? c : '_';
    }
    out[i] = 0;
  };
  copyLabel(m.rejectionReason, sizeof m.rejectionReason,
            rejectionReason ? rejectionReason : (baseValid ? "accepted" : "validator_rejected"));
  copyLabel(m.finalizeReason, sizeof m.finalizeReason,
            finalizeReason ? finalizeReason : (complete ? "unspecified_complete" : "unspecified_partial"));
  if (!baseValid) ++stats.retainedInvalid;
  if (!complete) ++stats.retainedIncomplete;
  std::memcpy(sample.pulses, capture.data(), capture.pulseCount() * sizeof(int16_t));
  ++stats.sampleCount;
  if (decision == ProtocolEngineDecisionState::UNKNOWN) ++stats.unknownCount;
  else ++stats.ambiguousCount;
  if (stats.sampleCount == kDeepAnalyzerMaxSamples) {
    evidenceFull.store(stats.evidenceOnly, std::memory_order_release);
    finish(DeepAnalyzerState::FULL);
  }
}
const char* deepAnalyzerStateName(DeepAnalyzerState state) {
  switch (state) {
    case DeepAnalyzerState::INACTIVE: return "disabled";
    case DeepAnalyzerState::COLLECTING: return "collecting";
    case DeepAnalyzerState::STOPPED: return "stopped";
    case DeepAnalyzerState::FULL: return "full";
    case DeepAnalyzerState::EXPIRED: return "expired";
    case DeepAnalyzerState::NO_MEMORY: return "no_memory";
  }
  return "unknown";
}

uint32_t deepAnalyzerGeneration() { return generation.load(std::memory_order_acquire); }
