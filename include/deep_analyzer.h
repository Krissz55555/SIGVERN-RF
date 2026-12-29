#pragma once
#include <stddef.h>
#include <stdint.h>
#include "raw_capture.h"
#include "protocol_engine.h"

constexpr uint16_t kDeepAnalyzerMaxSamples = 16;
constexpr uint16_t kDeepAnalyzerMaxPulses = 2048;
constexpr uint32_t kDeepAnalyzerDefaultSessionMs = 30000;
constexpr uint32_t kDeepAnalyzerMaxSessionMs = 60000;

// Developer-only opt-in: one short session after boot. No persisted setting.
#ifndef SIGVERN_DEEP_ANALYZER_BOOT_SESSION_MS
#define SIGVERN_DEEP_ANALYZER_BOOT_SESSION_MS 0
#endif

enum class DeepAnalyzerState : uint8_t { INACTIVE, COLLECTING, STOPPED, FULL, EXPIRED, NO_MEMORY };
struct DeepAnalyzerMetadata {
  uint32_t capturedAtMs; // millis() uptime at capture finalization, NOT UTC
  uint32_t durationUs;
  float frequencyMHz;
  float rssiDbm;
  uint16_t pulseCount;
  uint8_t radioId;
  ProtocolEngineDecisionState decision;
  bool baseValid = true, complete = true;
  char rejectionReason[40] = "accepted";
  char finalizeReason[24] = "unspecified";
  uint32_t qualityFlags = 0; // 1 rejected, 2 partial, 4 zero pulse, 8 duration mismatch

};
struct DeepAnalyzerDiagnostics {
  uint32_t sessionId = 0; // generation within this boot; changes on Start/Clear
  bool available = false;
  DeepAnalyzerState state = DeepAnalyzerState::INACTIVE;
  uint16_t sampleCount = 0;
  uint16_t unknownCount = 0;
  uint16_t ambiguousCount = 0;
  uint32_t startedAtMs = 0;
  uint32_t sessionMs = 0;
  uint32_t skippedKnown = 0;
  uint32_t skippedInvalid = 0;
  uint32_t skippedIncomplete = 0;
  uint32_t retainedInvalid = 0, retainedIncomplete = 0, unsafeDetails = 0;
  bool evidenceOnly = false;
  uint32_t storageLostPackets = 0;
  uint32_t allocationFailures = 0; // lifetime, survives clear/start
  uint32_t busyDrops = 0; // lifetime, avoids racing producer increments
  size_t allocatedBytes = 0; // sample slab only; PSRAM exclusively
};

// Begin once in setup before tasks. Controls/readback run in task context only.
bool deepAnalyzerBegin();
// Explicitly starts a fresh session; fails without changing a running session.
// Allocation occurs here only. No PSRAM => fails closed, RF remains operational.
bool deepAnalyzerStart(uint32_t sessionMs = kDeepAnalyzerDefaultSessionMs);
void deepAnalyzerStop(); // retain samples
void deepAnalyzerClear(); // stop, discard samples, release PSRAM
void deepAnalyzerPoll(); // expire idle sessions; nonblocking
DeepAnalyzerDiagnostics deepAnalyzerGetDiagnostics();
const char* deepAnalyzerStateName(DeepAnalyzerState state);
// Copies to caller-owned memory; fails without partial output if too small.
// Optional nonzero generation additionally requires that closed session under
// the SAME lock. Default 0 preserves the Step 1 read contract.
bool deepAnalyzerReadSample(uint16_t index, DeepAnalyzerMetadata& metadata,
                            int16_t* pulses, size_t capacity, uint32_t expectedSessionId = 0,
                            bool evidenceReader = false);
// Only call after synchronous V2 observation and base RAW validation on Core 1.
// Default sessions retain valid complete RAW only. Explicit evidenceOnly sessions
// also retain safely copyable rejected/partial details, never Step 2 inputs.
// A complete capture ended with edge_gap/timeout_gap, never buffer_full/stale.
// Borrowed data is copied immediately. No allocations, waits, RF actions or IO.
void deepAnalyzerObserve(const RawCapture& capture, ProtocolEngineDecisionState decision,
                         bool baseValid, bool complete, const char* rejectionReason = nullptr,
                         const char* finalizeReason = nullptr);

// Lock-free invalidation token; never changes on Stop/expiry/full.
uint32_t deepAnalyzerGeneration();

// Task-only compare-and-control operations for PressCapture. Generation and
// mutation are checked under the same collector mutex; never affect a newer session.
bool deepAnalyzerStartSession(uint32_t expectedGeneration, uint32_t sessionMs,
                              uint32_t& startedGeneration, bool evidenceOnly = false);
bool deepAnalyzerStopSession(uint32_t expectedGeneration);
bool deepAnalyzerClearSession(uint32_t expectedGeneration);
