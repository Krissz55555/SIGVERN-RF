#pragma once
#include "deep_pattern.h"

enum class DeepDiscoveryState : uint8_t { IDLE, QUEUED, SNAPSHOT, ANALYZING, READY, STALE, CANCELLED, NO_MEMORY, INVALID_INPUT, BUDGET_EXHAUSTED };
enum class DeepDiscoveryRequest : uint8_t { ACCEPTED, ALREADY_READY, BUSY, NOT_CLOSED, EMPTY, UNAVAILABLE };
struct DeepDiscoverySummary {
  DeepDiscoveryState state = DeepDiscoveryState::IDLE;
  uint32_t sessionId = 0, startedAtMs = 0, elapsedMs = 0, maxSliceUs = 0, slices = 0;
  uint16_t inputCount = 0, copiedCount = 0, processedCount = 0, comparedPairs = 0;
  uint32_t workUnits = 0;
  size_t allocatedBytes = 0;
};
// All functions except cancel are owned by SystemTask/Core 0, just like the
// existing synchronous WebServer. Collector Start/Clear may run concurrently.
DeepDiscoveryRequest deepDiscoveryRequest(); // O(1) request; no allocation/analysis
void deepDiscoveryLoop(); // one bounded slice, outside RF task
void deepDiscoveryCancel(); // atomic request, safe from any task
DeepDiscoverySummary deepDiscoverySummary();
// Borrowed report only for SystemTask until its next loop/request call.
// Null unless READY and the collector generation still matches.
const deep_pattern::Report* deepDiscoveryReport();
const char* deepDiscoveryStateName(DeepDiscoveryState state);
// Platform clock seam for measuring production slice costs (not algorithm results).
uint32_t deepDiscoveryMicros();
// Portable JSON writer: no heap allocation, never includes RAW pulse arrays.
// nullptr report is valid. Returns false on sink failure.
using DeepJsonSink = bool (*)(const char*, size_t, void*);
bool deepDiscoveryJson(const DeepDiscoverySummary& summary,
                       const deep_pattern::Report* report, DeepJsonSink sink, void* context);
