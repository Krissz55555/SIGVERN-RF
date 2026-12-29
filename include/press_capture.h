#pragma once
#include "deep_analyzer.h"
namespace deep_evidence { struct EvidenceKey; }

namespace press_capture {
constexpr uint8_t RequiredPresses = 5;
constexpr uint16_t MaxPackets = kDeepAnalyzerMaxSamples;
constexpr uint16_t MaxPressPulses = 8192;
constexpr uint32_t CaptureWindowMs = 10000;
constexpr uint8_t MaxArchivedAttempts = 5;
enum class State : uint8_t { INACTIVE, AWAIT_PRESS, CAPTURING, COPYING, REVIEW, COMPLETE, STALE, CANCELLED };
enum class Command : uint8_t { START, ARM, FINISH, ACCEPT, RETRY, CANCEL };
enum class Result : uint8_t { OK, BAD_TOKEN, BAD_STATE, COLLECTOR_BUSY, NO_MEMORY, REJECTED, UNAVAILABLE };
enum Issue : uint32_t {
  EMPTY = 1U, CAPACITY = 2U, TIMED_OUT = 4U, INVALID = 8U,
  INCOMPLETE = 16U, BUSY_DROP = 32U, KNOWN_SEEN = 64U,
  MIXED_SOURCE = 128U, READ_FAILED = 256U, BOUNDARY = 512U,
  EXTERNAL_STOP = 1024U
};
struct Packet {
  DeepAnalyzerMetadata raw{};
  uint16_t offset = 0; // offset into this press's owned RAW pool
  uint32_t finalizedDeltaMs = 0; // processing timestamps; NOT a measured on-air gap
};
struct Press {
  uint32_t collectorSession = 0, attempt = 0, armedAtMs = 0, closedAtMs = 0;
  uint32_t issues = 0, skippedInvalid = 0, skippedIncomplete = 0, skippedKnown = 0, busyDrops = 0;
  uint16_t packets = 0, pulses = 0, sourcePackets = 0;
  uint32_t retainedInvalid = 0, retainedIncomplete = 0, unsafeDetails = 0, storageLostPackets = 0;
  bool approved = false;
  uint8_t step = 0; // zero-based physical press step, also retained on retry
  Packet packet[MaxPackets];
};
struct Summary {
  State state = State::INACTIVE;
  uint32_t session = 0, revision = 0, attempt = 0, collectorSession = 0;
  uint32_t maxSliceUs = 0;
  uint8_t approved = 0;
  uint8_t archived = 0;
  size_t allocatedBytes = 0;
};
// Core 0/SystemTask owner only, like WebServer. No calls from ISR/radio task.
// Every command requires the last observed token; duplicate/stale requests fail.
Result command(Command command, uint32_t session, uint32_t revision);
void loop(); // at most one full packet copy per call; no analysis
Summary summary();
bool approvable(const Press& press);
bool readPress(uint8_t index, Press& out); // current draft or approved evidence
bool readPacket(uint32_t session, uint8_t press, uint16_t packet,
                Packet& metadata, int16_t* pulses, size_t capacity);
bool evidenceKey(deep_evidence::EvidenceKey& out);
// Diagnostic access includes failed retries, indexed after the five main steps.
bool readStoredPress(uint8_t index, Press& out);
bool readStoredPacket(uint32_t session, uint8_t index, uint16_t packet,
                      Packet& metadata, int16_t* pulses, size_t capacity);
bool qualified(const Press& press); // user approval alone is not RF qualification
bool qualifiedSession();
const char* stateName(State state);
const char* resultName(Result result);
const char* resultMessage(Result result, bool hungarian);
const char* issueName(uint32_t issue);
const char* prompt(State state, bool hungarian);
const char* issueMessage(uint32_t issue, bool hungarian);
using Sink = bool (*)(const char*, size_t, void*);
bool json(Sink sink, void* context, bool hungarian); // compact metadata, no RAW arrays
}
