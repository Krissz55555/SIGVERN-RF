#include "deep_analyzer.h"
#include "deep_analyzer_platform.h"
#include <cassert>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <mutex>
#include <thread>
#include <atomic>

namespace {
std::mutex mutex;
std::atomic<uint32_t> clockMs{100};
bool initialized = false, failAllocation = false;
unsigned allocations = 0, frees = 0;
size_t liveBytes = 0;
}
namespace deep_analyzer_platform {
bool begin() { initialized = true; return true; }
bool lock(bool wait) {
  if (!initialized) return false;
  if (wait) { mutex.lock(); return true; }
  return mutex.try_lock();
}
void unlock() { mutex.unlock(); }
uint32_t nowMs() { return clockMs.load(); }
void* allocate(size_t bytes) {
  ++allocations;
  if (failAllocation) return nullptr;
  assert(!liveBytes); liveBytes = bytes;
  return std::malloc(bytes);
}
void release(void* memory) {
  if (memory) { ++frees; liveBytes = 0; }
  std::free(memory);
}
}
using D = ProtocolEngineDecisionState;
using S = DeepAnalyzerState;
int16_t pulses[] = {300, -900, 900, -300, 300, -900};
void feed(D decision = D::UNKNOWN, bool valid = true, bool complete = true,
          uint8_t radio = 1, float frequency = 433.92F, uint32_t time = clockMs.load()) {
  const RawCapture capture(pulses, 6, 3600, -61.5F, frequency, radio, time);
  deepAnalyzerObserve(capture, decision, valid, complete);
}
int main() {
  feed(); assert(!deepAnalyzerStart());
  assert(deepAnalyzerBegin());
  assert(deepAnalyzerGetDiagnostics().state == S::INACTIVE);
  feed(); assert(allocations == 0);
  assert(!deepAnalyzerStart(0)); assert(!deepAnalyzerStart(60001));
  failAllocation = true;
  assert(!deepAnalyzerStart()); feed();
  assert(deepAnalyzerGetDiagnostics().state == S::NO_MEMORY);
  assert(deepAnalyzerGetDiagnostics().allocationFailures == 1);
  failAllocation = false;
  assert(deepAnalyzerStart()); assert(allocations == 2);
  assert(liveBytes <= 66 * 1024);
  assert(!deepAnalyzerStart()); // active session cannot be destroyed by start
  feed(D::KNOWN); feed(D::UNKNOWN, false); feed(D::UNKNOWN, true, false);
  feed(D::AMBIGUOUS, true, false);
  feed(D::UNKNOWN, true, true, 0);
  feed(D::UNKNOWN, true, true, 1, std::numeric_limits<float>::quiet_NaN());
  feed(D::UNKNOWN, true, true, 1, 433.92F, 99); // capture older than session
  feed(static_cast<D>(99));
  const RawCapture empty(nullptr, 6, 3600, -50, 433, 1, clockMs);
  deepAnalyzerObserve(empty, D::UNKNOWN, true, true);
  int16_t zero[] = {300, 0};
  deepAnalyzerObserve(RawCapture(zero, 2, 300, -50, 433, 1, clockMs), D::UNKNOWN, true, true);
  deepAnalyzerObserve(RawCapture(pulses, 6, 1, -50, 433, 1, clockMs), D::UNKNOWN, true, true);
  auto stats = deepAnalyzerGetDiagnostics();
  assert(stats.sampleCount == 0 && stats.skippedKnown == 1 && stats.skippedIncomplete == 2);
  assert(stats.skippedInvalid == 8);
  feed(); feed(D::AMBIGUOUS, true, true, 2, 868.35F);
  int16_t output[kDeepAnalyzerMaxPulses] = {};
  DeepAnalyzerMetadata metadata{};
  assert(!deepAnalyzerReadSample(0, metadata, output, 5));
  assert(!deepAnalyzerReadSample(0, metadata, nullptr, 2048));
  assert(!deepAnalyzerReadSample(2, metadata, output, 2048));
  const int16_t original = pulses[0]; pulses[0] = 111; // borrowed view not retained
  assert(deepAnalyzerReadSample(0, metadata, output, 2048));
  assert(output[0] == original && metadata.capturedAtMs == 100 && metadata.pulseCount == 6);
  assert(metadata.radioId == 1 && metadata.rssiDbm == -61.5F && metadata.durationUs == 3600);
  assert(metadata.frequencyMHz == 433.92F && metadata.decision == D::UNKNOWN);
  pulses[0] = original;
  assert(deepAnalyzerReadSample(1, metadata, output, 2048));
  assert(metadata.radioId == 2 && metadata.frequencyMHz == 868.35F && metadata.decision == D::AMBIGUOUS);
  assert(std::memcmp(output, pulses, sizeof pulses) == 0);
  // A reader/control operation holding the lock must NOT block the RF producer.
  mutex.lock(); std::thread producer([] { feed(); }); producer.join(); mutex.unlock();
  assert(deepAnalyzerGetDiagnostics().busyDrops == 1);
  for (unsigned i = 2; i < kDeepAnalyzerMaxSamples; ++i) feed();
  stats = deepAnalyzerGetDiagnostics();
  assert(stats.state == S::FULL && stats.sampleCount == 16);
  assert(stats.unknownCount == 15 && stats.ambiguousCount == 1);
  feed(); assert(deepAnalyzerGetDiagnostics().sampleCount == 16 && allocations == 2);
  assert(deepAnalyzerReadSample(0, metadata, output, 2048) && output[0] == original);
  assert(deepAnalyzerStart(10)); assert(allocations == 2);
  feed(); deepAnalyzerStop(); feed();
  assert(deepAnalyzerGetDiagnostics().state == S::STOPPED);
  assert(deepAnalyzerGetDiagnostics().sampleCount == 1);
  assert(deepAnalyzerStart(10));
  clockMs = 110; feed();
  assert(deepAnalyzerGetDiagnostics().state == S::EXPIRED);
  assert(deepAnalyzerGetDiagnostics().sampleCount == 0);
  clockMs = UINT32_MAX - 4; assert(deepAnalyzerStart(10)); feed();
  clockMs = 3; feed(D::AMBIGUOUS); // 8ms elapsed across millis wrap
  clockMs = 5; deepAnalyzerPoll(); // expiry even with no captures
  assert(deepAnalyzerGetDiagnostics().state == S::EXPIRED);
  assert(deepAnalyzerGetDiagnostics().sampleCount == 2);
  deepAnalyzerClear(); assert(liveBytes == 0 && frees == 1);
  assert(!deepAnalyzerReadSample(0, metadata, output, 2048));
  feed(); assert(deepAnalyzerGetDiagnostics().sampleCount == 0);
  assert(deepAnalyzerStart());
  int16_t maximum[kDeepAnalyzerMaxPulses + 1];
  for (unsigned i = 0; i < kDeepAnalyzerMaxPulses + 1; ++i) maximum[i] = i % 2 ? -32768 : 32767;
  uint32_t duration = 1024U * (32768U + 32767U);
  deepAnalyzerObserve(RawCapture(maximum, 2049, duration + 32767, -60, 868, 2, clockMs), D::UNKNOWN, true, true);
  assert(deepAnalyzerGetDiagnostics().sampleCount == 0); // never truncate
  deepAnalyzerObserve(RawCapture(maximum, 2048, duration, -60, 868, 2, clockMs), D::AMBIGUOUS, true, true);
  assert(deepAnalyzerReadSample(0, metadata, output, 2048));
  assert(metadata.pulseCount == 2048 && std::memcmp(output, maximum, sizeof output) == 0);
  deepAnalyzerClear();
  // Exercise concurrent producer/control/read paths under the real collector.
  std::atomic<bool> done{false};
  std::thread concurrent([&] { while (!done.load()) feed(); });
  for (unsigned i = 0; i < 100; ++i) {
    deepAnalyzerStart(); deepAnalyzerGetDiagnostics();
    if (deepAnalyzerReadSample(0, metadata, output, 2048)) {
      assert(metadata.pulseCount == 6 && metadata.decision == D::UNKNOWN);
      assert(std::memcmp(output, pulses, sizeof pulses) == 0);
    }
    deepAnalyzerStop(); deepAnalyzerClear();
  }
  done = true; concurrent.join(); deepAnalyzerClear();
  assert(liveBytes == 0);
}
