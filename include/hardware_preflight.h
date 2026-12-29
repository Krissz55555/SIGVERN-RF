#pragma once
#include <stddef.h>
#include <stdint.h>
#ifndef SIGVERN_PREFLIGHT_TEST_MODE
#define SIGVERN_PREFLIGHT_TEST_MODE 0
#endif
#ifndef SIGVERN_PREFLIGHT_BOOT_FAULT
#define SIGVERN_PREFLIGHT_BOOT_FAULT 0
#endif
#if SIGVERN_PREFLIGHT_BOOT_FAULT && !SIGVERN_PREFLIGHT_TEST_MODE
#error Preflight fault injection requires explicit test mode
#endif
#if SIGVERN_PREFLIGHT_BOOT_FAULT < 0 || SIGVERN_PREFLIGHT_BOOT_FAULT > 3
#error Unsupported preflight fault mode
#endif
namespace hardware_preflight {
enum class Request : uint8_t { NONE, MEMORY, INTEGRITY };
// Fixed-size, newline terminated, exact command parser. No dynamic strings.
class CommandGate {
 public:
  Request feed(char,uint32_t nowMs);
 private:
  char line_[16]{};
  uint8_t used_=0;
  bool discard_=false, seen_=false;
  uint32_t last_=0;
};
void bootMemoryBegin(); // exactly once, before radios; replaces direct provider.begin
void startupResult(bool v2,bool legacyAnalyzer,bool deepAnalyzer,bool radioBegin,
                   bool radio1Enabled,bool radio2Enabled);
void startupSample(); // once, after startup; no integrity scan
void poll(); // compiled out unless explicit serial-test environment selected
}
