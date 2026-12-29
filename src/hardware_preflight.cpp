#include "hardware_preflight.h"
#include "deep_export_boot_storage.h"
#include "dualcore.h"
#include <Arduino.h>
#include <esp_heap_caps.h>
#include <esp_system.h>
#include <esp_timer.h>
#include <esp32s3/spiram.h>
namespace hardware_preflight {
namespace {
constexpr uint32_t External=MALLOC_CAP_SPIRAM|MALLOC_CAP_8BIT;
constexpr uint32_t Internal=MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT;
bool bootDone=false,startupDone=false;
struct Snapshot {
  size_t externalTotal,externalFree,externalLargest,externalMinimum;
  size_t internalTotal,internalFree,internalLargest,internalMinimum;
  int externalIntegrity,internalIntegrity;
  uint64_t measureUs;
};
Snapshot capture(bool integrity) {
  const uint64_t started=esp_timer_get_time();
  Snapshot s;
  s.externalTotal=heap_caps_get_total_size(External);
  s.externalFree=heap_caps_get_free_size(External);
  s.externalLargest=heap_caps_get_largest_free_block(External);
  s.externalMinimum=heap_caps_get_minimum_free_size(External);
  s.internalTotal=heap_caps_get_total_size(Internal);
  s.internalFree=heap_caps_get_free_size(Internal);
  s.internalLargest=heap_caps_get_largest_free_block(Internal);
  s.internalMinimum=heap_caps_get_minimum_free_size(Internal);
  // No error-address printing, even for failed checks.
  s.externalIntegrity=integrity?(s.externalTotal?int(heap_caps_check_integrity(External,false)):-2):-1;
  s.internalIntegrity=integrity?(s.internalTotal?int(heap_caps_check_integrity(Internal,false)):-2):-1;
  s.measureUs=esp_timer_get_time()-started;
  return s;
}
void printMemory(const char* phase,const Snapshot& s) {
  Serial.printf("PF memory phase=%s uptime_ms=%lu psram_present=%u psram_physical_bytes=%u psram_heap_bytes=%u external_total=%u external_free=%u external_largest=%u external_min_free=%u internal_total=%u internal_free=%u internal_largest=%u internal_min_free=%u external_integrity=%d internal_integrity=%d measure_us=%llu\n",
    phase,(unsigned long)millis(),psramFound(),unsigned(psramFound()?esp_spiram_get_size():0),ESP.getPsramSize(),
    unsigned(s.externalTotal),unsigned(s.externalFree),unsigned(s.externalLargest),unsigned(s.externalMinimum),
    unsigned(s.internalTotal),unsigned(s.internalFree),unsigned(s.internalLargest),unsigned(s.internalMinimum),
    s.externalIntegrity,s.internalIntegrity,(unsigned long long)s.measureUs);
}
void memory(const char* phase,bool integrity,bool stacks) {
  printMemory(phase,capture(integrity));
  if (stacks) {
    const uint64_t st=esp_timer_get_time();
    const auto s=dualCoreStackSample();
    const uint32_t loopBytes=uxTaskGetStackHighWaterMark(nullptr);
    Serial.printf("PF stacks system_available=%u system_min_free_bytes=%lu radio_available=%u radio_min_free_bytes=%lu arduino_min_free_bytes=%lu scan_us=%llu rf_processed=%lu rf_dropped=%lu rf_queue=%lu\n",
      s.systemAvailable,(unsigned long)s.systemMinimumFreeBytes,s.radioAvailable,(unsigned long)s.radioMinimumFreeBytes,
      (unsigned long)loopBytes,(unsigned long long)(esp_timer_get_time()-st),
      (unsigned long)rfEventProcessedCount(),(unsigned long)rfEventDroppedCount(),(unsigned long)rfEventQueueDepth());
  }
}
}
void bootMemoryBegin() {
  if (bootDone) return;
  bootDone=true;
  Serial.printf("PF boot schema=1 test_mode=%d injected_fault=%d reset_reason=%d\n",
    SIGVERN_PREFLIGHT_TEST_MODE,SIGVERN_PREFLIGHT_BOOT_FAULT,int(esp_reset_reason()));
  const auto before=capture(true);
  auto& storage=deep_evidence_export::bootStorage();
  const bool ok=storage.begin();
  const auto d=storage.diagnostics();
  const auto after=capture(true);
  // Both snapshots are captured before any of their UART output.
  printMemory("before_export",before);
  printMemory("after_export",after);
  Serial.printf("PF export ready=%u result=%u context_bytes=%u context_align=%u buffer_bytes=%u context_alloc_ok=%u buffer_alloc_ok=%u context_external=%u buffer_external=%u regions_valid=%u context_alloc_us=%llu buffer_alloc_us=%llu begin_us=%llu\n",
    ok,unsigned(d.result),unsigned(deep_evidence_export::Manager::contextBytes()),unsigned(deep_evidence_export::Manager::contextAlignment()),
    unsigned(deep_evidence_codec::MaxFileBytes),d.contextAllocated,d.bufferAllocated,d.contextExternal,d.bufferExternal,d.regionsValid,
    (unsigned long long)d.contextAllocUs,(unsigned long long)d.bufferAllocUs,(unsigned long long)d.totalUs);
  if (!ok) Serial.println(F("WARNING: Boot PSRAM export storage unavailable; RF continues"));
}
void startupResult(bool v2,bool legacy,bool deep,bool radio,bool r1,bool r2) {
  Serial.printf("PF init v2_begin_ok=%u analyzer_begin_ok=%u deep_begin_ok=%u radio_begin_ok=%u radio1_enabled=%u radio2_enabled=%u web_begin_called=1 mqtt_begin_called=1 presscapture_manual_test_required=1\n",v2,legacy,deep,radio,r1,r2);
}
void startupSample() {
  if (startupDone) return;
  startupDone=true;memory("startup",false,true);
#if SIGVERN_PREFLIGHT_TEST_MODE
  Serial.println(F("PF serial explicit commands: PREFLIGHT M or PREFLIGHT I + newline; >=5s apart; I is intrusive"));
#endif
}
void poll() {
#if SIGVERN_PREFLIGHT_TEST_MODE
  static CommandGate gate;
  // Fixed work bound per Arduino loop iteration; no new task or owner API call.
  for (unsigned i=0;i<32 && Serial.available();++i) {
    const auto r=gate.feed(char(Serial.read()),millis());
    if (r!=Request::NONE) {
      Serial.println(F("PF sample_begin exclude_from_RF_timing_window=1"));
      memory(r==Request::INTEGRITY?"requested_integrity":"requested_memory",r==Request::INTEGRITY,true);
      Serial.println(F("PF sample_end"));
      break;
    }
  }
#endif
}
}
