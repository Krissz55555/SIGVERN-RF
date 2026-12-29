#include "deep_export_boot_storage.h"
#include "hardware_preflight.h"
#include <Arduino.h>
#include <esp_heap_caps.h>
#include <esp_timer.h>
#include <soc/soc.h>
#include <esp32s3/spiram.h>
#include <soc/soc_memory_types.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
namespace deep_evidence_export {
namespace {
bool available() {
#if SIGVERN_PREFLIGHT_BOOT_FAULT == 1
  return false; // simulated provider-unavailable; actual PSRAM stays untouched
#else
  return psramFound() && esp_spiram_get_size()!=0;
#endif
}
void* allocate(size_t n) {
#if SIGVERN_PREFLIGHT_BOOT_FAULT == 2
  return nullptr; // context failure, no allocation
#elif SIGVERN_PREFLIGHT_BOOT_FAULT == 3
  if (n==deep_evidence_codec::MaxFileBytes) return nullptr; // boot rollback probe
#endif
  return heap_caps_malloc(n,MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
}
void rollback(void* p) { heap_caps_free(p); }
bool external(const void* p,size_t n) {
  const uintptr_t x=reinterpret_cast<uintptr_t>(p);
  const size_t size=psramFound()?esp_spiram_get_size():0;
  return available() && size<=SOC_EXTRAM_DATA_SIZE && n && x>=SOC_EXTRAM_DATA_HIGH-size &&
    x<SOC_EXTRAM_DATA_HIGH && n<=SOC_EXTRAM_DATA_HIGH-x &&
    esp_ptr_external_ram(p) && esp_ptr_external_ram(reinterpret_cast<const void*>(x+n-1));
}
uintptr_t task() { return reinterpret_cast<uintptr_t>(xTaskGetCurrentTaskHandle()); }
uint64_t clockUs() { return esp_timer_get_time(); }
}
BootStorage& bootStorage() {
  static BootStorage storage({available,allocate,rollback,external,task,clockUs});
  return storage;
}
}
