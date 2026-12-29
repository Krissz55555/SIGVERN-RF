#include "deep_analyzer_platform.h"
#include <Arduino.h>
#include <esp_heap_caps.h>
#include <esp_system.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>

namespace deep_analyzer_platform {
uint64_t bootId() {
  static const uint64_t id = (uint64_t(esp_random()) << 32) | esp_random();
  return id;
}
namespace { SemaphoreHandle_t mutex = nullptr; }
bool begin() {
  if (!mutex) mutex = xSemaphoreCreateMutex();
  return mutex != nullptr;
}
bool lock(bool wait) {
  return mutex && xSemaphoreTake(mutex, wait ? portMAX_DELAY : 0) == pdTRUE;
}
void unlock() { xSemaphoreGive(mutex); }
uint32_t nowMs() { return millis(); }
void* allocate(size_t bytes) {
  return heap_caps_malloc(bytes, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
}
void release(void* memory) { heap_caps_free(memory); }
}
