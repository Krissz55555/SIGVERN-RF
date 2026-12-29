#pragma once
#include <stddef.h>
#include <stdint.h>
// Small platform seam: production uses FreeRTOS mutex + external PSRAM only.
// Host tests compile the SAME collector with a controllable implementation.
namespace deep_analyzer_platform {
bool begin();
bool lock(bool wait);
void unlock();
uint32_t nowMs();
void* allocate(size_t bytes);
void release(void* memory);
uint64_t bootId(); // random per boot, stable; Core 0 owner
}
