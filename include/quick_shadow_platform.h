#pragma once
#include <stddef.h>
#include <stdint.h>
namespace quick_shadow_platform {
bool begin();bool owner();bool lock();void unlock();
void* allocate(size_t);void release(void*);
uint32_t nowMs();uint32_t nowUs();
}
