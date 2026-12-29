#pragma once
#include <cassert>
#include "deep_analyzer_platform.h"
#define MALLOC_CAP_SPIRAM 1
#define MALLOC_CAP_8BIT 2
inline void* heap_caps_malloc(size_t bytes,unsigned caps) {
  assert(caps==(MALLOC_CAP_SPIRAM|MALLOC_CAP_8BIT));
  return deep_analyzer_platform::allocate(bytes);
}
inline void heap_caps_free(void* p) {deep_analyzer_platform::release(p);}
