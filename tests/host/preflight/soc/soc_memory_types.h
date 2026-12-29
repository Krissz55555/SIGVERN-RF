#pragma once
#include <stdint.h>
inline bool esp_ptr_external_ram(const void* p){return uintptr_t(p)>=0x3d000000 && uintptr_t(p)<0x3e000000;}
