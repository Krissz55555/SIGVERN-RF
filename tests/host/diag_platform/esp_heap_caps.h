#pragma once
#define MALLOC_CAP_SPIRAM 1
#define MALLOC_CAP_8BIT 2
inline unsigned heap_caps_get_largest_free_block(unsigned){return 300;}
