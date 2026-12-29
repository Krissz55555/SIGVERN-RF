#pragma once
#include "Arduino.h"
inline uint32_t rfEventQueueDepth(){return 1;}
inline uint32_t rfEventProcessedCount(){return 2;}
inline uint32_t rfEventDroppedCount(){return 3;}
struct StackSample {uint32_t systemMinimumFreeBytes=400;};
inline StackSample dualCoreStackSample(){return {};}
