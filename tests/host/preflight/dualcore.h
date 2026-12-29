#pragma once
#include <stdint.h>
#include <freertos/task.h>
struct DualCoreStackSample {
  bool systemAvailable=false,radioAvailable=false;
  uint32_t systemMinimumFreeBytes=0,radioMinimumFreeBytes=0;
};
DualCoreStackSample dualCoreStackSample();
uint32_t rfEventProcessedCount();
uint32_t rfEventDroppedCount();
uint32_t rfEventQueueDepth();
