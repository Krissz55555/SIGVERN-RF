#pragma once
#include "FreeRTOS.h"
TaskHandle_t xTaskGetCurrentTaskHandle();
unsigned uxTaskGetStackHighWaterMark(TaskHandle_t);
