#include "quick_shadow.h"
#if SIGVERN_QUICK_SHADOW_ENABLE
#include "quick_shadow_platform.h"
#include <Arduino.h>
#include <esp_heap_caps.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <freertos/semphr.h>
namespace quick_shadow_platform {
namespace {SemaphoreHandle_t mutex=nullptr;TaskHandle_t task=nullptr;}
bool begin(){
 if(xPortGetCoreID()!=0)return false;
 if(task)return owner();
 mutex=xSemaphoreCreateMutex();if(!mutex)return false;
 task=xTaskGetCurrentTaskHandle();return true;
}
bool owner(){return task && xPortGetCoreID()==0 && xTaskGetCurrentTaskHandle()==task;}
bool lock(){return mutex && xSemaphoreTake(mutex,0)==pdTRUE;}
void unlock(){xSemaphoreGive(mutex);}
void* allocate(size_t n){return heap_caps_malloc(n,MALLOC_CAP_SPIRAM|MALLOC_CAP_8BIT);}
void release(void* p){heap_caps_free(p);}
uint32_t nowMs(){return millis();}uint32_t nowUs(){return micros();}
}
#endif
