#pragma once
#include <stdint.h>
#include <stddef.h>
class WebServer;
namespace press_analysis {
// Core0 only. Explicit start after five reviewed presses; RF work always first.
bool start(uint32_t session,uint32_t revision);
void cancel();
void loop(bool rfBusy);
const char* state();
using Sink=bool (*)(const char*,size_t,void*);
bool json(Sink sink,void* context,bool details);
void webBegin(WebServer& server);
}
