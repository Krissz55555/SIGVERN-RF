#pragma once
#include "learned_shadow_engine.h"
#include "quick_shadow.h"
#ifndef SIGVERN_LEARNED_SHADOW_ENABLE
#define SIGVERN_LEARNED_SHADOW_ENABLE 0
#endif
#if SIGVERN_LEARNED_SHADOW_ENABLE && !SIGVERN_QUICK_SHADOW_ENABLE
#error "Learned shadow requires the existing retained Quick Shadow source"
#endif
namespace learned_shadow_runtime {
enum class State:uint8_t { DISABLED,IDLE,RUNNING,COMPLETE,CANCELLED,STALE,FAILED };
struct Summary {
  State state=State::DISABLED;uint32_t session=0,revision=0,allocatedBytes=0;
  uint32_t maxCore0CallUs=0,over750Calls=0,rfDeferred=0,copiedPulses=0,busy=0;
  uint32_t maxWebHandlerUs=0,over750WebCalls=0;
  uint8_t profiles=0;learned_shadow::Result press[2];
};
bool begin();quick_shadow::Result start(uint32_t session,uint32_t revision);
quick_shadow::Result cancel();quick_shadow::Result summary(Summary&);
void loop(bool rfBusy);
void webCallCompleted(uint32_t elapsedUs); // previous completed handler, including auth/hash/socket send
}
// Only this provider sees a separately supplied private profile header.
learned_shadow::Library learnedShadowLibrary();
