#pragma once
#include "quick_shadow.h"

#ifndef SIGVERN_QUICK_SHADOW_CONTROL_ENABLE
#define SIGVERN_QUICK_SHADOW_CONTROL_ENABLE 0
#endif
#if SIGVERN_QUICK_SHADOW_CONTROL_ENABLE && !SIGVERN_QUICK_SHADOW_ENABLE
#error "Shadow control requires the shadow engine"
#endif

namespace quick_shadow_control {
enum class Operation { STATUS, START, ARM, FINISH, APPROVE, CANCEL, DISCARD, PACKET, PAIR,
  LEARNED_START, LEARNED_STATUS, LEARNED_CANCEL };
struct Request {
  Operation operation = Operation::STATUS;
  const char* accessToken = nullptr;
  uint64_t boot = 0;
  uint32_t session = 0, revision = 0;
  unsigned press = 0, packet = 0, offset = 0, pair = 0;
  bool separatePressAttested = false;
};
// Owner-only, allocation-free adapter. STATUS bootstraps authenticated tokens.
// Other requests require exact boot/session/revision. Caller owns output storage.
constexpr size_t ResponseCapacity = 4096;
int execute(const Request&, uint64_t boot, const char* expectedToken,
            char* output, size_t capacity);
bool decimal(const char*, uint64_t&);
}
