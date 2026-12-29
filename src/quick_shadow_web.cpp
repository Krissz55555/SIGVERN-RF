#include "quick_shadow_control.h"
#include "quick_shadow_web.h"
#include "learned_shadow_runtime.h"
#if SIGVERN_QUICK_SHADOW_CONTROL_ENABLE
#include <WebServer.h>
#include "deep_analyzer_platform.h"
#include "quick_shadow_platform.h"
#include "export_http_secret.h"
#include <cstdio>

namespace {
using namespace quick_shadow_control;
// Core0 owner-only scratch, no per-request PSRAM allocation or large task stack.
char response[ResponseCapacity];
uint32_t maxHandlerUs = 0;
uint32_t maxPollUs = 0;
bool number(WebServer& server, const char* name, uint32_t& value) {
  uint64_t parsed = 0;
  if (!decimal(server.arg(name).c_str(), parsed) || parsed > UINT32_MAX) return false;
  value = uint32_t(parsed);
  return true;
}
void handle(WebServer& server, Operation operation) {
  const uint32_t began = quick_shadow_platform::nowUs();
  Request request;
  request.operation = operation;
  const auto token = server.arg("token");
  request.accessToken = token.c_str();
  bool valid = true;
  if (operation != Operation::STATUS) {
    valid = decimal(server.arg("boot_id").c_str(), request.boot) &&
            number(server, "session_id", request.session) && number(server, "revision", request.revision);
  }
  if (operation == Operation::ARM) request.separatePressAttested = server.arg("separate_press") == "1";
  if (operation == Operation::PACKET) {
    valid = valid && number(server, "press", request.press) && number(server, "packet", request.packet) &&
            number(server, "offset", request.offset);
  }
  if (operation == Operation::PAIR) valid = valid && number(server, "pair", request.pair);
  const int http = valid ? execute(request, deep_analyzer_platform::bootId(), SIGVERN_EXPORT_HTTP_TOKEN,
                                   response, sizeof(response)) : 400;
  server.sendHeader("Cache-Control", "no-store");
  char previous[16];
  snprintf(previous, sizeof(previous), "%lu", (unsigned long)maxHandlerUs);
  // Previous completed handler includes parsing, SHA, formatting and socket send.
  server.sendHeader("X-Shadow-Max-Handler-Us", previous);
  snprintf(previous, sizeof(previous), "%lu", (unsigned long)maxPollUs);
  server.sendHeader("X-Shadow-Max-Web-Poll-Us", previous);
  server.send(http, "application/json", valid ? response : "{\"error\":\"invalid_arguments\"}");
  const uint32_t elapsed = quick_shadow_platform::nowUs() - began;
  if (elapsed > maxHandlerUs) maxHandlerUs = elapsed;
#if SIGVERN_LEARNED_SHADOW_ENABLE
  if(operation==Operation::LEARNED_START||operation==Operation::LEARNED_STATUS||operation==Operation::LEARNED_CANCEL)
    learned_shadow_runtime::webCallCompleted(elapsed);
#endif
}
}
void quickShadowWebBegin(WebServer& server) {
  using quick_shadow_control::Operation;
  server.on("/api/quick-shadow/status", HTTP_GET, [&server](){handle(server, Operation::STATUS);});
  server.on("/api/quick-shadow/packet", HTTP_GET, [&server](){handle(server, Operation::PACKET);});
  server.on("/api/quick-shadow/pair", HTTP_GET, [&server](){handle(server, Operation::PAIR);});
  server.on("/api/quick-shadow/start", HTTP_POST, [&server](){handle(server, Operation::START);});
  server.on("/api/quick-shadow/arm", HTTP_POST, [&server](){handle(server, Operation::ARM);});
  server.on("/api/quick-shadow/finish", HTTP_POST, [&server](){handle(server, Operation::FINISH);});
  server.on("/api/quick-shadow/approve", HTTP_POST, [&server](){handle(server, Operation::APPROVE);});
  server.on("/api/quick-shadow/cancel", HTTP_POST, [&server](){handle(server, Operation::CANCEL);});
  server.on("/api/quick-shadow/discard", HTTP_POST, [&server](){handle(server, Operation::DISCARD);});
#if SIGVERN_LEARNED_SHADOW_ENABLE
  server.on("/api/quick-shadow/recognition/start", HTTP_POST, [&server](){handle(server, Operation::LEARNED_START);});
  server.on("/api/quick-shadow/recognition/status", HTTP_GET, [&server](){handle(server, Operation::LEARNED_STATUS);});
  server.on("/api/quick-shadow/recognition/cancel", HTTP_POST, [&server](){handle(server, Operation::LEARNED_CANCEL);});
#endif
}
void quickShadowWebPoll(WebServer& server) {
  const uint32_t began = quick_shadow_platform::nowUs();
  server.handleClient();
  const uint32_t elapsed = quick_shadow_platform::nowUs() - began;
  if (elapsed > maxPollUs) maxPollUs = elapsed;
}
#else
void quickShadowWebBegin(WebServer&) {}
#endif
