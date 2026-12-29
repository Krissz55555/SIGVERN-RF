#include "quick_shadow_control.h"
#include "learned_shadow_runtime.h"
#include "quick_shadow_platform.h"
#include "deep_evidence_sha256.h"
#include <cstdio>
#include <cstring>
#include <cstdarg>

namespace quick_shadow_control {
bool decimal(const char* text, uint64_t& value) {
  if (!text || !*text) return false;
  value = 0;
  unsigned digits = 0;
  for (; *text; ++text) {
    if (++digits > 20 || *text < '0' || *text > '9') return false;
    const unsigned digit = *text - '0';
    if (value > (UINT64_MAX - digit) / 10) return false;
    value = value * 10 + digit;
  }
  return true;
}
#if SIGVERN_QUICK_SHADOW_CONTROL_ENABLE
namespace {
using namespace quick_shadow;
struct Writer {
  char* data;
  size_t capacity, size = 0;
  bool ok = true;
  Writer(char* p, size_t n):data(p),capacity(n) {}
  void append(const char* format, ...) {
    if (!ok) return;
    va_list args;
    va_start(args, format);
    const int n = vsnprintf(data + size, capacity - size, format, args);
    va_end(args);
    if (n < 0 || size_t(n) >= capacity - size) { ok = false; return; }
    size += size_t(n);
  }
  void hex(const char* text) {
    for (; *text; ++text) append("%02x", unsigned(uint8_t(*text)));
  }
};
bool tokenLength(const char* value) {
  if (!value) return false;
  unsigned length = 0;
  while (length < 65 && value[length]) ++length;
  return length == 64;
}
bool authorized(const char* actual, const char* expected) {
  if (!tokenLength(actual) || !tokenLength(expected)) return false;
  unsigned diff = 0;
  for (unsigned i = 0; i < 64; ++i) diff |= unsigned(actual[i] ^ expected[i]);
  return diff == 0;
}
int error(char* out, size_t capacity, int http, const char* reason) {
  snprintf(out, capacity, "{\"error\":\"%s\"}", reason);
  return http;
}
int resultError(Result r, char* out, size_t capacity) {
  const int http = r == Result::BUSY || r == Result::NO_MEMORY ? 503 : 409;
  snprintf(out, capacity, "{\"result\":%u}", unsigned(r));
  return http;
}
uint32_t bits(float value) {
  uint32_t out;
  static_assert(sizeof(value) == sizeof(out), "32-bit float metadata");
  memcpy(&out, &value, sizeof(out));
  return out;
}
void diagnostics(Writer& w, const Summary& s) {
  w.append(",\"contention_drops\":%lu,\"press\":[", (unsigned long)s.contentionDrops);
  for (unsigned i = 0; i < 2; ++i) {
    const auto& p = s.press[i];
    w.append("%s{\"armed_ms\":%lu,\"closed_ms\":%lu,\"packets\":%u,\"approved\":%u,\"timed_out\":%u,\"overflow\":%u,\"lost\":%lu}",
      i ? "," : "", (unsigned long)p.armedMs, (unsigned long)p.closedMs, p.packets,
      unsigned(p.approved), unsigned(p.timedOut), unsigned(p.overflow), (unsigned long)p.lost);
  }
  w.append("]");
}
}
int execute(const Request& request, uint64_t boot, const char* expectedToken, char* output, size_t capacity) {
  if (!output || capacity < ResponseCapacity) return 500;
  if (!authorized(request.accessToken, expectedToken)) return error(output, capacity, 403, "authorization_required");
  if (!quick_shadow_platform::owner()) return error(output, capacity, 409, "wrong_owner");
  if (request.operation != Operation::STATUS && request.boot != boot) return error(output, capacity, 409, "boot_changed");
  Summary before;
  auto result = summary(before);
  if (result != Result::OK) return resultError(result, output, capacity);
  if (request.operation != Operation::STATUS &&
      (request.session != before.session || request.revision != before.revision))
    return error(output, capacity, 409, "session_changed");

  Metadata metadata;
  int16_t raw[64];
  unsigned copied = 0;
  Pair pair;
  switch (request.operation) {
    case Operation::STATUS: break;
    case Operation::START: result = start(request.session, request.revision); break;
    case Operation::ARM: result = command(Command::ARM, request.session, request.revision, request.separatePressAttested); break;
    case Operation::FINISH: result = command(Command::FINISH, request.session, request.revision); break;
    case Operation::APPROVE: result = command(Command::APPROVE, request.session, request.revision); break;
    case Operation::CANCEL: result = command(Command::CANCEL, request.session, request.revision); break;
    case Operation::DISCARD: result = command(Command::DISCARD, request.session, request.revision); break;
    case Operation::PACKET:
      result = readPacket(request.session, request.revision, request.press, request.packet, metadata,
                          request.offset, raw, 64, copied); break;
    case Operation::PAIR: result = readPair(request.session, request.revision, request.pair, pair); break;
#if SIGVERN_LEARNED_SHADOW_ENABLE
    case Operation::LEARNED_START: result=learned_shadow_runtime::start(request.session,request.revision);break;
    case Operation::LEARNED_STATUS: break;
    case Operation::LEARNED_CANCEL: result=learned_shadow_runtime::cancel();break;
#endif
    default: return error(output, capacity, 400, "unknown_operation");
  }
  if (result != Result::OK) return resultError(result, output, capacity);
  Summary after;
  result = summary(after);
  const bool reading = request.operation == Operation::PACKET || request.operation == Operation::PAIR;
  if (result != Result::OK) {
    if (reading || request.operation == Operation::STATUS) return resultError(result, output, capacity);
    snprintf(output, capacity, "{\"applied\":true,\"refresh_status\":true}");
    return 202;
  }
  if (reading && (before.session != after.session || before.revision != after.revision ||
                  before.contentionDrops != after.contentionDrops))
    return error(output, capacity, 409, "diagnostics_changed");

  Writer w(output, capacity);
  w.append("{\"payload\":");
  const size_t payloadStart = w.size;
  w.append("{\"schema\":\"SIGVERN-SHADOW-DIAGNOSTIC-1\",\"operation\":%u,\"boot_id\":\"%llu\",\"session_id\":%lu,\"revision\":%lu,\"state\":%u,\"verdict\":%u,\"failure\":%u,\"deep_diagnostic_allowed\":%u,\"deep_recommended\":%u,\"producer_quiescence_proven\":false",
    unsigned(request.operation), (unsigned long long)boot, (unsigned long)after.session, (unsigned long)after.revision,
    unsigned(after.state), unsigned(after.verdict), unsigned(after.failure), unsigned(after.deepDiagnosticAllowed), unsigned(after.deepRecommended));
  diagnostics(w, after);
#if SIGVERN_LEARNED_SHADOW_ENABLE
  if(request.operation==Operation::LEARNED_START||request.operation==Operation::LEARNED_STATUS||request.operation==Operation::LEARNED_CANCEL){
    learned_shadow_runtime::Summary learned;
    const auto got=learned_shadow_runtime::summary(learned);if(got!=Result::OK)return resultError(got,output,capacity);
    w.append(",\"learned_shadow\":{\"state\":%u,\"session_id\":%lu,\"revision\":%lu,\"profiles\":%u,\"allocated_bytes\":%lu,\"max_core0_call_us\":%lu,\"over_750us_calls\":%lu,\"rf_deferred\":%lu,\"copied_pulses\":%lu,\"performance\":\"NOT_PROVEN\",\"rx_verified\":false,\"slot_write_authorized\":false,\"tx_authorized\":false,\"press\":[",
      unsigned(learned.state),(unsigned long)learned.session,(unsigned long)learned.revision,learned.profiles,(unsigned long)learned.allocatedBytes,
      (unsigned long)learned.maxCore0CallUs,(unsigned long)learned.over750Calls,(unsigned long)learned.rfDeferred,(unsigned long)learned.copiedPulses);
    for(unsigned i=0;i<2;++i){const auto& p=learned.press[i];w.append("%s{\"decision\":\"%s\",\"matched_profile_index\":%u,\"failure\":%u,\"work\":%lu,\"comparisons\":%lu}",i?",":"",learned_shadow::decisionName(p.decision),p.matched,unsigned(p.failure),(unsigned long)p.work,(unsigned long)p.comparisons);}
    w.append("],\"max_web_handler_us\":%lu,\"over_750us_web_calls\":%lu,\"qualified_evidence\":false,\"timing_gate\":\"%s\"}",
      (unsigned long)learned.maxWebHandlerUs,(unsigned long)learned.over750WebCalls,
      learned.over750Calls||learned.over750WebCalls||after.maxCore0CallUs>750?"FAIL":"NOT_PROVEN");
  }
#endif
  w.append(",\"allocated_bytes\":%lu,\"pairs\":%u,\"work\":%lu,\"max_slice_us\":%lu,\"max_copy_us\":%lu,\"max_core0_call_us\":%lu,\"max_observe_call_us\":%lu,\"core0_busy\":%lu",
    (unsigned long)after.allocatedBytes, after.pairs, (unsigned long)after.work, (unsigned long)after.maxSliceUs,
    (unsigned long)after.maxCopyUs, (unsigned long)after.maxCore0CallUs, (unsigned long)after.maxObserveCallUs, (unsigned long)after.core0Busy);
  if (request.operation == Operation::PACKET) {
    w.append(",\"packet\":{\"press\":%u,\"index\":%u,\"offset\":%u,\"copied\":%u,\"count\":%u,\"duration_us\":%lu,\"at_ms\":%lu,\"quality_flags\":%lu,\"frequency_f32_bits\":%lu,\"rssi_f32_bits\":%lu,\"radio\":%u,\"decision\":%u,\"valid\":%u,\"complete\":%u,\"text_truncated\":%u,\"rejection_hex\":\"",
      request.press, request.packet, request.offset, copied, metadata.count, (unsigned long)metadata.durationUs,
      (unsigned long)metadata.atMs, (unsigned long)metadata.qualityFlags, (unsigned long)bits(metadata.frequencyMHz),
      (unsigned long)bits(metadata.rssiDbm), metadata.radio, unsigned(metadata.decision), unsigned(metadata.valid),
      unsigned(metadata.complete), unsigned(metadata.textTruncated));
    w.hex(metadata.rejection);
    w.append("\",\"finalize_hex\":\""); w.hex(metadata.finalize);
    w.append("\",\"raw\":[");
    for (unsigned i = 0; i < copied; ++i) w.append("%s%d", i ? "," : "", int(raw[i]));
    w.append("]}");
  }
  if (request.operation == Operation::PAIR) {
    const auto& m = pair.matcher;
    w.append(",\"pair\":{\"index\":%u,\"prepared\":[%u,%u],\"reduced\":[%u,%u],\"changed\":%u,\"comparable\":%u,\"repeat_uncertain\":%u,\"verdict\":%u,\"matched\":%u,\"similarity\":%u,\"timing_similarity\":%u,\"count_similarity\":%u,\"sign_agreement\":%u,\"compared_pulses\":%u}",
      request.pair, pair.prepared[0], pair.prepared[1], unsigned(pair.reduced[0]), unsigned(pair.reduced[1]), pair.changed,
      unsigned(pair.comparable), unsigned(pair.repeatUncertain), unsigned(pair.verdict), unsigned(m.matched),
      m.similarity, m.timingSimilarity, m.countSimilarity, m.signAgreement, m.comparedPulses);
  }
  w.append("}");
  if (!w.ok) return error(output, capacity, 500, "response_limit");
  deep_evidence::Sha256 hash;
  hash.update(output + payloadStart, w.size - payloadStart);
  uint8_t digest[32]; hash.finish(digest);
  w.append(",\"sha256\":\"");
  for (auto byte : digest) w.append("%02x", unsigned(byte));
  w.append("\"}");
  if (!w.ok) return error(output, capacity, 500, "response_limit");
  return 200;
}
#else
int execute(const Request&, uint64_t, const char*, char* output, size_t capacity) {
  if (output && capacity) snprintf(output, capacity, "{\"error\":\"disabled\"}");
  return 404;
}
#endif
}
