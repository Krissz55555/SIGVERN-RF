#include "press_capture.h"
#include "deep_evidence.h"
#include "deep_analyzer_platform.h"
#include "version.h"
#include <cstdarg>
#include <cstdio>

namespace press_capture {
const char* stateName(State s) {
  switch(s) {
    case State::INACTIVE:return "inactive";
    case State::AWAIT_PRESS:return "await_press";
    case State::CAPTURING:return "capturing";
    case State::COPYING:return "copying";
    case State::REVIEW:return "review";
    case State::COMPLETE:return "captured_five";
    case State::STALE:return "stale";
    case State::CANCELLED:return "cancelled";
  } return "unknown";
}
const char* resultName(Result r) {
  switch(r) {
    case Result::OK:return "ok";
    case Result::BAD_TOKEN:return "stale_token";
    case Result::BAD_STATE:return "invalid_state";
    case Result::COLLECTOR_BUSY:return "collector_busy";
    case Result::NO_MEMORY:return "no_memory";
    case Result::REJECTED:return "capture_not_approvable";
    case Result::UNAVAILABLE:return "collector_unavailable";
  } return "unknown";
}
const char* issueName(uint32_t issue) {
  switch(issue) {
    case EMPTY:return "no_packets";case CAPACITY:return "capacity_reached";
    case TIMED_OUT:return "capture_timeout";case INVALID:return "invalid_packets_seen";
    case INCOMPLETE:return "incomplete_packets_seen";case BUSY_DROP:return "capture_contention_loss";
    case KNOWN_SEEN:return "known_packets_seen";case MIXED_SOURCE:return "mixed_radio_or_frequency";
    case READ_FAILED:return "snapshot_read_failed";case BOUNDARY:return "capture_crosses_arm_boundary";
    case EXTERNAL_STOP:return "external_stop";
  } return "unknown";
}
const char* resultMessage(Result r, bool hu) {
  switch(r) {
    case Result::OK:return hu?"A művelet sikerült.":"Command completed.";
    case Result::BAD_TOKEN:return hu?"Elavult kérés. Kérd le az aktuális állapotot.":"Stale request. Fetch the current status.";
    case Result::BAD_STATE:return hu?"Ebben az állapotban ez a művelet nem végezhető el.":"This command is not allowed in the current state.";
    case Result::COLLECTOR_BUSY:return hu?"A mintagyűjtőt más munkamenet használja.":"The collector is busy with another session.";
    case Result::NO_MEMORY:return hu?"Nem sikerült PSRAM memóriát foglalni.":"PSRAM allocation failed.";
    case Result::REJECTED:return hu?"A felvétel nem hagyható jóvá. Ellenőrizd a jelzett okokat.":"This capture cannot be approved. Check the reported issues.";
    case Result::UNAVAILABLE:return hu?"A mintagyűjtő nem érhető el.":"The collector is unavailable.";
  } return "";
}
const char* issueMessage(uint32_t issue, bool hu) {
  switch(issue) {
    case EMPTY:return hu?"Nem érkezett tárolható csomag.":"No eligible packet was captured.";
    case CAPACITY:return hu?"Megtelt a tár; a felvétel nem tekinthető teljesnek.":"Capacity reached; capture completeness is not established.";
    case TIMED_OUT:return hu?"Lejárt a felvételi idő. Ismételd meg az alkalmat.":"Capture timed out; review retained evidence.";
    case INVALID:return hu?"Érvénytelen vétel is történt. Ismétlés szükséges.":"Rejected RF details retained where safe; approval is evidence only.";
    case INCOMPLETE:return hu?"Töredékes vétel is történt. Ismétlés szükséges.":"Partial RF details retained where safe; evidence may be incomplete.";
    case BUSY_DROP:return hu?"Tárolási ütközés miatt adat veszhetett el.":"Collector contention may have lost data.";
    case KNOWN_SEEN:return hu?"Ismert protokollú vétel keveredett az alkalomba.":"Known-protocol receptions occurred during this attempt.";
    case MIXED_SOURCE:return hu?"Eltérő rádió vagy frekvencia keveredett a felvételbe.":"The capture contains different radios or incompatible frequencies.";
    case READ_FAILED:return hu?"A teljes felvétel átvétele nem sikerült.":"The complete capture could not be copied.";
    case BOUNDARY:return hu?"Egy csomag a felvétel indítása előtt kezdődhetett.":"A packet may have started before this capture was armed.";
    case EXTERNAL_STOP:return hu?"Más vezérlés állította le a gyűjtést.":"The collector was stopped by another control.";
  } return hu?"Ismeretlen hiba.":"Unknown issue.";
}
const char* prompt(State s, bool hu) {
  switch(s) {
    case State::INACTIVE:case State::CANCELLED:return hu?"A tanítási adatgyűjtés nincs elindítva.":"Teaching capture is not started.";
    case State::AWAIT_PRESS:return hu?"Indítsd a következő felvételt, majd nyomd meg egyszer és engedd el a gombot.":"Arm the next capture, then press once and release the button.";
    case State::CAPTURING:return hu?"Nyomd meg egyszer és engedd el a gombot, majd zárd le a felvételt.":"Press once and release the button, then finish the capture.";
    case State::COPYING:return hu?"A teljes csomagsorozat átvétele folyamatban.":"Copying the complete packet sequence.";
    case State::REVIEW:return hu?"Ellenőrizd a felvételt. Hagyd jóvá vagy ismételd meg ezt az alkalmat.":"Review the capture. Approve or retry this attempt.";
    case State::COMPLETE:return hu?"Öt felvétel jóváhagyva. Az összehasonlítás és a RAW Learn mentés még nem része a 3A-nak.":"Five captures approved. Comparison and RAW Learn saving are not implemented in 3A.";
    case State::STALE:return hu?"Más gyűjtési munkamenet indult. Szakítsd meg és kezdd újra a tanítást.":"The collection session changed. Cancel and restart teaching.";
  } return "";
}
namespace {
struct Writer {
  Sink sink; void* context; bool ok = true;
  Writer(Sink s, void* c):sink(s),context(c){}
  void write(const char* format, ...) {
    if (!ok) return;
    char text[768]; va_list args; va_start(args, format);
    const int n = vsnprintf(text, sizeof text, format, args); va_end(args);
    if (n < 0 || n >= int(sizeof text) || !sink(text, size_t(n), context)) ok = false;
  }
};
}
bool json(Sink sink, void* context, bool hu) {
  if (!sink) return false;
  const auto s = summary(); Writer w(sink, context);
  deep_evidence::EvidenceKey key;
  const bool hasKey=evidenceKey(key);
  w.write("{\"schema_version\":2,\"stage\":\"3A\",\"session_id\":%lu,\"revision\":%lu,\"state\":\"%s\",\"language\":\"%s\",",
          (unsigned long)s.session,(unsigned long)s.revision,stateName(s.state),hu?"hu":"en");
  w.write("\"collection_version\":\"3B3-collection-1\",\"firmware_version\":\"%s\",\"boot_id\":\"%llu\",\"evidence_key\":",FW_VERSION,(unsigned long long)deep_analyzer_platform::bootId());
  if(hasKey) w.write("{\"boot\":\"%llu\",\"session\":%lu,\"revision\":\"%llu\"},",
    (unsigned long long)key.bootId,(unsigned long)key.session,(unsigned long long)key.revision);
  else w.write("null,");
  w.write("\"approved_presses\":%u,\"required_presses\":5,\"current_press\":%u,\"attempt\":%lu,\"allocated_bytes\":%lu,\"max_slice_us\":%lu,",
          s.approved,s.approved<RequiredPresses?s.approved+1:5,(unsigned long)s.attempt,(unsigned long)s.allocatedBytes,(unsigned long)s.maxSliceUs);
  const auto live=deepAnalyzerGetDiagnostics();
  w.write("\"archived_attempts\":%u,\"max_archived_attempts\":%u,\"qualified_evidence\":%s,\"recognition\":{\"state\":\"not_run\",\"embedded_3b21\":true,\"analysis_endpoint\":\"analysis/current\"},\"live_packet_count\":%u,",
          s.archived,MaxArchivedAttempts,qualifiedSession()?"true":"false",
          s.state==State::CAPTURING&&live.sessionId==s.collectorSession?live.sampleCount:0);
  w.write("\"prompt\":\"%s\",\"classification\":\"user_delimited_capture_only\",\"learnability\":\"not_evaluated\",\"can_save\":false,\"presses\":[",prompt(s.state,hu));
  bool first = true;
  for (uint8_t i=0;i<RequiredPresses+MaxArchivedAttempts;++i) {
    Press p;
    if (!readStoredPress(i,p) || !p.attempt) continue;
    w.write("%s{\"step\":%u,\"archived\":%s,\"qualified_evidence\":%s,\"category\":\"%s\",",
            first?"":",",p.step,i>=RequiredPresses?"true":"false",qualified(p)?"true":"false",
            qualified(p)?"qualified_evidence":"diagnostic_raw");
    w.write("\"index\":%u,\"attempt\":%lu,\"collector_session\":%lu,\"approved\":%s,\"approvable\":%s,\"armed_at_ms\":%lu,\"closed_at_ms\":%lu,",
            i,(unsigned long)p.attempt,(unsigned long)p.collectorSession,p.approved?"true":"false",
            s.state==State::REVIEW&&i==s.approved&&approvable(p)?"true":"false",
            (unsigned long)p.armedAtMs,(unsigned long)p.closedAtMs);first=false;
    w.write("\"packet_count\":%u,\"source_packet_count\":%u,\"pulse_count\":%u,\"skipped_invalid\":%lu,\"skipped_incomplete\":%lu,\"skipped_known\":%lu,\"busy_drops\":%lu,",
            p.packets,p.sourcePackets,p.pulses,(unsigned long)p.skippedInvalid,(unsigned long)p.skippedIncomplete,(unsigned long)p.skippedKnown,(unsigned long)p.busyDrops);
    w.write("\"retained_invalid\":%lu,\"retained_incomplete\":%lu,\"unsafe_details\":%lu,\"storage_lost_packets\":%lu,", (unsigned long)p.retainedInvalid,(unsigned long)p.retainedIncomplete,(unsigned long)p.unsafeDetails,(unsigned long)p.storageLostPackets);
    w.write("\"issues\":[");
    bool firstIssue=true;
    for(uint32_t bit=1;bit<=EXTERNAL_STOP;bit<<=1) if(p.issues&bit) {
      w.write("%s{\"code\":\"%s\",\"message\":\"%s\"}",firstIssue?"":",",issueName(bit),issueMessage(bit,hu));firstIssue=false;
    }
    w.write("],\"packets\":[");
    for(uint16_t j=0;j<p.packets;++j) {
      const auto& m=p.packet[j].raw;
      w.write("%s{\"base_valid\":%s,\"complete\":%s,\"rejection_reason\":\"%s\",\"finalize_reason\":\"%s\",\"quality_flags\":%lu,",j?",":"",m.baseValid?"true":"false",m.complete?"true":"false",m.rejectionReason,m.finalizeReason,(unsigned long)m.qualityFlags);
      w.write("%s\"index\":%u,\"radio\":%u,\"frequency_mhz\":%.5f,\"rssi_dbm\":%.2f,\"decision\":\"%s\",\"pulse_count\":%u,\"duration_us\":%lu,\"finalized_at_ms\":%lu,\"finalized_delta_ms\":%lu,\"timing_source\":\"software_finalization\"}",
              "",j,m.radioId,double(m.frequencyMHz),double(m.rssiDbm),m.decision==ProtocolEngineDecisionState::AMBIGUOUS?"AMBIGUOUS":"UNKNOWN",
              m.pulseCount,(unsigned long)m.durationUs,(unsigned long)m.capturedAtMs,(unsigned long)p.packet[j].finalizedDeltaMs);
    }
    w.write("]}");
  }
  w.write("]}"); return w.ok;
}
}
